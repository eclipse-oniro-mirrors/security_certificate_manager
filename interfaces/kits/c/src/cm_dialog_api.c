/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "cm_dialog_api.h"

#include "cm_log.h"
#include "cm_mem.h"
#include "cert_manager_api.h"

/* JS PARAM_ERROR (interfaces/kits/common/include/cm_dialog_api_common.h):
 * type-level mismatch parity; deliberately not part of the
 * OH_CertManager_Dialog_ErrorCode enum, whose values start at 0/201 */
#define CM_DIALOG_PARAM_ERROR 401

/* PR #7093 abilityName contract: max 256 bytes, non-empty
 * (CM_UKEY_ABILITY_NAME_MAX_LEN parity; the C++ constant in
 * cm_ukey_dialog_common.h is not includable from C) */
#define CM_UKEY_ABILITY_NAME_MAX_LEN 256

/* Inner-API opener indirection (the CmUkeyAuthDialogManager Set* injection
 * precedent): production binds the real client entry; only the test twin
 * (CM_TEST_API_ENABLE, the cm_sdk_test compilation of this source) swaps
 * it to drive sync results the no-SA host can never reach. */
static int32_t (*g_innerOpenUkeyAuthDialog)(const struct UkeyAuthDialogInfo *,
    const struct UkeyAuthRequest *, CmUkeyAuthDialogResultCallback, void *) =
    CmOpenUkeyAuthDialogForDriver;

/* Callback-context allocator indirection: same rule — the test twin injects
 * allocation failures, production always uses CmMalloc. */
static void *(*g_dialogContextAlloc)(size_t) = CmMalloc;

struct CmDialogErrorCodeAdapter {
    int32_t dialogErrCode; /* CMR_DIALOG_ERROR_* or an already-mapped dialog code */
    int32_t ndkErrCode;    /* OH_CERTMANAGER_DIALOG_* / 401 */
};

/* C parity of DIALOG_CODE_TO_JS_CODE_MAP (interfaces/kits/common/include/
 * cm_dialog_api_common.h): both the sync return of the inner API and the
 * async callback resultCode are folded through this table; anything unmapped
 * (IPC-layer failures etc.) surfaces as OH_CERTMANAGER_DIALOG_INNER_FAILURE.
 * ForProvider codes are not folded (-1017/-1018 pass through as
 * 29700009/29700010). The trailing identity entries replicate the exact JS
 * table shape: the SA may already deliver mapped dialog codes. */
static const struct CmDialogErrorCodeAdapter g_dialogErrCodeTable[] = {
    /* no permission */
    { CMR_DIALOG_ERROR_PERMISSION_DENIED, OH_CERTMANAGER_DIALOG_HAS_NO_PERMISSION },
    /* internal error */
    { CMR_DIALOG_ERROR_INTERNAL, OH_CERTMANAGER_DIALOG_INNER_FAILURE },
    /* the user cancels the operation */
    { CMR_DIALOG_ERROR_OPERATION_CANCELS, OH_CERTMANAGER_DIALOG_OPERATION_CANCELED },
    /* the operation failed in the certificate manager dialog */
    { CMR_DIALOG_ERROR_INSTALL_FAILED, OH_CERTMANAGER_DIALOG_OPERATION_FAILED },
    { CMR_DIALOG_ERROR_PARSE_CERT_FAILED, OH_CERTMANAGER_DIALOG_OPERATION_FAILED },
    { CMR_DIALOG_ERROR_ADVANCED_SECURITY, OH_CERTMANAGER_DIALOG_OPERATION_FAILED },
    { CMR_DIALOG_ERROR_INCORRECT_FORMAT, OH_CERTMANAGER_DIALOG_OPERATION_FAILED },
    { CMR_DIALOG_ERROR_MAX_QUANTITY_REACHED, OH_CERTMANAGER_DIALOG_OPERATION_FAILED },
    { CMR_DIALOG_ERROR_SA_INTERNAL_ERROR, OH_CERTMANAGER_DIALOG_OPERATION_FAILED },
    { CMR_DIALOG_ERROR_NOT_EXIST, OH_CERTMANAGER_DIALOG_OPERATION_FAILED },
    { CMR_DIALOG_ERROR_START_UIABILITY_FAILED, OH_CERTMANAGER_DIALOG_OPERATION_FAILED },
    { CMR_DIALOG_ERROR_NOT_REGISTERED, OH_CERTMANAGER_DIALOG_OPERATION_FAILED },
    { CMR_DIALOG_ERROR_UIABILITY_NOT_SUPPORTED, OH_CERTMANAGER_DIALOG_OPERATION_FAILED },
    /* the API is not supported on this device */
    { CMR_DIALOG_ERROR_NOT_SUPPORTED, OH_CERTMANAGER_DIALOG_DEVICE_NOT_SUPPORTED },
    /* the input parameter is invalid */
    { CMR_DIALOG_ERROR_PARAM_INVALID, CM_DIALOG_PARAM_ERROR },
    /* the device capability is not supported */
    { CMR_DIALOG_ERROR_CAPABILITY_NOT_SUPPORTED, OH_CERTMANAGER_DIALOG_CAPABILITY_NOT_SUPPORTED },
    /* the device has no available cert */
    { CMR_DIALOG_ERROR_NO_AVAILABLE_CERTIFICATE, OH_CERTMANAGER_DIALOG_NO_AVAILABLE_CERTIFICATE },
    /* the caller-provided keystore password is incorrect */
    { CMR_DIALOG_ERROR_KEYSTORE_PWD_INCORRECT, OH_CERTMANAGER_DIALOG_PASSWORD_IS_INCORRECT },
    /* the operation does not comply with the device security policy */
    { CMR_DIALOG_ERROR_NOT_ENTERPRISE_DEVICE, OH_CERTMANAGER_DIALOG_NOT_COMPLY_SECURITY_POLICY },
    { CMR_DIALOG_ERROR_NOT_PC_DEVICE, OH_CERTMANAGER_DIALOG_NOT_COMPLY_SECURITY_POLICY },
    /* input parameter validation failed */
    { CMR_DIALOG_ERROR_PARAMETER_VALIDATION_FAILED, OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED },
    /* the ukey provider did not report the result within the timeout */
    { CMR_DIALOG_ERROR_UKEY_REPORT_TIMEOUT, OH_CERTMANAGER_DIALOG_OPERATION_TIMEOUT },
    /* another ukey pin dialog session is in progress */
    { CMR_DIALOG_ERROR_UKEY_DIALOG_IN_PROGRESS, OH_CERTMANAGER_DIALOG_NOT_CONCURRENT_SUPPORT },
    /* identity entries: the SA may deliver already-mapped dialog codes */
    { OH_CERTMANAGER_DIALOG_INNER_FAILURE, OH_CERTMANAGER_DIALOG_INNER_FAILURE },
    { OH_CERTMANAGER_DIALOG_OPERATION_CANCELED, OH_CERTMANAGER_DIALOG_OPERATION_CANCELED },
    { OH_CERTMANAGER_DIALOG_OPERATION_FAILED, OH_CERTMANAGER_DIALOG_OPERATION_FAILED },
    { OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED,
      OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED },
};

static int32_t TransformDialogErrorCode(int32_t errorCode)
{
    uint32_t errCodeCount = sizeof(g_dialogErrCodeTable) / sizeof(g_dialogErrCodeTable[0]);
    for (uint32_t i = 0; i < errCodeCount; ++i) {
        if (errorCode == g_dialogErrCodeTable[i].dialogErrCode) {
            return g_dialogErrCodeTable[i].ndkErrCode;
        }
    }
    return OH_CERTMANAGER_DIALOG_INNER_FAILURE;
}

/* field-level validation (JS 29700006 parity, spec v4 D23/D24 + PR #7093
 * contract): abilityName non-empty <= 256 bytes, abilityType must be the
 * enum's sole legal value, keyUri 0 < size < 256, customData <= 2048 bytes.
 * timeoutDuration is deliberately NOT range-checked: the SA clamps explicit
 * values and substitutes the default 300 s (out-of-range is not an error). */
static int32_t CheckUkeyProviderDialogArgs(const OH_CertManager_UkeyAuthDialogInfo *dialogInfo,
    const OH_CertManager_UkeyAuthRequest *ukeyAuthRequest)
{
    if (dialogInfo->abilityName.data == NULL || dialogInfo->abilityName.size == 0 ||
        dialogInfo->abilityName.size > CM_UKEY_ABILITY_NAME_MAX_LEN) {
        CM_LOG_E("invalid abilityName for open auth dialog for ukey provider");
        return OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED;
    }
    if (dialogInfo->abilityType != OH_CERTMANAGER_UKEY_AUTH_EXTENSION_ABILITY) {
        CM_LOG_E("invalid ability type for open auth dialog, abilityType = %u",
            (uint32_t)dialogInfo->abilityType);
        return OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED;
    }
    if (ukeyAuthRequest->keyUri.data == NULL || ukeyAuthRequest->keyUri.size == 0 ||
        ukeyAuthRequest->keyUri.size >= MAX_LEN_URI) {
        CM_LOG_E("invalid keyUri for open auth dialog for ukey provider");
        return OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED;
    }
    if ((ukeyAuthRequest->customData.size > 0 && ukeyAuthRequest->customData.data == NULL) ||
        ukeyAuthRequest->customData.size > CM_UKEY_AUTH_CUSTOM_DATA_MAX_SIZE) {
        CM_LOG_E("invalid customData for open auth dialog for ukey provider");
        return OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED;
    }
    return CM_SUCCESS;
}

/* trampoline context: single-shot ownership, released by the trampoline on
 * delivery or by the caller on a sync failure (the inner API fires the
 * callback exactly once per successful open) */
struct CmNdkUkeyDialogContext {
    OH_CertManager_UkeyAuthDialogResultCallback callback;
    void *callerContext;
};

/* trampoline for the inner API callback: the SA-side resultCode is folded
 * through the dialog code table before the native caller's callback runs; 0
 * (success) passes through unmapped (the table has no entry for it, the JS
 * ForProvider path resolves the success case without the map the same way) */
static void NdkUkeyDialogResultCallback(int32_t resultCode, void *userData)
{
    struct CmNdkUkeyDialogContext *context = (struct CmNdkUkeyDialogContext *)userData;
    if (context == NULL) {
        CM_LOG_E("ukey dialog result context is null");
        return;
    }
    if (context->callback == NULL) {
        CM_LOG_E("ukey dialog result callback is null");
        CM_FREE_PTR(context);
        return;
    }
    int32_t dialogCode = (resultCode == CM_SUCCESS) ? (int32_t)OH_CERTMANAGER_DIALOG_SUCCESS
        : TransformDialogErrorCode(resultCode);
    context->callback(dialogCode, context->callerContext);
    CM_FREE_PTR(context);
}

int32_t OH_CertManager_OpenAuthDialogForUkeyProvider(const OH_CertManager_UkeyAuthDialogInfo *dialogInfo,
    const OH_CertManager_UkeyAuthRequest *ukeyAuthRequest, OH_CertManager_UkeyAuthDialogResultCallback callback,
    const void *callerContext)
{
    /* type-level mismatch (JS 401 parity): a missing request, dialog info or
     * callback never reaches the inner API */
    if (dialogInfo == NULL || ukeyAuthRequest == NULL || callback == NULL) {
        CM_LOG_E("invalid null arguments for open auth dialog for ukey provider");
        return CM_DIALOG_PARAM_ERROR;
    }

    int32_t ret = CheckUkeyProviderDialogArgs(dialogInfo, ukeyAuthRequest);
    if (ret != CM_SUCCESS) {
        return ret;
    }

    struct CmNdkUkeyDialogContext *context = (struct CmNdkUkeyDialogContext *)g_dialogContextAlloc(
        sizeof(*context));
    if (context == NULL) {
        CM_LOG_E("malloc ukey dialog result context failed");
        return OH_CERTMANAGER_DIALOG_INNER_FAILURE;
    }
    context->callback = callback;
    context->callerContext = (void *)callerContext; /* const is doc-only, the
        PR callback signature hands it back as void * */

    /* field-by-field copy into the inner structs: OH_CM_Blob is
     * layout-compatible with CmBlob, but the dialog structs are not
     * contractually layout-compatible with UkeyAuthDialogInfo /
     * UkeyAuthRequest (enum vs uint32 field types) */
    struct UkeyAuthDialogInfo innerDialogInfo = { .abilityName = { .size = 0, .data = NULL },
        .abilityType = 0 };
    innerDialogInfo.abilityName.size = dialogInfo->abilityName.size;
    innerDialogInfo.abilityName.data = dialogInfo->abilityName.data;
    innerDialogInfo.abilityType = (uint32_t)dialogInfo->abilityType;

    struct UkeyAuthRequest innerRequest = { .keyUri = { .size = 0, .data = NULL },
        .timeoutDuration = 0, .customData = { .size = 0, .data = NULL } };
    innerRequest.keyUri.size = ukeyAuthRequest->keyUri.size;
    innerRequest.keyUri.data = ukeyAuthRequest->keyUri.data;
    innerRequest.timeoutDuration = ukeyAuthRequest->timeoutDuration;
    if (ukeyAuthRequest->customData.size == 0) {
        /* size 0 means absent: normalize so the IPC serialization takes the
         * NULL-blob marker path (same as the NAPI/ANI absent case) */
        innerRequest.customData.data = NULL;
        innerRequest.customData.size = 0;
    } else {
        innerRequest.customData.data = ukeyAuthRequest->customData.data;
        innerRequest.customData.size = ukeyAuthRequest->customData.size;
    }

    ret = g_innerOpenUkeyAuthDialog(&innerDialogInfo, &innerRequest, NdkUkeyDialogResultCallback, context);
    if (ret != CM_SUCCESS) {
        /* sync failure: the result callback never fires (inner API contract),
         * release the context here and surface the mapped code */
        CM_LOG_E("open auth dialog for ukey provider failed, ret = %d", ret);
        CM_FREE_PTR(context);
        return TransformDialogErrorCode(ret);
    }
    return OH_CERTMANAGER_DIALOG_SUCCESS;
}

#ifdef CM_TEST_API_ENABLE
/* Test-twin seams (the thread-pool / dialog-manager *ForTest precedent):
 * compiled only when the build target defines CM_TEST_API_ENABLE — the
 * cm_sdk_test twin of this source — while the production
 * libohcert_manager.z.so carries none of these symbols. */
void CmDialogApiSetInnerOpenerForTest(int32_t (*opener)(const struct UkeyAuthDialogInfo *,
    const struct UkeyAuthRequest *, CmUkeyAuthDialogResultCallback, void *))
{
    g_innerOpenUkeyAuthDialog = opener;
}

void CmDialogApiResetInnerOpenerForTest(void)
{
    g_innerOpenUkeyAuthDialog = CmOpenUkeyAuthDialogForDriver;
}

void CmDialogApiSetContextAllocForTest(void *(*alloc)(size_t))
{
    g_dialogContextAlloc = alloc;
}

void CmDialogApiResetContextAllocForTest(void)
{
    g_dialogContextAlloc = CmMalloc;
}

/* Fire the static trampoline with a context built for the given callback
 * (NULL allowed: covers the defensive null-callback path); the trampoline
 * itself frees the context exactly once on delivery. Allocates through the
 * same injectable allocator as the wrapper, so the OOM early-out is also
 * testable through CmDialogApiSetContextAllocForTest. */
void CmDialogApiFireResultCallbackForTest(OH_CertManager_UkeyAuthDialogResultCallback callback,
    int32_t resultCode, void *callerContext)
{
    struct CmNdkUkeyDialogContext *context = (struct CmNdkUkeyDialogContext *)g_dialogContextAlloc(
        sizeof(*context));
    if (context == NULL) {
        CM_LOG_E("alloc ukey dialog test callback context failed");
        return;
    }
    context->callback = callback;
    context->callerContext = callerContext;
    NdkUkeyDialogResultCallback(resultCode, context);
}
#endif /* CM_TEST_API_ENABLE */
