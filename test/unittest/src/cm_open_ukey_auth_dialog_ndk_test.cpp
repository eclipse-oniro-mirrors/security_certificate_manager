/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/* Native wrapper tests for OH_CertManager_OpenAuthDialogForUkeyProvider
 * (interface per interface_sdk_c PR #7093, @since 26.1.0):
 * - type-level mismatch (null dialogInfo / ukeyAuthRequest / callback)
 *   returns 401 (JS PARAM_ERROR parity);
 * - field-level length/range violations return 29700006 (JS
 *   DIALOG_ERROR_PARAMETER_VALIDATION_FAILED parity, spec v4 D23/D24);
 * - every code surfaced to the caller (the sync return; the callback
 *   resultCode when a live SA delivers it) stays in the dialog code space:
 *   raw CMR_* inner codes are folded through the
 *   DIALOG_CODE_TO_JS_CODE_MAP-parity table, unmapped codes become 29700001;
 * - timeoutDuration is not range-checked on the client (the SA clamps
 *   out-of-range values and substitutes the default 300 s, per the SDK doc). */

#include <cstdint>
#include <gtest/gtest.h>

#include "cert_manager_api.h"
#include "cm_dialog_api.h"
#include "cm_dialog_type.h"
#include "cm_error_code.h"
#include "cm_type.h"
#include "securec.h"

using namespace testing::ext;

/* test-twin seams of interfaces/kits/c/src/cm_dialog_api.c: the twin of that
 * source compiled into this binary defines them under CM_TEST_API_ENABLE
 * (the define reaches every source of cm_sdk_test through the thread-pool /
 * dialog-manager twin libs' public configs); the production
 * libohcert_manager.z.so carries none of these symbols */
extern "C" {
void CmDialogApiSetInnerOpenerForTest(int32_t (*opener)(const struct UkeyAuthDialogInfo *,
    const struct UkeyAuthRequest *, CmUkeyAuthDialogResultCallback, void *));
void CmDialogApiResetInnerOpenerForTest(void);
void CmDialogApiSetContextAllocForTest(void *(*alloc)(size_t));
void CmDialogApiResetContextAllocForTest(void);
void CmDialogApiFireResultCallbackForTest(OH_CertManager_UkeyAuthDialogResultCallback callback,
    int32_t resultCode, void *callerContext);
}

namespace {
/* JS PARAM_ERROR (cm_dialog_api_common.h): type-level mismatch; not part of
 * the OH_CertManager_Dialog_ErrorCode enum */
const int32_t DIALOG_PARAM_ERROR = 401;

/* PR #7093 abilityName contract: max 256 bytes (CM_UKEY_ABILITY_NAME_MAX_LEN
 * parity; the C++ constant in cm_ukey_dialog_common.h is not includable here) */
const uint32_t ABILITY_NAME_MAX_LEN = 256;

/* the "ext"/"uri" test blobs include their NUL terminator */
const uint32_t SHORT_BLOB_LEN = 4;
/* SDK default timeout: 300 seconds (server clamps to [3min, 10min]) */
const uint32_t DEFAULT_TIMEOUT_SEC = 300;

static bool g_callbackInvoked = false;

static void TestResultCallback(int32_t resultCode, void *callerContext)
{
    (void)resultCode;
    (void)callerContext;
}

static void RecordResultCallback(int32_t resultCode, void *callerContext)
{
    (void)resultCode;
    (void)callerContext;
    g_callbackInvoked = true;
}

/* ---------- inner-API mock state (driven through the twin's opener seam) ---------- */

static bool g_mockInvoked = false;           /* the mock actually ran */
static bool g_mockFire = false;              /* fire the captured trampoline synchronously */
static bool g_mockFireNullUserData = false;  /* fire it with a null context (defensive path) */
static int32_t g_mockSyncRet = CM_SUCCESS;   /* what the mock returns synchronously */
static int32_t g_mockFireCode = CM_SUCCESS;  /* what the mock delivers to the trampoline */

/* ---------- native result recorder (fed by the trampoline deliveries) ---------- */

static int g_ndkCallbackCount = 0;
static int32_t g_lastNdkResult = 0;
static void *g_lastCallerContext = nullptr;

static void CountingResultCallback(int32_t resultCode, void *callerContext)
{
    ++g_ndkCallbackCount;
    g_lastNdkResult = resultCode;
    g_lastCallerContext = callerContext;
}

static void ResetMockState(void)
{
    g_mockInvoked = false;
    g_mockFire = false;
    g_mockFireNullUserData = false;
    g_mockSyncRet = CM_SUCCESS;
    g_mockFireCode = CM_SUCCESS;
    g_ndkCallbackCount = 0;
    g_lastNdkResult = 0;
    g_lastCallerContext = nullptr;
    CmDialogApiResetInnerOpenerForTest();
    CmDialogApiResetContextAllocForTest();
}

/* C API contract: every code surfaced to the caller is 0/201/401/801 or one of
 * the 297000xx dialog codes; a raw negative CMR_* code means the mapping leaked */
static bool IsNdkDialogCode(int32_t code)
{
    switch (code) {
        case OH_CERTMANAGER_DIALOG_SUCCESS:
        case OH_CERTMANAGER_DIALOG_HAS_NO_PERMISSION:
        case OH_CERTMANAGER_DIALOG_CAPABILITY_NOT_SUPPORTED:
        case OH_CERTMANAGER_DIALOG_INNER_FAILURE:
        case OH_CERTMANAGER_DIALOG_OPERATION_CANCELED:
        case OH_CERTMANAGER_DIALOG_OPERATION_FAILED:
        case OH_CERTMANAGER_DIALOG_DEVICE_NOT_SUPPORTED:
        case OH_CERTMANAGER_DIALOG_NOT_COMPLY_SECURITY_POLICY:
        case OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED:
        case OH_CERTMANAGER_DIALOG_NO_AVAILABLE_CERTIFICATE:
        case OH_CERTMANAGER_DIALOG_PASSWORD_IS_INCORRECT:
        case OH_CERTMANAGER_DIALOG_OPERATION_TIMEOUT:
        case OH_CERTMANAGER_DIALOG_NOT_CONCURRENT_SUPPORT:
            return true;
        default:
            return false;
    }
}

class CmOpenUkeyAuthDialogNdkTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp()
    {
        ResetMockState();
    }
    void TearDown()
    {
        ResetMockState();
    }
};

/* valid, boundary-legal arguments: abilityName 256 bytes (the max),
 * keyUri 255 bytes (< 256 per the SDK doc), customData 2048 bytes (the max) */
static void InitValidDialogArgs(OH_CertManager_UkeyAuthDialogInfo &dialogInfo,
    OH_CertManager_UkeyAuthRequest &ukeyAuthRequest, uint8_t *name, uint8_t *uri, uint8_t *custom)
{
    (void)memset_s(&dialogInfo, sizeof(dialogInfo), 0, sizeof(dialogInfo));
    (void)memset_s(&ukeyAuthRequest, sizeof(ukeyAuthRequest), 0, sizeof(ukeyAuthRequest));
    dialogInfo.abilityName.data = name;
    dialogInfo.abilityName.size = ABILITY_NAME_MAX_LEN;
    dialogInfo.abilityType = OH_CERTMANAGER_UKEY_AUTH_EXTENSION_ABILITY;
    ukeyAuthRequest.keyUri.data = uri;
    ukeyAuthRequest.keyUri.size = MAX_LEN_URI - 1;
    ukeyAuthRequest.timeoutDuration = DEFAULT_TIMEOUT_SEC;
    ukeyAuthRequest.customData.data = custom;
    ukeyAuthRequest.customData.size = CM_UKEY_AUTH_CUSTOM_DATA_MAX_SIZE;
}

/* a minimal valid request without the optional customData (absent) */
static void InitValidDialogArgsNoCustomData(OH_CertManager_UkeyAuthDialogInfo &dialogInfo,
    OH_CertManager_UkeyAuthRequest &ukeyAuthRequest, uint8_t *name, uint8_t *uri)
{
    (void)memset_s(&dialogInfo, sizeof(dialogInfo), 0, sizeof(dialogInfo));
    (void)memset_s(&ukeyAuthRequest, sizeof(ukeyAuthRequest), 0, sizeof(ukeyAuthRequest));
    dialogInfo.abilityName.data = name;
    dialogInfo.abilityName.size = SHORT_BLOB_LEN; /* "ext" + NUL */
    dialogInfo.abilityType = OH_CERTMANAGER_UKEY_AUTH_EXTENSION_ABILITY;
    ukeyAuthRequest.keyUri.data = uri;
    ukeyAuthRequest.keyUri.size = SHORT_BLOB_LEN; /* "uri" + NUL */
    ukeyAuthRequest.timeoutDuration = DEFAULT_TIMEOUT_SEC;
}
}

/* ---------- inner-API mock + allocator stub (file scope: passed as C
 * function pointers through the twin seams) ---------- */

/* captures the trampoline/context the wrapper installed, optionally fires
 * the trampoline with the configured code, and returns the configured sync
 * code; respects the inner API contract (fire and return success, or fail
 * without firing — except the null-userData defensive case, where the mock
 * absorbs the context and the wrapper frees it on the sync failure) */
static int32_t MockOpenUkeyAuthDialogForDriver(const struct UkeyAuthDialogInfo *dialogInfo,
    const struct UkeyAuthRequest *ukeyAuthRequest, CmUkeyAuthDialogResultCallback callback,
    void *userData)
{
    (void)dialogInfo;
    (void)ukeyAuthRequest;
    g_mockInvoked = true;
    if (g_mockFire) {
        callback(g_mockFireCode, g_mockFireNullUserData ? nullptr : userData);
    }
    return g_mockSyncRet;
}

/* context allocator that always fails (OOM injection through the seam) */
static void *FailingContextAlloc(size_t size)
{
    (void)size;
    return nullptr;
}

/* ---------- type-level mismatch: 401 (JS PARAM_ERROR parity) ---------- */

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogNullDialogInfo, TestSize.Level0)
{
    OH_CertManager_UkeyAuthRequest request;
    (void)memset_s(&request, sizeof(request), 0, sizeof(request));
    uint8_t uri[] = "uri";
    request.keyUri.data = uri;
    request.keyUri.size = sizeof(uri);
    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(nullptr, &request, TestResultCallback, nullptr),
        DIALOG_PARAM_ERROR);
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogNullRequest, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    (void)memset_s(&dialogInfo, sizeof(dialogInfo), 0, sizeof(dialogInfo));
    uint8_t name[] = "ext";
    dialogInfo.abilityName.data = name;
    dialogInfo.abilityName.size = sizeof(name);
    dialogInfo.abilityType = OH_CERTMANAGER_UKEY_AUTH_EXTENSION_ABILITY;
    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, nullptr, TestResultCallback, nullptr),
        DIALOG_PARAM_ERROR);
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogNullCallback, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    (void)memset_s(&dialogInfo, sizeof(dialogInfo), 0, sizeof(dialogInfo));
    uint8_t name[] = "ext";
    dialogInfo.abilityName.data = name;
    dialogInfo.abilityName.size = sizeof(name);
    dialogInfo.abilityType = OH_CERTMANAGER_UKEY_AUTH_EXTENSION_ABILITY;

    OH_CertManager_UkeyAuthRequest request;
    (void)memset_s(&request, sizeof(request), 0, sizeof(request));
    uint8_t uri[] = "uri";
    request.keyUri.data = uri;
    request.keyUri.size = sizeof(uri);

    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request, nullptr, nullptr),
        DIALOG_PARAM_ERROR);
}

/* ---------- field-level length/range violations: 29700006 ---------- */

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogEmptyAbilityName, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    (void)memset_s(&dialogInfo, sizeof(dialogInfo), 0, sizeof(dialogInfo));
    dialogInfo.abilityType = OH_CERTMANAGER_UKEY_AUTH_EXTENSION_ABILITY;
    OH_CertManager_UkeyAuthRequest request;
    (void)memset_s(&request, sizeof(request), 0, sizeof(request));
    uint8_t uri[] = "uri";
    request.keyUri.data = uri;
    request.keyUri.size = sizeof(uri);

    /* data NULL */
    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request, TestResultCallback, nullptr),
        OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED);

    /* size 0 (with a non-null buffer) */
    uint8_t name[] = "ext";
    dialogInfo.abilityName.data = name;
    dialogInfo.abilityName.size = 0;
    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request, TestResultCallback, nullptr),
        OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED);
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogAbilityNameTooLarge, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    (void)memset_s(&dialogInfo, sizeof(dialogInfo), 0, sizeof(dialogInfo));
    uint8_t name[ABILITY_NAME_MAX_LEN + 1] = {0}; /* 257 bytes: one past the max */
    dialogInfo.abilityName.data = name;
    dialogInfo.abilityName.size = sizeof(name);
    dialogInfo.abilityType = OH_CERTMANAGER_UKEY_AUTH_EXTENSION_ABILITY;
    OH_CertManager_UkeyAuthRequest request;
    (void)memset_s(&request, sizeof(request), 0, sizeof(request));
    uint8_t uri[] = "uri";
    request.keyUri.data = uri;
    request.keyUri.size = sizeof(uri);

    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request, TestResultCallback, nullptr),
        OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED);
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogInvalidAbilityType, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    (void)memset_s(&dialogInfo, sizeof(dialogInfo), 0, sizeof(dialogInfo));
    uint8_t name[] = "ext";
    dialogInfo.abilityName.data = name;
    dialogInfo.abilityName.size = sizeof(name);
    OH_CertManager_UkeyAuthRequest request;
    (void)memset_s(&request, sizeof(request), 0, sizeof(request));
    uint8_t uri[] = "uri";
    request.keyUri.data = uri;
    request.keyUri.size = sizeof(uri);

    /* 0 is not the enum's sole legal value 1 (UIExtensionAbility) */
    dialogInfo.abilityType = static_cast<OH_CertManager_AbilityType>(0);
    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request, TestResultCallback, nullptr),
        OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED);

    /* any value past the enum is rejected the same way */
    dialogInfo.abilityType = static_cast<OH_CertManager_AbilityType>(2);
    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request, TestResultCallback, nullptr),
        OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED);
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogEmptyKeyUri, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    (void)memset_s(&dialogInfo, sizeof(dialogInfo), 0, sizeof(dialogInfo));
    uint8_t name[] = "ext";
    dialogInfo.abilityName.data = name;
    dialogInfo.abilityName.size = sizeof(name);
    dialogInfo.abilityType = OH_CERTMANAGER_UKEY_AUTH_EXTENSION_ABILITY;
    OH_CertManager_UkeyAuthRequest request;
    (void)memset_s(&request, sizeof(request), 0, sizeof(request));
    request.timeoutDuration = DEFAULT_TIMEOUT_SEC;

    /* data NULL */
    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request, TestResultCallback, nullptr),
        OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED);

    /* size 0 (with a non-null buffer) */
    uint8_t uri[] = "uri";
    request.keyUri.data = uri;
    request.keyUri.size = 0;
    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request, TestResultCallback, nullptr),
        OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED);
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogKeyUriTooLarge, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    (void)memset_s(&dialogInfo, sizeof(dialogInfo), 0, sizeof(dialogInfo));
    uint8_t name[] = "ext";
    dialogInfo.abilityName.data = name;
    dialogInfo.abilityName.size = sizeof(name);
    dialogInfo.abilityType = OH_CERTMANAGER_UKEY_AUTH_EXTENSION_ABILITY;
    OH_CertManager_UkeyAuthRequest request;
    (void)memset_s(&request, sizeof(request), 0, sizeof(request));
    uint8_t uri[MAX_LEN_URI] = {0}; /* 256 bytes: the doc requires < 256 */
    request.keyUri.data = uri;
    request.keyUri.size = sizeof(uri);
    request.timeoutDuration = DEFAULT_TIMEOUT_SEC;

    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request, TestResultCallback, nullptr),
        OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED);
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogCustomDataTooLarge, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    (void)memset_s(&dialogInfo, sizeof(dialogInfo), 0, sizeof(dialogInfo));
    uint8_t name[] = "ext";
    dialogInfo.abilityName.data = name;
    dialogInfo.abilityName.size = sizeof(name);
    dialogInfo.abilityType = OH_CERTMANAGER_UKEY_AUTH_EXTENSION_ABILITY;
    OH_CertManager_UkeyAuthRequest request;
    (void)memset_s(&request, sizeof(request), 0, sizeof(request));
    uint8_t uri[] = "uri";
    request.keyUri.data = uri;
    request.keyUri.size = sizeof(uri);
    request.timeoutDuration = DEFAULT_TIMEOUT_SEC;
    uint8_t custom[CM_UKEY_AUTH_CUSTOM_DATA_MAX_SIZE + 1] = {0}; /* 2049: one past the max */
    request.customData.data = custom;
    request.customData.size = sizeof(custom);

    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request, TestResultCallback, nullptr),
        OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED);
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogCustomDataNullData, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    (void)memset_s(&dialogInfo, sizeof(dialogInfo), 0, sizeof(dialogInfo));
    uint8_t name[] = "ext";
    dialogInfo.abilityName.data = name;
    dialogInfo.abilityName.size = sizeof(name);
    dialogInfo.abilityType = OH_CERTMANAGER_UKEY_AUTH_EXTENSION_ABILITY;
    OH_CertManager_UkeyAuthRequest request;
    (void)memset_s(&request, sizeof(request), 0, sizeof(request));
    uint8_t uri[] = "uri";
    request.keyUri.data = uri;
    request.keyUri.size = sizeof(uri);
    request.timeoutDuration = DEFAULT_TIMEOUT_SEC;
    request.customData.data = nullptr; /* size > 0 with a null buffer */
    request.customData.size = 4;

    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request, TestResultCallback, nullptr),
        OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED);
}

/* ---------- argument pass-through and dialog-code mapping ---------- */

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogBoundaryValidArgumentsMapped, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    OH_CertManager_UkeyAuthRequest request;
    uint8_t name[ABILITY_NAME_MAX_LEN] = {0};
    uint8_t uri[MAX_LEN_URI - 1] = {0};
    uint8_t custom[CM_UKEY_AUTH_CUSTOM_DATA_MAX_SIZE] = {0};
    InitValidDialogArgs(dialogInfo, request, name, uri, custom);

    /* on the no-SA host the sync return is the mapped IPC failure (29700001);
     * on a live SA it is the mapped business result — either way a dialog code,
     * never a raw negative CMR_* inner code */
    int32_t ret = OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request,
        TestResultCallback, nullptr);
    EXPECT_TRUE(IsNdkDialogCode(ret));
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogAbsentCustomDataAccepted, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    OH_CertManager_UkeyAuthRequest request;
    uint8_t name[] = "ext";
    uint8_t uri[] = "uri";
    InitValidDialogArgsNoCustomData(dialogInfo, request, name, uri);

    /* customData {0, NULL} is the absent marker, not a validation error */
    int32_t ret = OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request,
        TestResultCallback, nullptr);
    EXPECT_TRUE(IsNdkDialogCode(ret));
    EXPECT_NE(ret, OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED);
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogTimeoutOutOfRangeNotRejected, TestSize.Level0)
{
    /* the SDK doc: out-of-range timeouts are clamped server-side (default
     * 300 s), so the wrapper must not reject them with 29700006 */
    const uint32_t timeouts[] = { 0, 1, 60, 179, 601, 0xffffffff };
    for (uint32_t timeout : timeouts) {
        OH_CertManager_UkeyAuthDialogInfo dialogInfo;
        OH_CertManager_UkeyAuthRequest request;
        uint8_t name[] = "ext";
        uint8_t uri[] = "uri";
        InitValidDialogArgsNoCustomData(dialogInfo, request, name, uri);
        request.timeoutDuration = timeout;
        int32_t ret = OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request,
            TestResultCallback, nullptr);
        EXPECT_NE(ret, OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED);
        EXPECT_TRUE(IsNdkDialogCode(ret));
    }
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogSyncFailureNeverInvokesCallback, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    OH_CertManager_UkeyAuthRequest request;
    uint8_t name[] = "ext";
    uint8_t uri[] = "uri";
    InitValidDialogArgsNoCustomData(dialogInfo, request, name, uri);

    /* inner API contract: on a sync failure the result callback never fires
     * (and the wrapper must release its callback context without a crash) */
    g_callbackInvoked = false;
    int32_t ret = OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request,
        RecordResultCallback, nullptr);
    if (ret != OH_CERTMANAGER_DIALOG_SUCCESS) {
        EXPECT_FALSE(g_callbackInvoked);
    }
}

/* ---------- test-twin seams: inner-API sync results and trampoline delivery ----------
 *
 * The twin of interfaces/kits/c/src/cm_dialog_api.c compiled into this
 * binary exposes the ForTest seams, so a no-SA host can still drive the two
 * paths the real IPC chain never reaches here: controlled sync returns of
 * the inner API (mapped-code folding of the sync return) and synchronous
 * firing of the result trampoline (mapped-code folding of the callback
 * resultCode, the null-context defensive path, the exactly-once context
 * ownership), plus context-allocation failure. */

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogInnerSyncSuccess, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    OH_CertManager_UkeyAuthRequest request;
    uint8_t name[] = "ext";
    uint8_t uri[] = "uri";
    InitValidDialogArgsNoCustomData(dialogInfo, request, name, uri);
    CmDialogApiSetInnerOpenerForTest(MockOpenUkeyAuthDialogForDriver);

    /* the inner API accepted the dialog: the wrapper reports success and
     * leaves the result to the (still pending) callback */
    g_mockSyncRet = CM_SUCCESS;
    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request,
        TestResultCallback, nullptr), OH_CERTMANAGER_DIALOG_SUCCESS);
    EXPECT_TRUE(g_mockInvoked);
    EXPECT_EQ(g_ndkCallbackCount, 0);
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogInnerSyncMappedCodes, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    OH_CertManager_UkeyAuthRequest request;
    uint8_t name[] = "ext";
    uint8_t uri[] = "uri";
    InitValidDialogArgsNoCustomData(dialogInfo, request, name, uri);
    CmDialogApiSetInnerOpenerForTest(MockOpenUkeyAuthDialogForDriver);

    /* mapped inner code: input parameter validation failed */
    g_mockSyncRet = CMR_DIALOG_ERROR_PARAMETER_VALIDATION_FAILED;
    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request,
        TestResultCallback, nullptr), OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED);

    /* mapped inner code: the provider did not report within the timeout */
    g_mockSyncRet = CMR_DIALOG_ERROR_UKEY_REPORT_TIMEOUT;
    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request,
        TestResultCallback, nullptr), OH_CERTMANAGER_DIALOG_OPERATION_TIMEOUT);

    /* mapped inner code: another dialog session is in progress */
    g_mockSyncRet = CMR_DIALOG_ERROR_UKEY_DIALOG_IN_PROGRESS;
    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request,
        TestResultCallback, nullptr), OH_CERTMANAGER_DIALOG_NOT_CONCURRENT_SUPPORT);

    /* identity entry: the SA may already deliver a mapped dialog code */
    g_mockSyncRet = OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED;
    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request,
        TestResultCallback, nullptr), OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED);

    /* unmapped inner code (IPC-layer failure) folds to the inner failure */
    g_mockSyncRet = CMR_ERROR_NULL_POINTER;
    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request,
        TestResultCallback, nullptr), OH_CERTMANAGER_DIALOG_INNER_FAILURE);

    EXPECT_EQ(g_ndkCallbackCount, 0); /* sync failures never deliver */
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogCallbackSuccessDeliveredOnce, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    OH_CertManager_UkeyAuthRequest request;
    uint8_t name[] = "ext";
    uint8_t uri[] = "uri";
    InitValidDialogArgsNoCustomData(dialogInfo, request, name, uri);
    CmDialogApiSetInnerOpenerForTest(MockOpenUkeyAuthDialogForDriver);

    int32_t marker = 0;
    g_mockFire = true;
    g_mockFireCode = CM_SUCCESS; /* accepted: 0 passes through unmapped */
    g_mockSyncRet = CM_SUCCESS;

    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request,
        CountingResultCallback, &marker), OH_CERTMANAGER_DIALOG_SUCCESS);
    EXPECT_EQ(g_ndkCallbackCount, 1);
    EXPECT_EQ(g_lastNdkResult, OH_CERTMANAGER_DIALOG_SUCCESS);
    EXPECT_EQ(g_lastCallerContext, &marker); /* callerContext rides along */
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogCallbackMapsResultCodes, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    OH_CertManager_UkeyAuthRequest request;
    uint8_t name[] = "ext";
    uint8_t uri[] = "uri";
    InitValidDialogArgsNoCustomData(dialogInfo, request, name, uri);
    CmDialogApiSetInnerOpenerForTest(MockOpenUkeyAuthDialogForDriver);

    g_mockFire = true;
    g_mockSyncRet = CM_SUCCESS;

    const int32_t innerCodes[] = {
        CMR_DIALOG_ERROR_UKEY_REPORT_TIMEOUT,          /* -1017: mapped */
        CMR_DIALOG_ERROR_PARAMETER_VALIDATION_FAILED,   /* -1014: mapped */
        CMR_ERROR_NULL_POINTER,                        /* -6: unmapped */
    };
    const int32_t ndkCodes[] = {
        OH_CERTMANAGER_DIALOG_OPERATION_TIMEOUT,
        OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED,
        OH_CERTMANAGER_DIALOG_INNER_FAILURE,
    };
    const size_t count = sizeof(innerCodes) / sizeof(innerCodes[0]);
    for (size_t i = 0; i < count; ++i) {
        g_mockFireCode = innerCodes[i];
        EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request,
            CountingResultCallback, nullptr), OH_CERTMANAGER_DIALOG_SUCCESS);
        EXPECT_EQ(g_lastNdkResult, ndkCodes[i]);
    }
    EXPECT_EQ(g_ndkCallbackCount, static_cast<int>(count)); /* exactly once per delivery */
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogCallbackNullUserDataDefensive, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    OH_CertManager_UkeyAuthRequest request;
    uint8_t name[] = "ext";
    uint8_t uri[] = "uri";
    InitValidDialogArgsNoCustomData(dialogInfo, request, name, uri);
    CmDialogApiSetInnerOpenerForTest(MockOpenUkeyAuthDialogForDriver);

    /* the trampoline gets a null context: the defensive path drops it
     * without invoking anything and without a crash; the mock absorbs the
     * real context and the wrapper frees it on the sync failure */
    g_mockFire = true;
    g_mockFireNullUserData = true;
    g_mockFireCode = CMR_DIALOG_ERROR_UKEY_REPORT_TIMEOUT;
    g_mockSyncRet = CMR_DIALOG_ERROR_UKEY_DIALOG_IN_PROGRESS;

    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request,
        CountingResultCallback, nullptr), OH_CERTMANAGER_DIALOG_NOT_CONCURRENT_SUPPORT);
    EXPECT_EQ(g_ndkCallbackCount, 0);
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogTrampolineNullCallbackSeam, TestSize.Level0)
{
    /* direct trampoline drive with a null callback in the context: the
     * defensive path frees the context without invoking anything */
    CmDialogApiFireResultCallbackForTest(nullptr, CMR_DIALOG_ERROR_UKEY_REPORT_TIMEOUT, nullptr);
    EXPECT_EQ(g_ndkCallbackCount, 0);

    /* the same seam with a real callback delivers the mapped code */
    CmDialogApiFireResultCallbackForTest(CountingResultCallback,
        CMR_DIALOG_ERROR_UKEY_REPORT_TIMEOUT, nullptr);
    EXPECT_EQ(g_ndkCallbackCount, 1);
    EXPECT_EQ(g_lastNdkResult, OH_CERTMANAGER_DIALOG_OPERATION_TIMEOUT);
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogFireSeamContextAllocFails, TestSize.Level0)
{
    /* the fire seam allocates through the same injectable allocator as the
     * wrapper: on allocation failure it must return without invoking the
     * callback (and without touching the null context) */
    CmDialogApiSetContextAllocForTest(FailingContextAlloc);
    CmDialogApiFireResultCallbackForTest(CountingResultCallback, CMR_DIALOG_ERROR_UKEY_REPORT_TIMEOUT,
        nullptr);
    EXPECT_EQ(g_ndkCallbackCount, 0);
}

HWTEST_F(CmOpenUkeyAuthDialogNdkTest, NdkOpenAuthDialogContextAllocFails, TestSize.Level0)
{
    OH_CertManager_UkeyAuthDialogInfo dialogInfo;
    OH_CertManager_UkeyAuthRequest request;
    uint8_t name[] = "ext";
    uint8_t uri[] = "uri";
    InitValidDialogArgsNoCustomData(dialogInfo, request, name, uri);
    CmDialogApiSetInnerOpenerForTest(MockOpenUkeyAuthDialogForDriver);
    CmDialogApiSetContextAllocForTest(FailingContextAlloc);

    /* the wrapper cannot build its callback context: inner failure, and
     * the inner API is never reached */
    EXPECT_EQ(OH_CertManager_OpenAuthDialogForUkeyProvider(&dialogInfo, &request,
        TestResultCallback, nullptr), OH_CERTMANAGER_DIALOG_INNER_FAILURE);
    EXPECT_FALSE(g_mockInvoked);
    EXPECT_EQ(g_ndkCallbackCount, 0);
}
