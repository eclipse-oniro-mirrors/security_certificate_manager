/*
 * Copyright (c) 2022-2026 Huawei Device Co., Ltd.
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

#include "cm_napi_dialog_common.h"

#include <cstring>
#include <unordered_map>
#include "securec.h"

#include "cm_log.h"
#include "cm_type.h"
#include "iservice_registry.h"
#include "bundle_mgr_proxy.h"
#include "system_ability_definition.h"
#include "accesstoken_kit.h"
#include "ipc_skeleton.h"

using namespace OHOS::Security::AccessToken;

#define BYTE_SHIFT_16           0x10
#define BYTE_SHIFT_8            0x08
#define BYTE_SHIFT_6            0x06
#define BASE64_URL_TABLE_SIZE   0x3F
#define BASE64_GROUP_NUM        3
#define BYTE_INDEX_ZONE         0
#define BYTE_INDEX_ONE          1
#define BYTE_INDEX_TWO          2
#define BYTE_INDEX_THREE        3
#define BASE64_PADDING          "="
#define BYTE_END_ONE            1
#define BYTE_END_TWO            2

static const char g_base64Table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
namespace CMNapi {
namespace {
static int32_t g_requestCode = 1;
static std::mutex g_requestCodeLock;
    
constexpr int CM_MAX_DATA_LEN = 0x6400000; // The maximum length is 100M
}  // namespace

static bool CheckBasicPermission(void)
{
    AccessTokenID tokenId = OHOS::IPCSkeleton::GetCallingTokenID();

    int result = AccessTokenKit::VerifyAccessToken(tokenId, "ohos.permission.ACCESS_CERT_MANAGER");
    if (result == PERMISSION_GRANTED) {
        return true;
    }

    return false;
}

void StartUIExtensionAbility(std::shared_ptr<CmUIExtensionRequestContext> asyncContext,
    OHOS::AAFwk::Want& want, std::shared_ptr<CmUIExtensionCallback> uiExtCallback)
{
    /*
     * Before starting the UIExtension, the permission is verified for interception.
     * The verification will be performed again in the process of starting the com.ohos.certmanager application.
     */
    if (!CheckBasicPermission()) {
        CM_LOG_E("not has basic permission");
        ThrowError(asyncContext->env, HAS_NO_PERMISSION, DIALOG_NO_PERMISSION_MSG,
            asyncContext->metricsReport.get());
        return;
    }

    CM_LOG_I("begin StartUIExtensionAbility");
    auto abilityContext = asyncContext->context;
    if (abilityContext == nullptr) {
        CM_LOG_E("abilityContext is null");
        ThrowError(asyncContext->env, PARAM_ERROR, "abilityContext is null",
            asyncContext->metricsReport.get());
        return;
    }
    auto uiContent = abilityContext->GetUIContent();
    if (uiContent == nullptr) {
        CM_LOG_E("uiContent is null");
        ThrowError(asyncContext->env, PARAM_ERROR, "uiContent is null",
            asyncContext->metricsReport.get());
        return;
    }

    OHOS::Ace::ModalUIExtensionCallbacks extensionCallbacks = {
        [uiExtCallback](int32_t releaseCode) { uiExtCallback->OnRelease(releaseCode); },
        [uiExtCallback](int32_t resultCode, const OHOS::AAFwk::Want& result) {
            uiExtCallback->OnResult(resultCode, result); },
        [uiExtCallback](const OHOS::AAFwk::WantParams& request) { uiExtCallback->OnReceive(request); },
        [uiExtCallback](int32_t errorCode, const std::string& name, const std::string& message) {
            uiExtCallback->OnError(errorCode, name, message); },
        [uiExtCallback](const std::shared_ptr<OHOS::Ace::ModalUIExtensionProxy>& uiProxy) {
            uiExtCallback->OnRemoteReady(uiProxy); },
        [uiExtCallback]() { uiExtCallback->OnDestroy(); }
    };

    OHOS::Ace::ModalUIExtensionConfig uiExtConfig;
    uiExtConfig.isProhibitBack = false;
    int32_t sessionId = uiContent->CreateModalUIExtension(want, extensionCallbacks, uiExtConfig);
    CM_LOG_I("end CreateModalUIExtension");
    if (sessionId == 0) {
        CM_LOG_E("CreateModalUIExtension failed");
        ThrowError(asyncContext->env, PARAM_ERROR, "CreateModalUIExtension failed",
            asyncContext->metricsReport.get());
        return;
    }
    uiExtCallback->SetSessionId(sessionId);
    return;
}

void StartUIAbility(std::shared_ptr<CmUIExtensionRequestContext> asyncContext,
    OHOS::AAFwk::Want& want, std::shared_ptr<CmUIExtensionCallback> uiExtCallback)
{
    if (!CheckBasicPermission()) {
        CM_LOG_E("not has basic permission");
        ThrowError(asyncContext->env, HAS_NO_PERMISSION, DIALOG_NO_PERMISSION_MSG,
            asyncContext->metricsReport.get());
        return;
    }
    CM_LOG_I("begin StartUIAbility");
    auto abilityContext = asyncContext->context;
    if (abilityContext == nullptr) {
        CM_LOG_E("get abilityContext failed");
        ThrowError(asyncContext->env, PARAM_ERROR, "abilityContext is null", asyncContext->metricsReport.get());
        return;
    }

    OHOS::AbilityRuntime::RuntimeTask task = [uiExtCallback](
        const int32_t resultCode, const OHOS::AAFwk::Want& result, bool isInner) {
            uiExtCallback->OnResult(resultCode, result);
        };
    {
        std::lock_guard<std::mutex> lock(g_requestCodeLock);
        if (g_requestCode <= 0) {
            g_requestCode = 1;
        }
        int32_t ret = abilityContext->StartAbilityForResult(want, g_requestCode++, std::move(task));
        if (ret != CM_SUCCESS) {
            CM_LOG_I("StartUIAbility error, code: %d", ret);
            ThrowError(asyncContext->env, DIALOG_ERROR_INSTALL_FAILED, "Start uiAbility failed",
                asyncContext->metricsReport.get());
        }
    }
    return;
}

static std::string EncodeBase64(const uint8_t *indata, const uint32_t length)
{
    std::string encodeStr("");
    if (indata == nullptr) {
        CM_LOG_E("input param is invalid");
        return encodeStr;
    }
    int i = 0;
    while (i < static_cast<int>(length)) {
        unsigned int octeta = i < static_cast<int>(length) ? *(indata + (i++)) : 0;
        unsigned int octetb = i < static_cast<int>(length) ? *(indata + (i++)) : 0;
        unsigned int octetc = i < static_cast<int>(length) ? *(indata + (i++)) : 0;

        unsigned int triple = (octeta << BYTE_SHIFT_16) + (octetb << BYTE_SHIFT_8) + octetc;

        encodeStr += g_base64Table[(triple >> BYTE_INDEX_THREE * BYTE_SHIFT_6) & BASE64_URL_TABLE_SIZE];
        encodeStr += g_base64Table[(triple >> BYTE_INDEX_TWO   * BYTE_SHIFT_6) & BASE64_URL_TABLE_SIZE];
        encodeStr += g_base64Table[(triple >> BYTE_INDEX_ONE   * BYTE_SHIFT_6) & BASE64_URL_TABLE_SIZE];
        encodeStr += g_base64Table[(triple >> BYTE_INDEX_ZONE  * BYTE_SHIFT_6) & BASE64_URL_TABLE_SIZE];
    }

    switch (BASE64_GROUP_NUM - (i % BASE64_GROUP_NUM)) {
        case BYTE_END_TWO:
            encodeStr.replace(encodeStr.length() - BYTE_END_TWO, 1, BASE64_PADDING);
            encodeStr.replace(encodeStr.length() - BYTE_END_ONE, 1, BASE64_PADDING);
            break;
        case BYTE_END_ONE:
            encodeStr.replace(encodeStr.length() - BYTE_END_ONE, 1, BASE64_PADDING);
            break;
        default:
            break;
    }
    return encodeStr;
}

bool ParseCmUIAbilityContextReq(
    napi_env env, const napi_value& obj, std::shared_ptr<OHOS::AbilityRuntime::AbilityContext>& abilityContext)
{
    bool stageMode = false;
    napi_status status = OHOS::AbilityRuntime::IsStageContext(env, obj, stageMode);
    if (status != napi_ok || !stageMode) {
        CM_LOG_E("not stage mode");
        return false;
    }

    auto context = OHOS::AbilityRuntime::GetStageModeContext(env, obj);
    if (context == nullptr) {
        CM_LOG_E("get context failed");
        return false;
    }

    abilityContext = OHOS::AbilityRuntime::Context::ConvertTo<OHOS::AbilityRuntime::AbilityContext>(context);
    if (abilityContext == nullptr) {
        CM_LOG_E("get abilityContext failed");
        return false;
    }
    CM_LOG_I("end ParseUIAbilityContextReq");
    return true;
}

napi_value ParseUint32(napi_env env, napi_value object, uint32_t &store)
{
    napi_valuetype type;
    napi_typeof(env, object, &type);
    if (type != napi_number) {
        CM_LOG_E("param type is not number");
        return nullptr;
    }
    uint32_t temp = 0;
    if (napi_get_value_uint32(env, object, &temp) != napi_ok) {
        CM_LOG_E("failed to get uint value");
        return nullptr;
    }
    store = temp;
    return GetInt32(env, 0);
}

napi_value ParseBoolean(napi_env env, napi_value object, bool &status)
{
    napi_valuetype type;
    napi_typeof(env, object, &type);
    if (type != napi_boolean) {
        CM_LOG_E("param type is not bool");
        return nullptr;
    }
    bool temp = false;
    if (napi_get_value_bool(env, object, &temp) != napi_ok) {
        CM_LOG_E("failed to get bool value");
        return nullptr;
    }
    status = temp;
    return GetInt32(env, 0);
}

int32_t ParseString(napi_env env, napi_value obj, CmBlob *&blob)
{
    napi_valuetype type = napi_undefined;
    napi_status status = napi_typeof(env, obj, &type);
    if (status != napi_ok || type != napi_string) {
        CM_LOG_E("the type of param is not string");
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    size_t length = 0;
    status = napi_get_value_string_utf8(env, obj, nullptr, 0, &length);
    if (status != napi_ok) {
        GET_AND_THROW_LAST_ERROR((env));
        CM_LOG_E("could not get string length");
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    if (length == 0) {
        CM_LOG_E("input string length is 0", length);
        return CMR_ERROR_INVALID_ARGUMENT_LENGTH_ZERO;
    }

    if (length > CM_MAX_DATA_LEN) {
        CM_LOG_E("input string length too large, length: %d", length);
        return CMR_ERROR_INVALID_ARGUMENT_LENGTH_TOO_LARGE;
    }

    char *data = static_cast<char *>(CmMalloc(length + 1));
    if (data == nullptr) {
        napi_throw_error(env, nullptr, "could not alloc memory");
        CM_LOG_E("could not alloc memory");
        return CMR_ERROR_MALLOC_FAIL;
    }
    (void)memset_s(data, length + 1, 0, length + 1);

    size_t res = 0;
    status = napi_get_value_string_utf8(env, obj, data, length + 1, &res);
    if (status != napi_ok) {
        CmFree(data);
        GET_AND_THROW_LAST_ERROR((env));
        CM_LOG_E("could not get string");
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    blob = static_cast<CmBlob *>(CmMalloc(sizeof(CmBlob)));
    if (blob == nullptr) {
        CmFree(data);
        napi_throw_error(env, nullptr, "could not alloc memory");
        CM_LOG_E("could not alloc memory");
        return CMR_ERROR_MALLOC_FAIL;
    }
    blob->data = reinterpret_cast<uint8_t *>(data);
    blob->size = static_cast<uint32_t>((length + 1) & UINT32_MAX);

    return CM_SUCCESS;
}

napi_value GetUint8ArrayToBase64Str(napi_env env, napi_value object, std::string &certArray)
{
    napi_typedarray_type arrayType;
    napi_value arrayBuffer = nullptr;
    size_t length = 0;
    size_t offset = 0;
    void *certData = nullptr;

    napi_status status = napi_get_typedarray_info(
        env, object, &arrayType, &length, static_cast<void **>(&certData), &arrayBuffer, &offset);
    if (arrayType != napi_uint8_array) {
        return nullptr;
    }
    if (status != napi_ok) {
        CM_LOG_E("the type of param is not uint8_array");
        return nullptr;
    }
    if (length > CM_MAX_DATA_LEN) {
        CM_LOG_E("certData is too large, length = %x", length);
        return nullptr;
    }
    uint8_t *data = nullptr;
    if (length == 0) {
        CM_LOG_D("The memory length created is only 1 Byte");
        // The memory length created is only 1 Byte
        data = static_cast<uint8_t *>(CmMalloc(1));
    } else {
        data = static_cast<uint8_t *>(CmMalloc(length));
    }
    if (data == nullptr) {
        CM_LOG_E("Malloc failed");
        return nullptr;
    }
    (void)memset_s(data, length, 0, length);
    if (memcpy_s(data, length, certData, length) != EOK) {
        CmFree(data);
        CM_LOG_E("memcpy_s fail, length = %x", length);
        return nullptr;
    }
    std::string encode = EncodeBase64(data, length);
    certArray = encode;
    CmFree(data);
    return GetInt32(env, 0);
}

napi_value GetCertTypeArray(napi_env env, napi_value object, std::vector<int32_t> &certTypes)
{
    bool isArray = false;
    napi_status status = napi_is_array(env, object, &isArray);
    if ((status != napi_ok) || (!isArray)) {
        CM_LOG_E("object is not array");
        return nullptr;
    }
    uint32_t length = 0;
    status = napi_get_array_length(env, object, &length);
    if (status != napi_ok || length == 0) {
        CM_LOG_E("failed to get length");
        return nullptr;
    }

    for (uint32_t i = 0; i < length; ++i) {
        napi_value element = nullptr;
        if (napi_get_element(env, object, i, &element) != napi_ok) {
            CM_LOG_E("failed to get %u-th element", i);
            return nullptr;
        }
        uint32_t certType = 0;
        if (ParseUint32(env, element, certType)== nullptr) {
            return nullptr;
        }
        
        if (certType < CREDENTIAL_USER || certType > CREDENTIAL_UKEY) {
            CM_LOG_E("certtype is invalid");
            return nullptr;
        }
        certTypes.push_back(static_cast<int32_t>(certType));
    }
    return GetInt32(env, 0);
}

static const char *GetJsErrorMsg(int32_t errCode)
{
    auto iter = DIALOG_CODE_TO_MSG_MAP.find(errCode);
    if (iter != DIALOG_CODE_TO_MSG_MAP.end()) {
        return (iter->second).c_str();
    }
    return DIALOG_GENERIC_MSG.c_str();
}

int32_t TranformErrorCode(int32_t errorCode)
{
    auto iter = DIALOG_CODE_TO_JS_CODE_MAP.find(errorCode);
    if (iter != DIALOG_CODE_TO_JS_CODE_MAP.end()) {
        return iter->second;
    }
    return DIALOG_ERROR_GENERIC;
}

// JS error descriptions below mirror the @throws annotations in
// @ohos.security.certManagerDialog.d.ts. They are used only for the
// error log emitted right before a BusinessError is thrown to JS; the code and
// message carried by the thrown error are unchanged.
namespace {
struct JsErrorDescription {
    int32_t code;
    const char *description;
};

// Text shared by every interface that documents the code.
const JsErrorDescription JS_ERROR_DESCRIPTIONS[] = {
    { 201,
      "Permission verification failed. The application does not have the permission required "
        "to call the API." }, // HAS_NO_PERMISSION
    { 401,
      "Parameter error. Possible causes: 1. Mandatory parameters are left unspecified; 2. Incorrect "
        "parameter types; 3. Parameter verification failed." }, // PARAM_ERROR
    { 801,
      "Capability not supported because the certificate management "
        "application hap is not preinstalled in the system." }, // DIALOG_ERROR_CAPABILITY_NOT_SUPPORTED
    { 29700001,
      "Internal error. Possible causes: 1. IPC communication failed; 2. Memory operation "
        "error; 3. File operation error. Please try again." }, // DIALOG_ERROR_GENERIC
    { 29700002,
      "The user cancels the authentication operation or operation timed out." }, // DIALOG_ERROR_OPERATION_CANCELED
    { 29700003,
      "Show the certificate detail dialog failed, such as the certificate is in an "
        "invalid format." }, // DIALOG_ERROR_INSTALL_FAILED
    { 29700004,
      "For security purposes, the current device does not support this API." }, // DIALOG_ERROR_NOT_SUPPORTED
    { 29700005,
      "The operation does not comply with the device security policy, "
        "such as the device does not allow users to manage the CA "
        "certificate of the global user." }, // DIALOG_ERROR_NOT_COMPLY_SECURITY_POLICY
    { 29700006,
      "Indicates that the input parameters validation failed. For "
        "example, the parameter format is incorrect or the value range "
        "is invalid." }, // DIALOG_ERROR_PARAMETER_VALIDATION_FAILED
    { 29700007,
      "No available certificate for authorization. Possible causes: 1. No "
        "certificate matches the filter criteria; 2. All certificates have "
        "been deleted." }, // DIALOG_ERROR_NO_AVAILABLE_CERTIFICATE
    { 29700008, "The keystore file password is incorrect." }, // DIALOG_ERROR_KEYSTORE_PWD_INCORRECT
    { 29700009,
      "The operation in the Ukey authentication dialog box timed out." }, // DIALOG_ERROR_UKEY_AUTH_REPORT_TIMEOUT
    { 29700010,
      "The Ukey authentication dialog box cannot be opened concurrently. "
        "Please try again later." }, // DIALOG_ERROR_UKEY_DIALOG_IN_PROGRESS
};

// Interface-specific texts that differ from the shared text of the code.
struct InterfaceJsErrorDescription {
    const char *interfaceName;
    int32_t code;
    const char *description;
};

const InterfaceJsErrorDescription INTERFACE_JS_ERROR_DESCRIPTIONS[] = {
    { "openAuthorizeDialog", 401,
      "Parameter error. Possible causes: 1. A mandatory parameter is left unspecified; 2. Incorrect "
        "parameter type; 3. Parameter verification failed." }, // PARAM_ERROR
    { "openAuthDialogForUkeyProvider", 29700001,
      "The certificate manager service processing failed. Possible causes: 1. IPC "
        "communication failed; 2. Memory operation error; 3. File operation error. Please "
        "try again." }, // DIALOG_ERROR_GENERIC
    { "openAuthDialogForUkeyProvider", 29700002,
      "The user cancels the authentication operation." }, // DIALOG_ERROR_OPERATION_CANCELED
    { "openAuthorizeDialog", 29700002, "The user cancels the authorization." }, // DIALOG_ERROR_OPERATION_CANCELED
    { "openInstallCertificateDialog", 29700002,
      "The user cancels the installation operation." }, // DIALOG_ERROR_OPERATION_CANCELED
    { "openUninstallCertificateDialog", 29700002,
      "The user cancels the uninstallation operation." }, // DIALOG_ERROR_OPERATION_CANCELED
    { "openAuthDialogForUkeyProvider", 29700003,
      "The authentication operation failed, such as: The USB key certificate does "
        "not exist. The USB key status is abnormal. Please ask the user to check the "
        "status of the Ukey." }, // DIALOG_ERROR_INSTALL_FAILED
    { "openInstallCertificateDialog", 29700003,
      "The user install certificate failed in the certificate manager dialog, such "
        "as the certificate is in an invalid format." }, // DIALOG_ERROR_INSTALL_FAILED
    { "openUkeyAuthDialog", 29700003,
      "The authentication operation failed, such as: The USB key certificate does "
        "not exist. The USB key status is abnormal. Please ask the user to check the "
        "status of the Ukey. The Ukey authentication dialog box cannot be opened "
        "concurrently. Please try again later." }, // DIALOG_ERROR_INSTALL_FAILED
    { "openUninstallCertificateDialog", 29700003,
      "The user uninstall certificate failed in the certificate manager dialog, "
        "such as the certificate uri is not exist." }, // DIALOG_ERROR_INSTALL_FAILED
    { "openCertificateDetailDialog", 29700004,
      "The API is not supported on this device." }, // DIALOG_ERROR_NOT_SUPPORTED
    { "openAuthDialogForUkeyProvider", 29700005,
      "The operation does not comply with the device security policy. "
        "Only the PC/2in1 device can open the dialog box of the "
        "UkeyAuthExtensionAbility type." }, // DIALOG_ERROR_NOT_COMPLY_SECURITY_POLICY
    { "openAuthorizeDialog", 29700006,
      "Indicates that the input parameters validation failed. for "
        "example, the parameter format is incorrect or the value range "
        "is invalid." }, // DIALOG_ERROR_PARAMETER_VALIDATION_FAILED
};

const char *FindJsErrorDescription(const char *interfaceName, int32_t code)
{
    if (interfaceName != nullptr) {
        for (const auto &specific : INTERFACE_JS_ERROR_DESCRIPTIONS) {
            if (specific.code == code && strcmp(specific.interfaceName, interfaceName) == 0) {
                return specific.description;
            }
        }
    }
    for (const auto &shared : JS_ERROR_DESCRIPTIONS) {
        if (shared.code == code) {
            return shared.description;
        }
    }
    return nullptr;
}
} // namespace

// Description logged right before an error is thrown to JS: the @throws text
// documented for the calling interface and code, falling back to the shared text
// of the code and finally to the message that is actually thrown.
static const char *GetThrownJsErrorDescription(
    const OHOS::Security::CertManager::CmMetricsReport *metricsReport,
    int32_t errorCode, const char *errMsg, const char *&interfaceName)
{
    interfaceName = "unknown";
    const char *description = nullptr;
    if (metricsReport != nullptr) {
        interfaceName = metricsReport->GetInterfaceName().c_str();
        description = FindJsErrorDescription(interfaceName, errorCode);
    }
    if (description == nullptr) {
        description = FindJsErrorDescription(nullptr, errorCode);
    }
    if (description == nullptr) {
        description = errMsg;
    }
    return description;
}

napi_value GenerateBusinessError(napi_env env, int32_t errorCode,
    OHOS::Security::CertManager::CmMetricsReport *metricsReport)
{
    const char *errorMessage = GetJsErrorMsg(errorCode);
    if (errorMessage == nullptr) {
        return nullptr;
    }

    napi_value code = nullptr;
    int32_t outputCode = TranformErrorCode(errorCode);
    const char *interfaceName = nullptr;
    const char *errorDescription = GetThrownJsErrorDescription(metricsReport, outputCode, errorMessage,
        interfaceName);
    CM_LOG_E("interface: %s, errorCode: %d, errorDescription: %s, nativeErrorCode: %d",
        interfaceName, outputCode, errorDescription, errorCode);
    NAPI_CALL(env, napi_create_int32(env, outputCode, &code));
    napi_value message = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, errorMessage, NAPI_AUTO_LENGTH, &message));

    napi_value businessErrorMsg = nullptr;
    NAPI_CALL(env, napi_create_error(env, nullptr, message, &businessErrorMsg));
    NAPI_CALL(env, napi_set_named_property(env, businessErrorMsg, BUSINESS_ERROR_PROPERTY_CODE.c_str(), code));
    // Auto-record the histogram on the error path: when metricsReport is provided,
    // emit Finish immediately so callers do not need to repeat the work after
    // returning nullptr. The reported value is the JS-side ErrorCode, matching
    // the JS contract.
    if (metricsReport != nullptr) {
        metricsReport->Finish(outputCode);
    }
    return businessErrorMsg;
}

void ThrowError(napi_env env, int32_t errorCode, const std::string errMsg,
    OHOS::Security::CertManager::CmMetricsReport *metricsReport)
{
    const char *interfaceName = nullptr;
    const char *errorDescription = GetThrownJsErrorDescription(metricsReport, errorCode, errMsg.c_str(),
        interfaceName);
    CM_LOG_E("interface: %s, errorCode: %d, errorDescription: %s", interfaceName, errorCode, errorDescription);
    napi_value paramsError = nullptr;
    napi_value outCode = nullptr;
    napi_value message = nullptr;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, errorCode, &outCode));
    NAPI_CALL_RETURN_VOID(env, napi_create_string_utf8(env, errMsg.c_str(), NAPI_AUTO_LENGTH, &message));
    NAPI_CALL_RETURN_VOID(env, napi_create_error(env, nullptr, message, &paramsError));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, paramsError,
        BUSINESS_ERROR_PROPERTY_CODE.c_str(), outCode));
    NAPI_CALL_RETURN_VOID(env, napi_throw(env, paramsError));
    // Auto-record the histogram on the error path: when metricsReport is provided,
    // emit Finish immediately so callers do not need to repeat the work after
    // returning nullptr.
    if (metricsReport != nullptr) {
        metricsReport->Finish(errorCode);
    }
}

void ThrowBusinessError(napi_env env, int32_t errorCode,
    OHOS::Security::CertManager::CmMetricsReport *metricsReport)
{
    const char *errorMessage = GetJsErrorMsg(errorCode);
    if (errorMessage == nullptr) {
        return;
    }
    int32_t outputCode = TranformErrorCode(errorCode);
    ThrowError(env, outputCode, errorMessage, metricsReport);
}

void GeneratePromise(napi_env env, napi_deferred deferred, int32_t resultCode,
    napi_value *result, int32_t length)
{
    if (length < RESULT_NUMBER) {
        return;
    }
    if (resultCode == CM_SUCCESS) {
        NAPI_CALL_RETURN_VOID(env, napi_resolve_deferred(env, deferred, result[1]));
    } else {
        NAPI_CALL_RETURN_VOID(env, napi_reject_deferred(env, deferred, result[0]));
    }
}

static OHOS::sptr<OHOS::AppExecFwk::IBundleMgr> GetBundleMgrProxy()
{
    auto systemAbilityManager = OHOS::SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (!systemAbilityManager) {
        CM_LOG_E("fail to get system ability mgr.");
        return nullptr;
    }

    auto remoteObject = systemAbilityManager->GetSystemAbility(OHOS::BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    if (!remoteObject) {
        CM_LOG_E("fail to get bundle manager proxy.");
        return nullptr;
    }
    return OHOS::iface_cast<OHOS::AppExecFwk::IBundleMgr>(remoteObject);
}

static int32_t GetCallerBundleInfo(OHOS::AppExecFwk::BundleInfo &bundleInfo)
{
    OHOS::sptr<OHOS::AppExecFwk::IBundleMgr> bundleMgrProxy = GetBundleMgrProxy();
    if (bundleMgrProxy == nullptr) {
        CM_LOG_E("Failed to get bundle manager proxy.");
        return CM_FAILURE;
    }

    int32_t flags = static_cast<int32_t>(OHOS::AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_DEFAULT) |
        static_cast<int32_t>(OHOS::AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION) |
        static_cast<int32_t>(OHOS::AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE) |
        static_cast<int32_t>(OHOS::AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ABILITY);
    int32_t resCode = bundleMgrProxy->GetBundleInfoForSelf(flags, bundleInfo);
    if (resCode != CM_SUCCESS) {
        CM_LOG_E("Failed to get bundleInfo, resCode is %d", resCode);
        return CM_FAILURE;
    }
    return CM_SUCCESS;
}

bool IsParamNull(napi_env env, napi_value obj)
{
    napi_valuetype valueType = napi_undefined;
    napi_status status = napi_typeof(env, obj, &valueType);
    if (status != napi_ok) {
        CM_LOG_E("Failed to get object type");
        return true;
    }
    if (valueType == napi_null) {
        CM_LOG_E("the type of param is null");
        return true;
    }
    return false;
}

int32_t GetCallerLabelNameFromContext(
    const std::shared_ptr<CmUIExtensionRequestContext> &asyncContext)
{
    if (asyncContext == nullptr || asyncContext->context == nullptr) {
        CM_LOG_E("invalid param");
        return CM_FAILURE;
    }
    OHOS::AppExecFwk::BundleInfo bundleInfo;
    if (GetCallerBundleInfo(bundleInfo) != CM_SUCCESS) {
        CM_LOG_E("Failed to get caller bundleInfo");
        return CM_FAILURE;
    }

    auto resMgr = asyncContext->context->GetResourceManager();
    if (resMgr == nullptr) {
        CM_LOG_E("context get resourcemanager faild");
        return CMR_ERROR_NULL_POINTER;
    }

    int32_t resCode = resMgr->GetStringById(bundleInfo.applicationInfo.labelId,
        asyncContext->labelName);
    if (resCode != CM_SUCCESS) {
        CM_LOG_E("getStringById is faild, resCode is %d", resCode);
        return CM_FAILURE;
    }
    return CM_SUCCESS;
}

int32_t ParseStringArray(napi_env env, napi_value object, std::vector<std::string> &stringVector)
{
    bool isArray = false;
    napi_status status = napi_is_array(env, object, &isArray);
    if ((status != napi_ok) || (!isArray)) {
        CM_LOG_E("object is not array");
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    uint32_t length = 0;
    status = napi_get_array_length(env, object, &length);
    if (status != napi_ok) {
        CM_LOG_E("failed to get length");
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    if (length == 0) {
        CM_LOG_I("get length is 0");
        return CM_SUCCESS;
    }

    for (uint32_t i = 0; i < length; ++i) {
        napi_value element = nullptr;
        if (napi_get_element(env, object, i, &element) != napi_ok) {
            CM_LOG_E("failed to get %u-th element", i);
            return CMR_ERROR_INVALID_ARGUMENT;
        }
        CmBlob *stringBlob = nullptr;
        int32_t ret = ParseString(env, element, stringBlob);
        if (ret == CMR_ERROR_INVALID_ARGUMENT_LENGTH_ZERO) {
            stringVector.push_back("");
            continue;
        }
        if (ret != CM_SUCCESS) {
            return CMR_ERROR_INVALID_ARGUMENT;
        }
        std::string stringValue = "";
        if (stringBlob->size > 1) {
            stringValue.assign(reinterpret_cast<const char*>(stringBlob->data), stringBlob->size - 1);
        }
        
        stringVector.push_back(stringValue);
        CM_FREE_PTR(stringBlob->data);
        CM_FREE_PTR(stringBlob);
    }
    return CM_SUCCESS;
}

int32_t ParseListUint8Array(napi_env env, napi_value object, std::vector<std::string> &base64Vector)
{
    bool isArray = false;
    napi_status status = napi_is_array(env, object, &isArray);
    if ((status != napi_ok) || (!isArray)) {
        CM_LOG_E("object is not array");
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    uint32_t length = 0;
    status = napi_get_array_length(env, object, &length);
    if (status != napi_ok) {
        CM_LOG_E("failed to get length");
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    if (length == 0) {
        CM_LOG_I("get length is 0");
        return CM_SUCCESS;
    }

    for (uint32_t i = 0; i < length; ++i) {
        napi_value element = nullptr;
        if (napi_get_element(env, object, i, &element) != napi_ok) {
            CM_LOG_E("failed to get %u-th element", i);
            return CMR_ERROR_INVALID_ARGUMENT;
        }
        std::string stringValue = "";
        if (GetUint8ArrayToBase64Str(env, element, stringValue) == nullptr) {
            CM_LOG_E("failed to parse %u-th element", i);
        }
        base64Vector.push_back(stringValue);
    }
    return CM_SUCCESS;
}

int32_t CheckSyscapReturnVoid(napi_env env, napi_value *result)
{
    if (env == nullptr) {
        CM_LOG_E("check env is nullptr.");
        return CM_FAILURE;
    }
    if (IsSupportDialogSyscap()) {
        return CM_SUCCESS;
    }
    CM_LOG_E("capability not supported.");
    napi_handle_scope scope = nullptr;
    napi_open_handle_scope(env, &scope);
    napi_status status;
    do {
        napi_deferred deferred = nullptr;
        if ((status = napi_create_promise(env, &deferred, result)) != napi_ok || deferred == nullptr) {
            CM_LOG_E("failed to create promise. ret = %d", static_cast<int32_t>(status));
            break;
        }
        napi_value args = nullptr;
        if ((status = napi_get_null(env, &args)) != napi_ok || args == nullptr) {
            CM_LOG_E("failed to get null. ret = %d", static_cast<int32_t>(status));
            break;
        }
        if ((status = napi_resolve_deferred(env, deferred, args)) != napi_ok) {
            CM_LOG_E("failed to resolve promise. ret = %d", static_cast<int32_t>(status));
            break;
        }
    } while (0);
    if (status != napi_ok) {
        ThrowError(env, DIALOG_ERROR_GENERIC, DIALOG_GENERIC_MSG);
    }
    if (scope != nullptr) {
        napi_close_handle_scope(env, scope);
    }
    return CM_FAILURE;
}

int32_t CheckSyscapThrowError(napi_env env)
{
    if (env == nullptr) {
        CM_LOG_E("check env is nullptr.");
        return CM_FAILURE;
    }
    if (IsSupportDialogSyscap()) {
        return CM_SUCCESS;
    }
    CM_LOG_E("capability not supported.");
    ThrowError(env, DIALOG_ERROR_CAPABILITY_NOT_SUPPORTED, CAPABILITY_NOT_SUPPORTED_MSG);
    return CM_FAILURE;
}
}  // namespace CertManagerNapi
