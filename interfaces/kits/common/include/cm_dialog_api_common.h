/*
 * Copyright (c) 2025-2026 Huawei Device Co., Ltd.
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

#ifndef CM_DIALOG_API_COMMON_H
#define CM_DIALOG_API_COMMON_H

#include <string>
#include "cm_type.h"
#include "ability_context.h"
#include "iservice_registry.h"
#include "system_ability_definition.h"

/* ROM optimization: header constants below use hidden visibility + inline
 * (C++17) so each shared object keeps a single deduplicated copy without
 * exporting mangled symbol names into .dynsym/.dynstr (which would grow
 * the dynamic symbol tables of every embedding module). */
#ifndef CM_HIDDEN_INLINE
#define CM_HIDDEN_INLINE __attribute__((visibility("hidden"))) inline
#endif

namespace OHOS::Security::CertManager::Dialog {
using namespace OHOS::AbilityRuntime;

enum ErrorCode {
    SUCCESS = 0,
    HAS_NO_PERMISSION = 201,
    NOT_SYSTEM_APP = 202,
    PARAM_ERROR = 401,
    DIALOG_ERROR_CAPABILITY_NOT_SUPPORTED = 801,
    DIALOG_ERROR_GENERIC = 29700001,
    DIALOG_ERROR_OPERATION_CANCELED = 29700002,
    DIALOG_ERROR_INSTALL_FAILED = 29700003,
    DIALOG_ERROR_NOT_SUPPORTED = 29700004,
    DIALOG_ERROR_NOT_COMPLY_SECURITY_POLICY = 29700005,
    DIALOG_ERROR_PARAMETER_VALIDATION_FAILED = 29700006,
    DIALOG_ERROR_NO_AVAILABLE_CERTIFICATE = 29700007,
    DIALOG_ERROR_KEYSTORE_PWD_INCORRECT = 29700008,
    DIALOG_ERROR_UKEY_AUTH_REPORT_TIMEOUT = 29700009,
    DIALOG_ERROR_UKEY_DIALOG_IN_PROGRESS = 29700010,
};
CM_HIDDEN_INLINE const std::string DIALOG_NO_PERMISSION_MSG = "the caller has no permission";
CM_HIDDEN_INLINE const std::string DIALOG_INVALID_PARAMS_MSG = "the input parameters is invalid";
CM_HIDDEN_INLINE const std::string DIALOG_UI_CONTENT_NOT_READY_MSG =
    "Parameter error. The UI content of the context is not ready. "
    "Call this API after loadContent succeeds in onWindowStageCreate.";
CM_HIDDEN_INLINE const std::string DIALOG_GENERIC_MSG = "There is an internal error. Possible causes: "
    "1.IPC communication failed. 2.Memory operation error.";
CM_HIDDEN_INLINE const std::string DIALOG_OPERATION_CANCELS_MSG = "the user cancels the installation operation";
CM_HIDDEN_INLINE const std::string DIALOG_INSTALL_FAILED_MSG = "the user install certificate failed"
    " in the certificate manager dialog";
CM_HIDDEN_INLINE const std::string DIALOG_NOT_SUPPORTED_MSG = "the API is not supported on this device";

CM_HIDDEN_INLINE const std::string DIALOG_OPERATION_FAILED_MSG = "the user operation failed "
    "in the certification manager dialog: ";
CM_HIDDEN_INLINE const std::string PARSE_CERT_FAILED_MSG = "parse the certificate failed.";
CM_HIDDEN_INLINE const std::string ADVANCED_SECURITY_MSG = "the device enters advanced security mode.";
CM_HIDDEN_INLINE const std::string INCORRECT_FORMAT_MSG = "the certificate is in an invalid format.";
CM_HIDDEN_INLINE const std::string MAX_QUANTITY_REACHED_MSG = "the number of certificates or credentials "
    "reaches the maxinum allowed.";
CM_HIDDEN_INLINE const std::string SA_INTERNAL_ERROR_MSG = "sa internal error.";
CM_HIDDEN_INLINE const std::string NOT_EXIST_MSG = "the certificate dose not exist.";
CM_HIDDEN_INLINE const std::string NOT_ENTERPRISE_DEVICE_MSG =
    "The operation does not comply with the device security policy,"
    "such as the device does not allow users to manage the ca certificate of the global user.";
CM_HIDDEN_INLINE const std::string CAPABILITY_NOT_SUPPORTED_MSG = "the capability not supported.";
CM_HIDDEN_INLINE const std::string NO_AVAILABLE_CERTIFICATE_MSG = "no available certificate for authorization.";
CM_HIDDEN_INLINE const std::string KEYSTORE_PWD_INCORRECT_MSG = "the keystore file password is incorrect.";
CM_HIDDEN_INLINE const std::string START_UIABILITY_FAILED_MSG = "start uiAbility failed.";
CM_HIDDEN_INLINE const std::string UKEY_AUTH_REPORT_TIMEOUT_MSG =
    "the ukey driver did not report the auth result within the timeout.";
CM_HIDDEN_INLINE const std::string UKEY_DIALOG_IN_PROGRESS_MSG =
    "another ukey pin auth dialog is already in progress.";
/* Refined messages (spec v4 D22/D25: -1019 -> 29700003, -1020 -> 29700005) */
CM_HIDDEN_INLINE const std::string UKEY_NOT_REGISTERED_MSG =
    "the authentication operation failed: "
    "no ukey driver pin dialog is registered for the key uri.";
CM_HIDDEN_INLINE const std::string UKEY_UIABILITY_NOT_SUPPORTED_MSG =
    "the authentication operation failed: "
    "the ukey driver's pin dialog ability is of UIAbility type, which is not supported.";
CM_HIDDEN_INLINE const std::string UKEY_NOT_PC_DEVICE_MSG =
    "the operation does not comply with the device security policy: "
    "the ukey uiextension pin dialog requires a pc device or pc mode.";

CM_HIDDEN_INLINE const std::string CERT_MGR_DIALOG_SYSCAP = "SystemCapability.Security.CertificateManagerDialog";
CM_HIDDEN_INLINE const std::string CONST_NAME_DEVICETYPE = "const.product.devicetype";
CM_HIDDEN_INLINE const std::string CONST_NAME_ENABLE_CA_DIALOG = "const.certManager.enableOpenCACertDialog";
CM_HIDDEN_INLINE const std::string DEVICETYPE_PC = "2in1";

CM_HIDDEN_INLINE const std::string CERT_MANAGER_BUNDLENAME = "com.ohos.certmanager";
CM_HIDDEN_INLINE const std::string CERT_MANAGER_ABILITYNAME = "CertPickerUIExtAbility";
CM_HIDDEN_INLINE const std::string CERT_MANAGER_CALLER_UID = "appUid";
CM_HIDDEN_INLINE const std::string PARAM_UI_EXTENSION_TYPE = "ability.want.params.uiExtensionType";
CM_HIDDEN_INLINE const std::string SYS_COMMON_UI = "sys/commonUI";
CM_HIDDEN_INLINE const std::string CERT_MANAGER_PAGE_TYPE = "pageType";
CM_HIDDEN_INLINE const std::string CERT_MANAGER_CERT_KEY_URI = "keyUri";
CM_HIDDEN_INLINE const std::string CERT_MANAGER_CERTSCOPE_TYPE = "certScope";
CM_HIDDEN_INLINE const std::string CERT_MANAGER_CERTIFICATE_DATA = "cert";
CM_HIDDEN_INLINE const std::string CERT_MANAGER_KEYSTORE_PWD = "keystorePwd";
CM_HIDDEN_INLINE const std::string CERT_MANAGER_CALLER_BUNDLENAME = "bundleName";
CM_HIDDEN_INLINE const std::string CERT_MANAGER_CERT_URI = "certUri";
CM_HIDDEN_INLINE const std::string CERT_MANAGER_OPERATION_TYPE = "operationType";
CM_HIDDEN_INLINE const std::string CERT_MANAGER_SHOW_INSTALL_BUTTON = "showInstallButton";
CM_HIDDEN_INLINE const std::string CERT_MANAGER_CERT_TYPE = "certType";
CM_HIDDEN_INLINE const std::string CERT_MANAGER_CERT_TYPES = "certTypes";
CM_HIDDEN_INLINE const std::string CERT_MANAGER_CERT_PURPOSE = "certPurpose";
CM_HIDDEN_INLINE const std::string CERT_MANAGER_KEY_ALG_IDS = "keyAlgIDs";
CM_HIDDEN_INLINE const std::string CERT_MANAGER_ISSUERS = "issuers";
CM_HIDDEN_INLINE const std::string CERT_MANAGER_SERVER_URL = "uri";
CM_HIDDEN_INLINE const std::string ACTION_UKEY_PIN_AUTH = "UkeyPINAuth";

constexpr int32_t PARAM0 = 0;
constexpr int32_t PARAM1 = 1;
constexpr int32_t PARAM2 = 2;
constexpr int32_t PARAM3 = 3;
constexpr int32_t PARAM_SIZE_ONE = 1;
constexpr int32_t PARAM_SIZE_TWO = 2;
constexpr int32_t PARAM_SIZE_THREE = 3;
constexpr int32_t PARAM_SIZE_FOUR = 4;
constexpr int32_t PARAM_SIZE_FIVE = 5;

/* max length (bytes) of the optional keystorePwd of InstallCertificateRequest */
constexpr int32_t KEYSTORE_PWD_MAX_LEN = 32;

enum CmDialogPageType {
    PAGE_MAIN = 1,
    PAGE_CA_CERTIFICATE = 2,
    PAGE_CREDENTIAL = 3,
    PAGE_INSTALL_CERTIFICATE = 4,
    PAGE_INSTALL_CA_GUIDE = 5,
    PAGE_REQUEST_AUTHORIZE = 6,
    PAGE_UKEY_PIN_AUTHORIZE = 7,
};

enum CmCertificateType {
    CREDENTIAL_INVALID_TYPE = 0, // invalid type
    CA_CERT = 1,
    CREDENTIAL_USER = 2, // private type
    CREDENTIAL_APP = 3, // app type
    CREDENTIAL_UKEY = 4, // ukey type
    CREDENTIAL_SYSTEM = 5, // system cred type
};

enum CertificateScope {
    NOT_SPECIFIED = 0,
    CURRENT_USER = 1,
    GLOBAL_USER = 2
};

enum OperationType {
    DIALOG_OPERATION_INSTALL = 1,
    DIALOG_OPERATION_UNINSTALL = 2,
    DIALOG_OPERATION_DETAIL = 3,
    DIALOG_OPERATION_AUTHORIZE = 4,
    DIALOG_OPERATION_AUTHORIZE_UKEY = 5,
};

CM_HIDDEN_INLINE const std::unordered_map<int32_t, int32_t> DIALOG_CODE_TO_JS_CODE_MAP = {
    // no permission
    { CMR_DIALOG_ERROR_PERMISSION_DENIED, HAS_NO_PERMISSION },
    // internal error
    { CMR_DIALOG_ERROR_INTERNAL, DIALOG_ERROR_GENERIC },
    // the user cancels the installation operation
    { CMR_DIALOG_ERROR_OPERATION_CANCELS, DIALOG_ERROR_OPERATION_CANCELED },
    // the user install certificate failed in the certificate manager dialog
    { CMR_DIALOG_ERROR_INSTALL_FAILED, DIALOG_ERROR_INSTALL_FAILED },
    // the API is not supported on this device
    { CMR_DIALOG_ERROR_NOT_SUPPORTED, DIALOG_ERROR_NOT_SUPPORTED },
    // The input parameter is invalid
    { CMR_DIALOG_ERROR_PARAM_INVALID, PARAM_ERROR },
    // The UI content of the caller context is not ready (timing misuse, -> 401)
    { CMR_DIALOG_ERROR_UI_CONTENT_NOT_READY, PARAM_ERROR },
    // The device is not supported
    { CMR_DIALOG_ERROR_CAPABILITY_NOT_SUPPORTED, DIALOG_ERROR_CAPABILITY_NOT_SUPPORTED },
    // The device has no available cert
    { CMR_DIALOG_ERROR_NO_AVAILABLE_CERTIFICATE, DIALOG_ERROR_NO_AVAILABLE_CERTIFICATE },
    // The caller-provided keystore password is incorrect (install dialog, 29700008)
    { CMR_DIALOG_ERROR_KEYSTORE_PWD_INCORRECT, DIALOG_ERROR_KEYSTORE_PWD_INCORRECT },

    { CMR_DIALOG_ERROR_PARSE_CERT_FAILED, DIALOG_ERROR_INSTALL_FAILED },
    { CMR_DIALOG_ERROR_ADVANCED_SECURITY, DIALOG_ERROR_INSTALL_FAILED },
    { CMR_DIALOG_ERROR_INCORRECT_FORMAT, DIALOG_ERROR_INSTALL_FAILED },
    { CMR_DIALOG_ERROR_MAX_QUANTITY_REACHED, DIALOG_ERROR_INSTALL_FAILED },
    { CMR_DIALOG_ERROR_SA_INTERNAL_ERROR, DIALOG_ERROR_INSTALL_FAILED },
    { CMR_DIALOG_ERROR_NOT_EXIST, DIALOG_ERROR_INSTALL_FAILED },
    { CMR_DIALOG_ERROR_NOT_ENTERPRISE_DEVICE, DIALOG_ERROR_NOT_COMPLY_SECURITY_POLICY },
    { CMR_DIALOG_ERROR_PARAMETER_VALIDATION_FAILED, DIALOG_ERROR_PARAMETER_VALIDATION_FAILED },
    { CMR_DIALOG_ERROR_START_UIABILITY_FAILED, DIALOG_ERROR_INSTALL_FAILED },
    { CMR_DIALOG_ERROR_NOT_REGISTERED, DIALOG_ERROR_INSTALL_FAILED }, /* 29700003 */
    { CMR_DIALOG_ERROR_NOT_PC_DEVICE, DIALOG_ERROR_NOT_COMPLY_SECURITY_POLICY },
    { CMR_DIALOG_ERROR_UIABILITY_NOT_SUPPORTED, DIALOG_ERROR_INSTALL_FAILED }, /* 29700003 */
    { CMR_DIALOG_ERROR_UKEY_REPORT_TIMEOUT, DIALOG_ERROR_UKEY_AUTH_REPORT_TIMEOUT },
    { CMR_DIALOG_ERROR_UKEY_DIALOG_IN_PROGRESS, DIALOG_ERROR_UKEY_DIALOG_IN_PROGRESS },

    { DIALOG_ERROR_GENERIC, DIALOG_ERROR_GENERIC },
    { DIALOG_ERROR_OPERATION_CANCELED, DIALOG_ERROR_OPERATION_CANCELED },
    { DIALOG_ERROR_INSTALL_FAILED, DIALOG_ERROR_INSTALL_FAILED },
    { DIALOG_ERROR_PARAMETER_VALIDATION_FAILED, DIALOG_ERROR_PARAMETER_VALIDATION_FAILED },
};

CM_HIDDEN_INLINE const std::unordered_map<int32_t, std::string> DIALOG_CODE_TO_MSG_MAP = {
    { CMR_DIALOG_ERROR_PERMISSION_DENIED, DIALOG_NO_PERMISSION_MSG },
    { CMR_DIALOG_ERROR_INTERNAL, DIALOG_GENERIC_MSG },
    { CMR_DIALOG_ERROR_OPERATION_CANCELS, DIALOG_OPERATION_CANCELS_MSG },
    { CMR_DIALOG_ERROR_INSTALL_FAILED, DIALOG_INSTALL_FAILED_MSG },
    { CMR_DIALOG_ERROR_NOT_SUPPORTED, DIALOG_NOT_SUPPORTED_MSG },
    { CMR_DIALOG_ERROR_NOT_ENTERPRISE_DEVICE, NOT_ENTERPRISE_DEVICE_MSG },
    { CMR_DIALOG_ERROR_PARAM_INVALID, DIALOG_INVALID_PARAMS_MSG },
    { CMR_DIALOG_ERROR_UI_CONTENT_NOT_READY, DIALOG_UI_CONTENT_NOT_READY_MSG },
    { CMR_DIALOG_ERROR_CAPABILITY_NOT_SUPPORTED, CAPABILITY_NOT_SUPPORTED_MSG },
    { CMR_DIALOG_ERROR_NO_AVAILABLE_CERTIFICATE, NO_AVAILABLE_CERTIFICATE_MSG },
    { CMR_DIALOG_ERROR_KEYSTORE_PWD_INCORRECT, KEYSTORE_PWD_INCORRECT_MSG },

    { CMR_DIALOG_ERROR_PARSE_CERT_FAILED, DIALOG_OPERATION_FAILED_MSG + PARSE_CERT_FAILED_MSG },
    { CMR_DIALOG_ERROR_ADVANCED_SECURITY, DIALOG_OPERATION_FAILED_MSG + ADVANCED_SECURITY_MSG },
    { CMR_DIALOG_ERROR_INCORRECT_FORMAT, DIALOG_OPERATION_FAILED_MSG + INCORRECT_FORMAT_MSG },
    { CMR_DIALOG_ERROR_MAX_QUANTITY_REACHED, DIALOG_OPERATION_FAILED_MSG + MAX_QUANTITY_REACHED_MSG },
    { CMR_DIALOG_ERROR_SA_INTERNAL_ERROR, DIALOG_OPERATION_FAILED_MSG + SA_INTERNAL_ERROR_MSG },
    { CMR_DIALOG_ERROR_NOT_EXIST, DIALOG_OPERATION_FAILED_MSG + NOT_EXIST_MSG },
    { CMR_DIALOG_ERROR_PARAMETER_VALIDATION_FAILED, DIALOG_OPERATION_FAILED_MSG + DIALOG_INVALID_PARAMS_MSG },
    { CMR_DIALOG_ERROR_START_UIABILITY_FAILED, START_UIABILITY_FAILED_MSG },
    { CMR_DIALOG_ERROR_NOT_REGISTERED, UKEY_NOT_REGISTERED_MSG },
    { CMR_DIALOG_ERROR_NOT_PC_DEVICE, UKEY_NOT_PC_DEVICE_MSG },
    { CMR_DIALOG_ERROR_UIABILITY_NOT_SUPPORTED, UKEY_UIABILITY_NOT_SUPPORTED_MSG },
    { CMR_DIALOG_ERROR_UKEY_REPORT_TIMEOUT, UKEY_AUTH_REPORT_TIMEOUT_MSG },
    { CMR_DIALOG_ERROR_UKEY_DIALOG_IN_PROGRESS, UKEY_DIALOG_IN_PROGRESS_MSG },

    { DIALOG_ERROR_GENERIC, DIALOG_GENERIC_MSG },
    { DIALOG_ERROR_OPERATION_CANCELED, DIALOG_OPERATION_CANCELS_MSG },
    { DIALOG_ERROR_INSTALL_FAILED, DIALOG_INSTALL_FAILED_MSG },
    { DIALOG_ERROR_PARAMETER_VALIDATION_FAILED, DIALOG_OPERATION_FAILED_MSG + DIALOG_INVALID_PARAMS_MSG },
};

int32_t GetCallerLabelName(std::shared_ptr<OHOS::AbilityRuntime::AbilityContext> abilityContext,
    std::string &labelName);

bool IsEnableCACertDialog();

/* Assemble the system default UKey Pin dialog want (kit direct-launch
 * fallback path, spec v4 D22/D25 v2):
 * com.ohos.certmanager/CertPickerUIExtAbility (sys/commonUI, pageType=7).
 * customData is not delivered (the default dialog has no consumer, D18
 * semantics). */
int32_t GetDefaultUkeyAuthCertWant(const CmBlob *keyUri, OHOS::AAFwk::Want &want);

/* Assemble the UKey Pin dialog launch want (context-carrying direct-launch
 * path, original implementation restored): when the driver registered a
 * UIAbility, launch the driver dialog (action=UkeyPINAuth + appUid + keyUri +
 * customData base64); on query failure (not registered) or when the
 * registration is a UIExtension but the SA path was declined by the caller
 * (non-PC, D25 v2), fall back to assembling the system default dialog want
 * (spec §4.1). customData raw bytes are base64-encoded and written only into
 * the custom dialog want; the default dialog carries none (spec D18). */
int32_t GetCustomerAuthCertWant(const CmBlob *keyUri, const CmBlob *customData,
    OHOS::AAFwk::Want &want);

/* Query the custom Pin dialog ability info registered by the UKey driver
 * (bundle/ability name + abilityType). When CM_SUCCESS is returned with type
 * CM_UKEY_ABILITY_TYPE_UIEXTENSION, the caller takes the new SA-session path
 * on PC devices; in every other case (UIAbility / query failure) the caller
 * launches directly with its context (driver UIAbility dialog / system
 * default dialog, spec v4 §4.1 v4.2). */
int32_t GetUkeyAbilityInfo(const CmBlob *keyUri, std::string &bundleName,
    std::string &abilityName, uint32_t &abilityType);

bool IsSupportDialogSyscap();
}  // namespace
#endif
