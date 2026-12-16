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

#include "cm_js_error_desc.h"

#include <cstring>

namespace OHOS::Security::CertManager {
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
const char *GetThrownDialogJsErrorDescription(
    const CmMetricsReport *metricsReport,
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
} // namespace OHOS::Security::CertManager
