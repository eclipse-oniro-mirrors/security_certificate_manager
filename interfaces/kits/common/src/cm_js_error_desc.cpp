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
// @ohos.security.certManager.d.ts. They are used only for the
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
    { 202, "Permission verification failed. A non-system application calls a system API." }, // NOT_SYSTEM_APP
    { 401,
      "Parameter error. Possible causes: 1. Mandatory parameters are left unspecified; 2. Incorrect "
        "parameter types; 3. Parameter verification failed." }, // PARAM_ERROR
    { 801,
      "Capability not supported because the HUKS service is not support Ukey feature." }, // CAPABILITY_NOT_SUPPORTED
    { 17500001,
      "Internal error. Possible causes: 1. IPC communication failed; 2. Memory operation error; "
        "3. File operation error. Please try again." }, // INNER_FAILURE
    { 17500002, "Indicates that the certificate does not exist." }, // NOT_FOUND
    { 17500003, "Indicates that the certificate is in an invalid format." }, // INVALID_CERT_FORMAT
    { 17500004, "Indicates that the number of certificates reaches the maximum allowed." }, // MAX_CERT_COUNT_REACHED
    { 17500005, "The application is not authorized by the user." }, // NO_AUTHORIZATION
    { 17500007,
      "Indicates that the device enters advanced security mode. In this mode, the user "
        "CA certificate cannot be installed." }, // DEVICE_ENTER_ADVSECMODE
    { 17500008, "Indicates that the password is error." }, // PASSWORD_IS_ERROR
    { 17500009,
      "The device does not support the specified certificate storage path, For "
        "example, the device outside China does not support the certificate that uses SM "
        "algorithm." }, // STORE_PATH_NOT_SUPPORTED
    { 17500010, "Indicates that access USB Key service failed." }, // ACCESS_UKEY_SERVICE_FAILED
    { 17500011,
      "Indicates that the input parameters validation failed. For example, the "
        "parameter format is incorrect or the value range is invalid." }, // PARAMETER_VALIDATION_FAILED
};

// Interface-specific texts that differ from the shared text of the code.
struct InterfaceJsErrorDescription {
    const char *interfaceName;
    int32_t code;
    const char *description;
};

const InterfaceJsErrorDescription INTERFACE_JS_ERROR_DESCRIPTIONS[] = {
    { "getAuthorizedAppList", 401,
      "Parameter error. Possible causes: The URI is null or the URI format is wrong." }, // PARAM_ERROR
    { "getCertificateStorePath", 401,
      "Parameter error. Possible causes: 1. Mandatory parameters are left unspecified; 2. Incorrect "
        "parameter types; 3. Parameter verification failed. For example, CertStoreProperty.certType "
        "is set to CA_CERT_USER, but CertStoreProperty.certScope is not specified." }, // PARAM_ERROR
    { "getSystemAppCertificate", 401,
      "Parameter error. Possible causes: The URI is null or the URI format is wrong." }, // PARAM_ERROR
    { "getSystemTrustedCertificate", 401,
      "Parameter error. Possible causes: The URI is null or the URI format is wrong." }, // PARAM_ERROR
    { "grantPublicCertificate", 401,
      "Parameter error. Possible causes: The URI is null or the URI format is wrong." }, // PARAM_ERROR
    { "installPublicCertificate", 401,
      "Parameter error. Possible causes: The keystore parameter is empty or exceeds the maximum "
        "length." }, // PARAM_ERROR
    { "installSystemAppCertificate", 401,
      "Parameter error. Possible causes: The keystore parameter is empty or exceeds the maximum "
        "length." }, // PARAM_ERROR
    { "installUserTrustedCertificate", 401,
      "Parameter error. Possible causes: The certData parameter is empty or exceeds the maximum "
        "length." }, // PARAM_ERROR
    { "removeGrantedPublicCertificate", 401,
      "Parameter error. Possible causes: The URI is null or the URI format is wrong." }, // PARAM_ERROR
    { "setCertificateStatus", 401,
      "Parameter error. Possible causes: 1. The URI is null or the URI format is wrong; 2. The "
        "certType's value is invalid or not supported." }, // PARAM_ERROR
    { "uninstallPublicCertificate", 401,
      "Parameter error. Possible causes: The URI is null or the URI format is wrong." }, // PARAM_ERROR
    { "uninstallSystemAppCertificate", 401,
      "Parameter error. Possible causes: The URI is null or the URI format is wrong." }, // PARAM_ERROR
    { "getUkeyCertificateList", 17500001,
      "Internal error. Possible causes: 1. IPC communication failed; 2. Memory operation error; "
        "3. File operation error." }, // INNER_FAILURE
    { "getPrivateCertificate", 17500002,
      "The certificate does not exist. Possible causes: 1. The certificate URI is incorrect; 2. The "
        "certificate has been uninstalled. Please check the certificate URI." }, // NOT_FOUND
    { "getPublicCertificate", 17500002, "The certificate does not exist." }, // NOT_FOUND
    { "getSystemTrustedCertificate", 17500002, "The certificate does not exist." }, // NOT_FOUND
    { "getUserTrustedCertificate", 17500002, "The certificate does not exist." }, // NOT_FOUND
    { "importUkeyCertificate", 17500002, "The certificate identified by keyUri does not exist" }, // NOT_FOUND
    { "init", 17500002, "The certificate does not exist." }, // NOT_FOUND
    { "setCertificateStatus", 17500002, "The certificate does not exist." }, // NOT_FOUND
    { "uninstallPrivateCertificate", 17500002, "The certificate does not exist." }, // NOT_FOUND
    { "installPrivateCertificate", 17500003,
      "The keystore is in an invalid format or the keystore password is incorrect." }, // INVALID_CERT_FORMAT
    { "installPrivateCertificate", 17500004,
      "The number of certificates or credentials reaches the maximum allowed." }, // MAX_CERT_COUNT_REACHED
    { "getCertManagerConfig", 17500011,
      "The input parameters validation failed. Possible causes: The length of "
        "configNames exceeds the limit, or the array is empty, or the array element "
        "value is invalid." }, // PARAMETER_VALIDATION_FAILED
    { "getSystemTrustedCertificateList", 17500011,
      "The input parameters validation failed. For example, the parameter format is "
        "incorrect or the value range is invalid." }, // PARAMETER_VALIDATION_FAILED
    { "getUkeyCertificateList", 17500011,
      "Parameter verification failed. Possible causes: the ukeyInfo parameter is "
        "invalid. For example, the parameter format is incorrect or the value range "
        "is invalid." }, // PARAMETER_VALIDATION_FAILED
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
const char *GetThrownJsErrorDescription(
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
namespace {
/* no thrown message is available at the finish point; undocumented codes
 * fall back to this placeholder */
constexpr const char *UNDOCUMENTED_DESCRIPTION = "no @throws description documented for this code";
} // namespace

const char *GetFinishedJsErrorDescription(const CmMetricsReport &report, int32_t errorCode)
{
    const char *interfaceName = nullptr;
    if (report.GetKind() == CmMetricsKind::DIALOG) {
        return GetThrownDialogJsErrorDescription(&report, errorCode, UNDOCUMENTED_DESCRIPTION,
            interfaceName);
    }
    return GetThrownJsErrorDescription(&report, errorCode, UNDOCUMENTED_DESCRIPTION, interfaceName);
}

} // namespace OHOS::Security::CertManager
