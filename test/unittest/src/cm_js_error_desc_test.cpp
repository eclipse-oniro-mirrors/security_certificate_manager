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

#include <gtest/gtest.h>

#include <cstdint>

#include "cm_js_error_desc.h"
#include "cm_metrics.h"

namespace {

/* Case data below mirrors the @throws annotations of the two d.ts files and
 * stays in lockstep with the production tables by construction: the loops
 * assert every shared entry and every interface-specific entry, so any table
 * change that breaks a documented description fails here. */

/* retired enum slot, documented in neither d.ts */
constexpr int32_t UNDOCUMENTED_JS_CODE = 17500006;
constexpr const char *THROWN_MESSAGE = "message that is actually thrown";

struct SharedDescCase {
    int32_t code;
    const char *description;
};

struct OverrideDescCase {
    const char *interfaceName;
    int32_t code;
    const char *description;
};

const SharedDescCase MAIN_SHARED_DESCRIPTIONS[] = {
    { 201, "Permission verification failed. The application does not have the permission required to call the API." },
    { 202, "Permission verification failed. A non-system application calls a system API." },
    { 401,
      "Parameter error. Possible causes: 1. Mandatory parameters are left unspecified; 2. Incorrect parameter "
      "types; 3. Parameter verification failed." },
    { 801, "Capability not supported because the HUKS service is not support Ukey feature." },
    { 17500001,
      "Internal error. Possible causes: 1. IPC communication failed; 2. Memory operation error; 3. File operation "
      "error. Please try again." },
    { 17500002, "Indicates that the certificate does not exist." },
    { 17500003, "Indicates that the certificate is in an invalid format." },
    { 17500004, "Indicates that the number of certificates reaches the maximum allowed." },
    { 17500005, "The application is not authorized by the user." },
    { 17500007,
      "Indicates that the device enters advanced security mode. In this mode, the user CA certificate cannot be "
      "installed." },
    { 17500008, "Indicates that the password is error." },
    { 17500009,
      "The device does not support the specified certificate storage path, For example, the device outside China "
      "does not support the certificate that uses SM algorithm." },
    { 17500010, "Indicates that access USB Key service failed." },
    { 17500011,
      "Indicates that the input parameters validation failed. For example, the parameter format is incorrect or "
      "the value range is invalid." },
};

const OverrideDescCase MAIN_INTERFACE_DESCRIPTIONS[] = {
    { "getAuthorizedAppList", 401, "Parameter error. Possible causes: The URI is null or the URI format is wrong." },
    { "getCertificateStorePath", 401,
      "Parameter error. Possible causes: 1. Mandatory parameters are left unspecified; 2. Incorrect parameter "
      "types; 3. Parameter verification failed. For example, CertStoreProperty.certType is set to CA_CERT_USER, "
      "but CertStoreProperty.certScope is not specified." },
    { "getSystemAppCertificate", 401,
      "Parameter error. Possible causes: The URI is null or the URI format is wrong." },
    { "getSystemTrustedCertificate", 401,
      "Parameter error. Possible causes: The URI is null or the URI format is wrong." },
    { "grantPublicCertificate", 401,
      "Parameter error. Possible causes: The URI is null or the URI format is wrong." },
    { "installPublicCertificate", 401,
      "Parameter error. Possible causes: The keystore parameter is empty or exceeds the maximum length." },
    { "installSystemAppCertificate", 401,
      "Parameter error. Possible causes: The keystore parameter is empty or exceeds the maximum length." },
    { "installUserTrustedCertificate", 401,
      "Parameter error. Possible causes: The certData parameter is empty or exceeds the maximum length." },
    { "removeGrantedPublicCertificate", 401,
      "Parameter error. Possible causes: The URI is null or the URI format is wrong." },
    { "setCertificateStatus", 401,
      "Parameter error. Possible causes: 1. The URI is null or the URI format is wrong; 2. The certType's value "
      "is invalid or not supported." },
    { "uninstallPublicCertificate", 401,
      "Parameter error. Possible causes: The URI is null or the URI format is wrong." },
    { "uninstallSystemAppCertificate", 401,
      "Parameter error. Possible causes: The URI is null or the URI format is wrong." },
    { "getUkeyCertificateList", 17500001,
      "Internal error. Possible causes: 1. IPC communication failed; 2. Memory operation error; 3. File operation "
      "error." },
    { "getPrivateCertificate", 17500002,
      "The certificate does not exist. Possible causes: 1. The certificate URI is incorrect; 2. The certificate "
      "has been uninstalled. Please check the certificate URI." },
    { "getPublicCertificate", 17500002, "The certificate does not exist." },
    { "getSystemTrustedCertificate", 17500002, "The certificate does not exist." },
    { "getUserTrustedCertificate", 17500002, "The certificate does not exist." },
    { "importUkeyCertificate", 17500002, "The certificate identified by keyUri does not exist" },
    { "init", 17500002, "The certificate does not exist." },
    { "setCertificateStatus", 17500002, "The certificate does not exist." },
    { "uninstallPrivateCertificate", 17500002, "The certificate does not exist." },
    { "installPrivateCertificate", 17500003,
      "The keystore is in an invalid format or the keystore password is incorrect." },
    { "installPrivateCertificate", 17500004,
      "The number of certificates or credentials reaches the maximum allowed." },
    { "getCertManagerConfig", 17500011,
      "The input parameters validation failed. Possible causes: The length of configNames exceeds the limit, or "
      "the array is empty, or the array element value is invalid." },
    { "getSystemTrustedCertificateList", 17500011,
      "The input parameters validation failed. For example, the parameter format is incorrect or the value range "
      "is invalid." },
    { "getUkeyCertificateList", 17500011,
      "Parameter verification failed. Possible causes: the ukeyInfo parameter is invalid. For example, the "
      "parameter format is incorrect or the value range is invalid." },
};

const SharedDescCase DIALOG_SHARED_DESCRIPTIONS[] = {
    { 201, "Permission verification failed. The application does not have the permission required to call the API." },
    { 401,
      "Parameter error. Possible causes: 1. Mandatory parameters are left unspecified; 2. Incorrect parameter "
      "types; 3. Parameter verification failed." },
    { 801,
      "Capability not supported because the certificate management application hap is not preinstalled in the "
      "system." },
    { 29700001,
      "Internal error. Possible causes: 1. IPC communication failed; 2. Memory operation error; 3. File operation "
      "error. Please try again." },
    { 29700002, "The user cancels the authentication operation or operation timed out." },
    { 29700003, "Show the certificate detail dialog failed, such as the certificate is in an invalid format." },
    { 29700004, "For security purposes, the current device does not support this API." },
    { 29700005,
      "The operation does not comply with the device security policy, such as the device does not allow users to "
      "manage the CA certificate of the global user." },
    { 29700006,
      "Indicates that the input parameters validation failed. For example, the parameter format is incorrect or "
      "the value range is invalid." },
    { 29700007,
      "No available certificate for authorization. Possible causes: 1. No certificate matches the filter "
      "criteria; 2. All certificates have been deleted." },
    { 29700008, "The keystore file password is incorrect." },
    { 29700009, "The operation in the Ukey authentication dialog box timed out." },
    { 29700010, "The Ukey authentication dialog box cannot be opened concurrently. Please try again later." },
};

const OverrideDescCase DIALOG_INTERFACE_DESCRIPTIONS[] = {
    { "openAuthorizeDialog", 401,
      "Parameter error. Possible causes: 1. A mandatory parameter is left unspecified; 2. Incorrect parameter "
      "type; 3. Parameter verification failed." },
    { "openAuthDialogForUkeyProvider", 29700001,
      "The certificate manager service processing failed. Possible causes: 1. IPC communication failed; 2. Memory "
      "operation error; 3. File operation error. Please try again." },
    { "openAuthDialogForUkeyProvider", 29700002, "The user cancels the authentication operation." },
    { "openAuthorizeDialog", 29700002, "The user cancels the authorization." },
    { "openInstallCertificateDialog", 29700002, "The user cancels the installation operation." },
    { "openUninstallCertificateDialog", 29700002, "The user cancels the uninstallation operation." },
    { "openAuthDialogForUkeyProvider", 29700003,
      "The authentication operation failed, such as: The USB key certificate does not exist. The USB key status "
      "is abnormal. Please ask the user to check the status of the Ukey." },
    { "openInstallCertificateDialog", 29700003,
      "The user install certificate failed in the certificate manager dialog, such as the certificate is in an "
      "invalid format." },
    { "openUkeyAuthDialog", 29700003,
      "The authentication operation failed, such as: The USB key certificate does not exist. The USB key status "
      "is abnormal. Please ask the user to check the status of the Ukey. The Ukey authentication dialog box "
      "cannot be opened concurrently. Please try again later." },
    { "openUninstallCertificateDialog", 29700003,
      "The user uninstall certificate failed in the certificate manager dialog, such as the certificate uri is "
      "not exist." },
    { "openCertificateDetailDialog", 29700004, "The API is not supported on this device." },
    { "openAuthDialogForUkeyProvider", 29700005,
      "The operation does not comply with the device security policy. Only the PC/2in1 device can open the dialog "
      "box of the UkeyAuthExtensionAbility type." },
    { "openAuthorizeDialog", 29700006,
      "Indicates that the input parameters validation failed. for example, the parameter format is incorrect or "
      "the value range is invalid." },
};

} // namespace

/* every code documented in @ohos.security.certManager.d.ts resolves to its
 * shared text when no metrics object attributes the call to an interface */
TEST(CmJsErrorDescTest, MainSharedDescriptionForEachDocumentedCode)
{
    for (const auto &entry : MAIN_SHARED_DESCRIPTIONS) {
        const char *interfaceName = nullptr;
        const char *description = OHOS::Security::CertManager::GetThrownJsErrorDescription(
            nullptr, entry.code, THROWN_MESSAGE, interfaceName);
        EXPECT_STREQ(interfaceName, "unknown");
        EXPECT_STREQ(description, entry.description) << "code " << entry.code;
    }
}

/* interfaces documenting a different text than the shared one resolve to
 * their own text; the metrics report supplies the interface name */
TEST(CmJsErrorDescTest, MainInterfaceSpecificDescriptionForEachOverride)
{
    for (const auto &entry : MAIN_INTERFACE_DESCRIPTIONS) {
        OHOS::Security::CertManager::CmMetricsReport report(entry.interfaceName);
        const char *interfaceName = nullptr;
        const char *description = OHOS::Security::CertManager::GetThrownJsErrorDescription(
            &report, entry.code, THROWN_MESSAGE, interfaceName);
        EXPECT_STREQ(interfaceName, entry.interfaceName);
        EXPECT_STREQ(description, entry.description)
            << entry.interfaceName << ", code " << entry.code;
    }
}

/* an interface whose @throws text equals the shared text has no override
 * entry: the lookup falls through the override table to the shared text
 * while still logging the interface name (201 has no override entries) */
TEST(CmJsErrorDescTest, MainInterfaceWithoutOverrideFallsBackToShared)
{
    OHOS::Security::CertManager::CmMetricsReport report("getAllAppCertificates");
    const char *interfaceName = nullptr;
    const char *description = OHOS::Security::CertManager::GetThrownJsErrorDescription(
        &report, 201, THROWN_MESSAGE, interfaceName);
    EXPECT_STREQ(interfaceName, "getAllAppCertificates");

    const char *probeInterface = nullptr;
    const char *sharedText = OHOS::Security::CertManager::GetThrownJsErrorDescription(
        nullptr, 201, THROWN_MESSAGE, probeInterface);
    EXPECT_STREQ(description, sharedText);
}

/* codes absent from the d.ts table fall back to the message actually thrown,
 * with and without a metrics object attributing the interface */
TEST(CmJsErrorDescTest, MainUndocumentedCodeFallsBackToThrownMessage)
{
    OHOS::Security::CertManager::CmMetricsReport report("installAppCertificate");
    const char *interfaceName = nullptr;
    const char *description = OHOS::Security::CertManager::GetThrownJsErrorDescription(
        &report, UNDOCUMENTED_JS_CODE, THROWN_MESSAGE, interfaceName);
    EXPECT_STREQ(interfaceName, "installAppCertificate");
    EXPECT_STREQ(description, THROWN_MESSAGE);

    const char *interfaceNameNoMetrics = nullptr;
    const char *descriptionNoMetrics = OHOS::Security::CertManager::GetThrownJsErrorDescription(
        nullptr, UNDOCUMENTED_JS_CODE, THROWN_MESSAGE, interfaceNameNoMetrics);
    EXPECT_STREQ(interfaceNameNoMetrics, "unknown");
    EXPECT_STREQ(descriptionNoMetrics, THROWN_MESSAGE);
}

/* dialog twins of the four cases above, against
 * @ohos.security.certManagerDialog.d.ts */
TEST(CmJsErrorDescTest, DialogSharedDescriptionForEachDocumentedCode)
{
    for (const auto &entry : DIALOG_SHARED_DESCRIPTIONS) {
        const char *interfaceName = nullptr;
        const char *description = OHOS::Security::CertManager::GetThrownDialogJsErrorDescription(
            nullptr, entry.code, THROWN_MESSAGE, interfaceName);
        EXPECT_STREQ(interfaceName, "unknown");
        EXPECT_STREQ(description, entry.description) << "code " << entry.code;
    }
}

TEST(CmJsErrorDescTest, DialogInterfaceSpecificDescriptionForEachOverride)
{
    for (const auto &entry : DIALOG_INTERFACE_DESCRIPTIONS) {
        OHOS::Security::CertManager::CmMetricsReport report(entry.interfaceName,
            OHOS::Security::CertManager::CmMetricsKind::DIALOG);
        const char *interfaceName = nullptr;
        const char *description = OHOS::Security::CertManager::GetThrownDialogJsErrorDescription(
            &report, entry.code, THROWN_MESSAGE, interfaceName);
        EXPECT_STREQ(interfaceName, entry.interfaceName);
        EXPECT_STREQ(description, entry.description)
            << entry.interfaceName << ", code " << entry.code;
    }
}

/* openAuthorizeDialog documents 201 with the shared text: it has override
 * entries for other codes only, so those entries must be skipped by the code
 * check and the lookup falls back to the shared 201 text */
TEST(CmJsErrorDescTest, DialogInterfaceWithoutOverrideFallsBackToShared)
{
    OHOS::Security::CertManager::CmMetricsReport report("openAuthorizeDialog",
        OHOS::Security::CertManager::CmMetricsKind::DIALOG);
    const char *interfaceName = nullptr;
    const char *description = OHOS::Security::CertManager::GetThrownDialogJsErrorDescription(
        &report, 201, THROWN_MESSAGE, interfaceName);
    EXPECT_STREQ(interfaceName, "openAuthorizeDialog");

    const char *probeInterface = nullptr;
    const char *sharedText = OHOS::Security::CertManager::GetThrownDialogJsErrorDescription(
        nullptr, 201, THROWN_MESSAGE, probeInterface);
    EXPECT_STREQ(description, sharedText);
}

TEST(CmJsErrorDescTest, DialogUndocumentedCodeFallsBackToThrownMessage)
{
    OHOS::Security::CertManager::CmMetricsReport report("openInstallCertificateDialog",
        OHOS::Security::CertManager::CmMetricsKind::DIALOG);
    const char *interfaceName = nullptr;
    const char *description = OHOS::Security::CertManager::GetThrownDialogJsErrorDescription(
        &report, UNDOCUMENTED_JS_CODE, THROWN_MESSAGE, interfaceName);
    EXPECT_STREQ(interfaceName, "openInstallCertificateDialog");
    EXPECT_STREQ(description, THROWN_MESSAGE);

    const char *interfaceNameNoMetrics = nullptr;
    const char *descriptionNoMetrics = OHOS::Security::CertManager::GetThrownDialogJsErrorDescription(
        nullptr, UNDOCUMENTED_JS_CODE, THROWN_MESSAGE, interfaceNameNoMetrics);
    EXPECT_STREQ(interfaceNameNoMetrics, "unknown");
    EXPECT_STREQ(descriptionNoMetrics, THROWN_MESSAGE);
}

/* the metrics report carries the interface name the error log attributes */
TEST(CmJsErrorDescTest, MetricsReportExposesInterfaceName)
{
    OHOS::Security::CertManager::CmMetricsReport report("init");
    EXPECT_STREQ(report.GetInterfaceName().c_str(), "init");
}
/* the finish point resolves the description the same way the throw sites do:
 * every interface-specific override, for both d.ts tables, selected by the
 * kind carried by the report */
TEST(CmJsErrorDescTest, GetFinishedJsErrorDescriptionForEachOverride)
{
    for (const auto &entry : MAIN_INTERFACE_DESCRIPTIONS) {
        OHOS::Security::CertManager::CmMetricsReport report(entry.interfaceName);
        EXPECT_STREQ(OHOS::Security::CertManager::GetFinishedJsErrorDescription(report, entry.code),
            entry.description) << entry.interfaceName << ", code " << entry.code;
    }
    for (const auto &entry : DIALOG_INTERFACE_DESCRIPTIONS) {
        OHOS::Security::CertManager::CmMetricsReport report(entry.interfaceName,
            OHOS::Security::CertManager::CmMetricsKind::DIALOG);
        EXPECT_STREQ(OHOS::Security::CertManager::GetFinishedJsErrorDescription(report, entry.code),
            entry.description) << entry.interfaceName << ", code " << entry.code;
    }
}

/* shared-text codes also resolve per kind, through the report interface name
 * when it has no override entry */
TEST(CmJsErrorDescTest, GetFinishedJsErrorDescriptionSharedTextPerKind)
{
    for (const auto &entry : MAIN_SHARED_DESCRIPTIONS) {
        OHOS::Security::CertManager::CmMetricsReport report("sharedTextProbe");
        EXPECT_STREQ(OHOS::Security::CertManager::GetFinishedJsErrorDescription(report, entry.code),
            entry.description) << "code " << entry.code;
    }
    for (const auto &entry : DIALOG_SHARED_DESCRIPTIONS) {
        OHOS::Security::CertManager::CmMetricsReport report("sharedTextProbe",
            OHOS::Security::CertManager::CmMetricsKind::DIALOG);
        EXPECT_STREQ(OHOS::Security::CertManager::GetFinishedJsErrorDescription(report, entry.code),
            entry.description) << "code " << entry.code;
    }
}

/* kind dispatch: the same interface name and code resolve against different
 * d.ts tables depending only on the report kind (__PROBE_A__ is documented
 * only by the dialog d.ts; __PROBE_B__ only by the main one) */
TEST(CmJsErrorDescTest, GetFinishedJsErrorDescriptionDispatchesByKind)
{
    OHOS::Security::CertManager::CmMetricsReport dialogReport("openAuthorizeDialog",
        OHOS::Security::CertManager::CmMetricsKind::DIALOG);
    EXPECT_STREQ(OHOS::Security::CertManager::GetFinishedJsErrorDescription(dialogReport, 401),
        "Parameter error. Possible causes: 1. A mandatory parameter is left unspecified; 2. Incorrect parameter "
        "type; 3. Parameter verification failed.");
    OHOS::Security::CertManager::CmMetricsReport mainReport("openAuthorizeDialog");
    EXPECT_STREQ(OHOS::Security::CertManager::GetFinishedJsErrorDescription(mainReport, 401),
        "Parameter error. Possible causes: 1. Mandatory parameters are left unspecified; 2. Incorrect parameter "
        "types; 3. Parameter verification failed.");

    OHOS::Security::CertManager::CmMetricsReport mainReportB("getAuthorizedAppList");
    EXPECT_STREQ(OHOS::Security::CertManager::GetFinishedJsErrorDescription(mainReportB, 401),
        "Parameter error. Possible causes: The URI is null or the URI format is wrong.");
    OHOS::Security::CertManager::CmMetricsReport dialogReportB("getAuthorizedAppList",
        OHOS::Security::CertManager::CmMetricsKind::DIALOG);
    EXPECT_STREQ(OHOS::Security::CertManager::GetFinishedJsErrorDescription(dialogReportB, 401),
        "Parameter error. Possible causes: 1. Mandatory parameters are left unspecified; 2. Incorrect parameter "
        "types; 3. Parameter verification failed.");
}

/* undocumented codes fall back to the fixed placeholder, for both kinds */
TEST(CmJsErrorDescTest, GetFinishedJsErrorDescriptionUndocumentedFallsBackToPlaceholder)
{
    OHOS::Security::CertManager::CmMetricsReport report("init");
    EXPECT_STREQ(OHOS::Security::CertManager::GetFinishedJsErrorDescription(report, UNDOCUMENTED_JS_CODE),
        "no @throws description documented for this code");
    OHOS::Security::CertManager::CmMetricsReport dialogReport("openAuthorizeDialog",
        OHOS::Security::CertManager::CmMetricsKind::DIALOG);
    EXPECT_STREQ(OHOS::Security::CertManager::GetFinishedJsErrorDescription(dialogReport, UNDOCUMENTED_JS_CODE),
        "no @throws description documented for this code");
}

/* the report kind selects the histogram prefix and the description table */
TEST(CmJsErrorDescTest, MetricsReportExposesKind)
{
    EXPECT_EQ(OHOS::Security::CertManager::CmMetricsReport("init").GetKind(),
        OHOS::Security::CertManager::CmMetricsKind::NON_DIALOG);
    EXPECT_EQ(OHOS::Security::CertManager::CmMetricsReport("openAuthorizeDialog",
        OHOS::Security::CertManager::CmMetricsKind::DIALOG).GetKind(),
        OHOS::Security::CertManager::CmMetricsKind::DIALOG);
}

/* CmMetricsReport::Finish drives the unified error log: the error branch
 * (single log via the finished_ guard), the success no-log branch, the
 * double-finish no-op and the defensive auto-start path; log output itself
 * goes through CmLog and is not asserted here */
TEST(CmJsErrorDescTest, MetricsFinishDrivesUnifiedErrorLog)
{
    OHOS::Security::CertManager::CmMetricsReport report("init");
    report.Start();
    report.Finish(17500002); /* error: unified log emitted once */
    report.Finish(17500002); /* double finish: no-op */

    OHOS::Security::CertManager::CmMetricsReport success("init");
    success.Start();
    success.Finish(0); /* success: no error log */

    OHOS::Security::CertManager::CmMetricsReport unstarted("init");
    unstarted.Finish(17500002); /* defensive auto-start path */

    OHOS::Security::CertManager::CmMetricsReport restarted("init");
    restarted.Start();
    restarted.Start(); /* idempotent second start: no-op */
    SUCCEED();
}
