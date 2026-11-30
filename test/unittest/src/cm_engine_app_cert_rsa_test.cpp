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
#include <cstring>
#include <ftw.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#include "cert_manager.h"
#include "cert_manager_file_operator.h"
#include "cert_manager_service.h"
#include "cert_manager_storage.h"
#include "cm_cert_data_part1_rsa.h"
#include "cm_cert_data_part4_rsa.h"
#include "cm_cert_data_part5_rsa.h"
#include "cm_cert_data_part6_rsa.h"
#include "cm_cert_data_part7_rsa.h"
#include "cm_cert_property_rdb.h"
#include "cm_mem.h"
#include "cm_test_common.h"
#include "cm_type.h"

#include "securec.h"

using namespace testing::ext;
using namespace CertmanagerTest;

namespace {
constexpr uint32_t TEST_RSA_USER = 0;
constexpr uint32_t TEST_RSA_UID = 889901;
constexpr uint32_t TEST_RSA_CRED_STORE = CM_CREDENTIAL_STORE;
constexpr uint32_t TEST_RSA_LIST_FILE_COUNT = 0;
constexpr int TEST_RSA_NFTW_MAX_FDS = 16;

struct CmContext BuildRsaTestContext(uint32_t userId, uint32_t uid)
{
    struct CmContext context;
    (void)memset_s(&context, sizeof(context), 0, sizeof(context));
    context.userId = userId;
    context.uid = uid;
    return context;
}

struct CmAppCertParam BuildRsaAppCertParam(struct CmBlob *appCert, struct CmBlob *appCertPwd,
    struct CmBlob *certAlias, uint32_t store, uint32_t userId, enum CmAuthStorageLevel level,
    enum CredFormat credFormat, struct CmBlob *appCertPrivKey)
{
    struct CmAppCertParam param;
    (void)memset_s(&param, sizeof(param), 0, sizeof(param));
    param.appCert = appCert;
    param.appCertPwd = appCertPwd;
    param.certAlias = certAlias;
    param.store = store;
    param.userId = userId;
    param.level = level;
    param.credFormat = credFormat;
    param.appCertPrivKey = appCertPrivKey;
    param.aliasFormat = DEFAULT_FORMAT;
    return param;
}

int32_t InstallRsaP12Cert(const struct CmBlob *appCert, struct CmContext *context, struct CmBlob *keyUri)
{
    struct CmBlob appCertPwd = { sizeof(g_certPwd), const_cast<uint8_t *>(g_certPwd) };
    uint8_t aliasBuf[] = "RsaKeyLimit";
    struct CmBlob certAlias = { sizeof(aliasBuf), aliasBuf };
    struct CmBlob emptyKey = { 0, nullptr };

    struct CmAppCertParam param = BuildRsaAppCertParam(const_cast<struct CmBlob *>(appCert),
        &appCertPwd, &certAlias, TEST_RSA_CRED_STORE, INIT_INVALID_VALUE,
        CM_AUTH_STORAGE_LEVEL_EL2, FILE_P12, &emptyKey);
    return CmServicInstallAppCert(context, &param, keyUri);
}

int RemoveRsaTreeEntry(const char *path, const struct stat *st, int type, struct FTW *ftw)
{
    (void)st;
    (void)type;
    (void)ftw;
    return remove(path);
}

void RemoveRsaDirTree(const std::string &root)
{
    if (CmIsDirExist(root.c_str()) == CMR_OK) {
        (void)nftw(root.c_str(), RemoveRsaTreeEntry, TEST_RSA_NFTW_MAX_FDS, FTW_DEPTH | FTW_PHYS);
    }
}

/* the uid directory the engine installs public credentials into: credential/{userId}/{uid} */
std::string GetRsaUidDir()
{
    return std::string(CREDNTIAL_STORE) + std::to_string(TEST_RSA_USER) + "/" + std::to_string(TEST_RSA_UID);
}

/* the 33280-bit fixture is split across part6/part7 headers to stay under the
 * file line limit; assemble the two halves into one contiguous buffer, the
 * shape every other fixture gets from a single header array */
static uint8_t g_rsa33280P12CertInfo[
    sizeof(g_rsa33280P12CertInfoPart1) + sizeof(g_rsa33280P12CertInfoPart2)] = { 0 };

static int32_t AssembleRsa33280P12CertInfo(void)
{
    const uint32_t part1Len = sizeof(g_rsa33280P12CertInfoPart1);
    const uint32_t part2Len = sizeof(g_rsa33280P12CertInfoPart2);
    if (memcpy_s(g_rsa33280P12CertInfo, sizeof(g_rsa33280P12CertInfo),
        g_rsa33280P12CertInfoPart1, part1Len) != EOK) {
        return CM_FAILURE;
    }
    if (memcpy_s(g_rsa33280P12CertInfo + part1Len,
        sizeof(g_rsa33280P12CertInfo) - part1Len, g_rsa33280P12CertInfoPart2,
        part2Len) != EOK) {
        return CM_FAILURE;
    }
    return CM_SUCCESS;
}
} // namespace

class CmEngineAppCertRsaTest : public testing::Test {
public:
    static void SetUpTestCase(void)
    {
        /* record the runner's own token so the shared mock restores it after
         * each hap token round trip; without it the permission checks in the
         * direct engine install path read a stale token and fail with
         * CMR_ERROR_PERMISSION_DENIED */
        CmTestCommon::SetTestEnvironment(GetSelfTokenID());
        if (CmIsDirExist(CERT_DIR) != CMR_OK) {
            (void)CmMakeDir(CERT_DIR);
        }
        std::string userDir = std::string(CREDNTIAL_STORE) + std::to_string(TEST_RSA_USER);
        if (CmIsDirExist(userDir.c_str()) != CMR_OK) {
            (void)CmMakeDir(userDir.c_str());
        }
        if (CmIsDirExist(GetRsaUidDir().c_str()) != CMR_OK) {
            (void)CmMakeDir(GetRsaUidDir().c_str());
        }
        ASSERT_EQ(AssembleRsa33280P12CertInfo(), CM_SUCCESS);
        /* the install flow reads the credential level from the property rdb */
        ASSERT_EQ(CreateCertPropertyRdb(), CM_SUCCESS);
    }

    static void TearDownTestCase(void)
    {
        CmTestCommon::ResetTestEnvironment();
        /* engine-direct suites open the property rdb as this process uid; remove
         * the residue or the on-demand SA fails to open its database on first start */
        CmTestCommon::CleanupRdbResidue();
        RemoveRsaDirTree(GetRsaUidDir());
        /* the user dir was created by this process uid as well; a root-owned
         * {store}/{userId} blocks the on-demand SA (uid cert_manager_server)
         * from creating per-uid dirs for that user, which fails every later
         * SA-path install with CMR_ERROR_MAKE_DIR_FAIL. rmdir only succeeds
         * on an empty dir, so other owners' content is never touched. */
        std::string userDir = std::string(CREDNTIAL_STORE) + std::to_string(TEST_RSA_USER);
        (void)rmdir(userDir.c_str());
    }

    void SetUp()
    {
    }

    void TearDown()
    {
    }
};

/**
 * @tc.name: CmEngineRsaKeySizeLimit_001
 * @tc.desc: a 4096-bit rsa PKCS12 credential is the largest supported size and installs fine.
 * @tc.type: FUNC
 */
HWTEST_F(CmEngineAppCertRsaTest, CmEngineRsaKeySizeLimit_001, TestSize.Level0)
{
    /* the el2 key import into HUKS additionally requires the across-accounts permission */
    const std::vector<std::string> installPermList = {
        "ohos.permission.ACCESS_CERT_MANAGER_INTERNAL",
        "ohos.permission.ACCESS_CERT_MANAGER",
        "ohos.permission.ACCESS_USER_TRUSTED_CERT",
        "ohos.permission.ACCESS_SYSTEM_APP_CERT",
        "ohos.permission.CRYPTO_EXTENSION_REGISTER",
        "ohos.permission.INTERACT_ACROSS_LOCAL_ACCOUNTS",
    };
    MockHapToken mockHap(installPermList);
    struct CmContext context = BuildRsaTestContext(TEST_RSA_USER, TEST_RSA_UID);
    struct CmBlob appCert = { sizeof(g_rsa4096P12CertInfo),
        const_cast<uint8_t *>(g_rsa4096P12CertInfo) };
    uint8_t uriBuf[MAX_LEN_URI] = { 0 };
    struct CmBlob keyUri = { sizeof(uriBuf), uriBuf };

    ASSERT_EQ(InstallRsaP12Cert(&appCert, &context, &keyUri), CM_SUCCESS);
    EXPECT_EQ(strlen(reinterpret_cast<char *>(uriBuf)) > 0, true);

    /* cleanup the credential installed by the case so the store stays empty */
    EXPECT_EQ(CmRemoveAppCert(&context, &keyUri, TEST_RSA_CRED_STORE), CM_SUCCESS);
}

/**
 * @tc.name: CmEngineRsaKeySizeLimit_002
 * @tc.desc: a 8192-bit rsa PKCS12 credential fits the 4096-byte component limit and is rejected by the huks import.
 * @tc.type: FUNC
 */
HWTEST_F(CmEngineAppCertRsaTest, CmEngineRsaKeySizeLimit_002, TestSize.Level0)
{
    MockHapToken mockHap;
    struct CmContext context = BuildRsaTestContext(TEST_RSA_USER, TEST_RSA_UID);
    struct CmBlob appCert = { sizeof(g_rsa8192P12CertInfo),
        const_cast<uint8_t *>(g_rsa8192P12CertInfo) };
    uint8_t uriBuf[MAX_LEN_URI] = { 0 };
    struct CmBlob keyUri = { sizeof(uriBuf), uriBuf };

    ASSERT_EQ(InstallRsaP12Cert(&appCert, &context, &keyUri), CMR_ERROR_KEY_IMPORT_FAILED);
}

/**
 * @tc.name: CmEngineRsaKeySizeLimit_003
 * @tc.desc: the huks-rejected oversized credential leaves nothing behind in the store.
 * @tc.type: FUNC
 */
HWTEST_F(CmEngineAppCertRsaTest, CmEngineRsaKeySizeLimit_003, TestSize.Level0)
{
    MockHapToken mockHap;
    struct CmContext context = BuildRsaTestContext(TEST_RSA_USER, TEST_RSA_UID);
    struct CmBlob appCert = { sizeof(g_rsa8192P12CertInfo),
        const_cast<uint8_t *>(g_rsa8192P12CertInfo) };
    uint8_t uriBuf[MAX_LEN_URI] = { 0 };
    struct CmBlob keyUri = { sizeof(uriBuf), uriBuf };

    ASSERT_EQ(InstallRsaP12Cert(&appCert, &context, &keyUri), CMR_ERROR_KEY_IMPORT_FAILED);

    struct CmBlob fileNames[MAX_COUNT_CERTIFICATE];
    (void)memset_s(fileNames, sizeof(fileNames), 0, sizeof(fileNames));
    uint32_t fileCount = 0;
    ASSERT_EQ(CmServiceGetAppCertList(&context, TEST_RSA_CRED_STORE, fileNames,
        MAX_COUNT_CERTIFICATE, &fileCount), CM_SUCCESS);
    EXPECT_EQ(fileCount, TEST_RSA_LIST_FILE_COUNT);
    CmFreeFileNames(fileNames, MAX_COUNT_CERTIFICATE);
}

/**
 * @tc.name: CmEngineRsaKeySizeLimit_004
 * @tc.desc: a 33280-bit rsa PKCS12 credential exceeds the 4096-byte component limit and is rejected by cm.
 * @tc.type: FUNC
 */
HWTEST_F(CmEngineAppCertRsaTest, CmEngineRsaKeySizeLimit_004, TestSize.Level0)
{
    MockHapToken mockHap;
    struct CmContext context = BuildRsaTestContext(TEST_RSA_USER, TEST_RSA_UID);
    struct CmBlob appCert = { sizeof(g_rsa33280P12CertInfo), g_rsa33280P12CertInfo };
    uint8_t uriBuf[MAX_LEN_URI] = { 0 };
    struct CmBlob keyUri = { sizeof(uriBuf), uriBuf };

    ASSERT_EQ(InstallRsaP12Cert(&appCert, &context, &keyUri), CMR_ERROR_INVALID_ARGUMENT);
}

/**
 * @tc.name: CmEngineRsaKeySizeLimit_005
 * @tc.desc: the cm-rejected oversized credential leaves nothing behind in the store.
 * @tc.type: FUNC
 */
HWTEST_F(CmEngineAppCertRsaTest, CmEngineRsaKeySizeLimit_005, TestSize.Level0)
{
    MockHapToken mockHap;
    struct CmContext context = BuildRsaTestContext(TEST_RSA_USER, TEST_RSA_UID);
    struct CmBlob appCert = { sizeof(g_rsa33280P12CertInfo), g_rsa33280P12CertInfo };
    uint8_t uriBuf[MAX_LEN_URI] = { 0 };
    struct CmBlob keyUri = { sizeof(uriBuf), uriBuf };

    ASSERT_EQ(InstallRsaP12Cert(&appCert, &context, &keyUri), CMR_ERROR_INVALID_ARGUMENT);

    struct CmBlob fileNames[MAX_COUNT_CERTIFICATE];
    (void)memset_s(fileNames, sizeof(fileNames), 0, sizeof(fileNames));
    uint32_t fileCount = 0;
    ASSERT_EQ(CmServiceGetAppCertList(&context, TEST_RSA_CRED_STORE, fileNames,
        MAX_COUNT_CERTIFICATE, &fileCount), CM_SUCCESS);
    EXPECT_EQ(fileCount, TEST_RSA_LIST_FILE_COUNT);
    CmFreeFileNames(fileNames, MAX_COUNT_CERTIFICATE);
}
