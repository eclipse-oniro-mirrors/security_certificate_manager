/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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
#include <cerrno>
#include <memory>
#include <sys/stat.h>
#include <unistd.h>

#include "cert_manager_api.h"
#include "cm_cert_data_ecc.h"
#include "cm_cert_data_part1_rsa.h"
#include "cm_cert_data_part3_rsa.h"
#include "cm_cert_data_chain_key.h"
#include "cm_mem.h"
/* cert_manager_uri.h includes cert_manager_mem.h whose guard CM_MEM_H collides with
 * cm_mem.h; keep cm_mem.h first so the CmMalloc/CmFree declarations are not shadowed */
#include "cert_manager_uri.h"
#include "cert_manager_auth_mgr.h"
#include "cm_test_common.h"
#include "cm_cert_property_rdb.h"
#include "cm_rdb_config.h"
#include "cm_rdb_data_manager.h"
#include "cert_manager.h"
#include "cert_manager_app_cert_process.h"
#include "cert_manager_key_operation.h"
#include "cert_manager_storage.h"

#include "accesstoken_kit.h"
#include "token_setproc.h"
#include "access_token.h"

using namespace testing::ext;
using namespace CertmanagerTest;
using namespace OHOS::Security::AccessToken;
using OHOS::Security::CertManager::CmRdbDataManager;
using OHOS::Security::CertManager::RdbConfig;
namespace {
static uint32_t g_selfTokenId = 0;
static MockHapToken* g_MockHap = nullptr;
struct CredentialResult {
    struct Credential certificate;
    bool bExpectResult;
};

struct CredentialResult g_credentialexpectResult[] = {
    {
        { 1, "ak", "keyA", "oh:t=ak;o=keyA;u=0;a=0", 2, 1, { 1961, nullptr } }, true /* cert num is 2, len is 1961 */
    }
};

struct CredentialAbstractResult {
    struct CredentialAbstract credentialAbstract;
    bool bExpectResult;
};

struct CredentialAbstractResult g_expectList[] = {
    {
        { "ak", "keyA", "oh:t=ak;o=keyA;u=100;a=500" }, false
    },
    {
        { "ak", "keyA", "oh:t=ak;o=keyA;u=0;a=0" }, true
    },
    {
        { "ak", "keyA", "oh:t=ak;o=keyA;u=200;a=0" }, false
    }
};

static const struct CmBlob g_appCert = { sizeof(g_rsa2048P12CertInfo), const_cast<uint8_t *>(g_rsa2048P12CertInfo) };
static const struct CmBlob g_eccAppCert = { sizeof(g_eccP256P12CertInfo), const_cast<uint8_t *>(g_eccP256P12CertInfo) };
static const struct CmBlob g_appCertPwd = { sizeof(g_certPwd), const_cast<uint8_t *>(g_certPwd) };

static const uint8_t P12_ABNORMAL_CERTINFO[] = {
    0x30, 0x82, 0x0b, 0xc1, 0x02, 0x01, 0x03, 0x30, 0x82, 0x0b, 0x87, 0x06, 0x09, 0x2a, 0x86, 0x48,
    0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x82, 0x0b, 0x78, 0x04, 0x82, 0x0b, 0x74, 0x30, 0x82,
    0x0b, 0x70, 0x30, 0x82, 0x06, 0x27, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07,
    0x06, 0xa0, 0x82, 0x06, 0x18, 0x30, 0x82, 0x06, 0x14, 0x02, 0x01, 0x00, 0x30, 0x82, 0x06, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0x30, 0x1c, 0x06, 0x0a, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03, 0x30, 0x0e, 0x04, 0x08, 0x1a, 0x8f, 0xc1,
    0xd1, 0xda, 0x6c, 0xd1, 0xa9, 0x02, 0x02, 0x08, 0x00, 0x80, 0x82, 0x05, 0xe0, 0xd0, 0x2f, 0x2d,
    0x52, 0x09, 0x86, 0x55, 0x53, 0xf0, 0x49, 0x8f, 0x00, 0xa1, 0x4d, 0x21, 0xc8, 0xb4, 0xad, 0x27,
    0x12, 0x44, 0xab, 0x4d, 0x10, 0x14, 0xe3, 0x3c, 0x9a, 0x05, 0x77, 0x51, 0x90, 0x4a, 0x3a, 0x8a,
    0x09, 0xa9, 0x4b, 0x36, 0x50, 0x60, 0x22, 0x4b, 0x77, 0x12, 0x5c, 0x2f, 0x60, 0xd3, 0xd9, 0x30,
    0x94, 0x4d, 0x9e, 0x81, 0xc3, 0xe9, 0x9d, 0xd9, 0x47, 0xb3, 0x54, 0xa2, 0x9a, 0x8f, 0xe7, 0x58,
    0x95, 0xd7, 0x48, 0x87, 0xc4, 0x40, 0xad, 0x9a, 0x42, 0x1d, 0x36, 0xb7, 0x48, 0xbc, 0x70, 0x8c,
    0x84, 0xcb, 0x3c, 0x02, 0x25, 0x9f, 0xfe, 0x2c, 0x4a, 0x76, 0xb1, 0x27, 0x94, 0x8f, 0xb0, 0x07,
    0xf0, 0xc0, 0x00, 0x3a, 0x69, 0x16, 0xe1, 0x63, 0x0c, 0xe5, 0x92, 0xc2, 0x7d, 0x99, 0xd9, 0x11,
    0x40, 0xd8, 0x64, 0xab, 0x13, 0xda, 0x73, 0x7b, 0x12, 0x53, 0xb1, 0x0b, 0x0c, 0x67, 0x81, 0xe1,
    0xf5, 0x59, 0x3a, 0xc7, 0xe0, 0xe9, 0xda, 0x12, 0xc7, 0x2b, 0xab, 0x3d, 0xbc, 0x10, 0x3d, 0x1a,
    0x88, 0xc7, 0x1d, 0x31, 0x5f, 0x39, 0x63, 0x51, 0x8b, 0x11, 0x99, 0x05, 0xf9, 0x40, 0x42, 0x27,
    0xad, 0x75, 0x6f, 0xe2, 0x2d, 0x66, 0x28, 0x97, 0x7c, 0x6f, 0xf4, 0xfc, 0x95, 0xaa, 0x67, 0x81,
    0xd8, 0x15, 0x3c, 0xf4, 0x7b, 0x97, 0x08, 0x7b, 0x1b, 0x8c, 0xd3, 0x45, 0x8b, 0x96, 0x54, 0x2c,
    0xb1, 0x00, 0x87, 0x59, 0x5c, 0x94, 0x78, 0x29, 0xaa, 0x7b, 0x9c, 0x5c, 0x61, 0xff, 0xcc, 0x32,
    0x14, 0x4e, 0xc3, 0x1b, 0x96
};

constexpr uint32_t TEST_ROLLBACK_USER_ID = 100;
constexpr uint32_t TEST_ROLLBACK_UID = 55500137;
constexpr uint32_t TEST_RDB_ROLLBACK_UID = 55500138;

static constexpr char CM_TEST_INSERT_BLOCK_TRIGGER[] = "cm_test_block_cert_property_insert";

/* Blocks cert_property inserts through a TEMP trigger so the install fails
 * exactly at RdbInsertCertProperty and its rollback branch runs. relational_
 * store rejects raw BEGIN/COMMIT/ROLLBACK through ExecuteSql (SqliteUtils::
 * IsSpecial -> E_NOT_SUPPORT), and in this process the engine shares the one
 * cached RdbStore whose writer pool holds exactly one connection, so the TEMP
 * trigger created on that connection also fires for the engine's own INSERT
 * (INSERT OR REPLACE included), while the level query (SELECT) inside the
 * install flow still succeeds. Being TEMP, the trigger lives only inside
 * this connection's temp schema: the guard drops it on scope exit and even
 * a hard crash leaves no schema residue in cert_manager.db. */
class RdbInsertBlockGuard {
public:
    explicit RdbInsertBlockGuard(const std::shared_ptr<CmRdbDataManager> &mgr) : mgr_(mgr)
    {
        const std::string dropSql = std::string("DROP TRIGGER IF EXISTS ") + CM_TEST_INSERT_BLOCK_TRIGGER;
        (void)mgr_->ExecuteSql(dropSql, {});
        const std::string createSql = std::string("CREATE TEMP TRIGGER ") + CM_TEST_INSERT_BLOCK_TRIGGER +
            " BEFORE INSERT ON " + CERT_PROPERTY_TABLE_NAME +
            " BEGIN SELECT RAISE(ABORT, 'cm test block insert'); END;";
        blocked_ = mgr_->ExecuteSql(createSql, {});
    }

    ~RdbInsertBlockGuard()
    {
        if (blocked_) {
            const std::string dropSql = std::string("DROP TRIGGER IF EXISTS ") + CM_TEST_INSERT_BLOCK_TRIGGER;
            (void)mgr_->ExecuteSql(dropSql, {});
        }
    }

    bool IsBlocked() const
    {
        return blocked_;
    }

    RdbInsertBlockGuard(const RdbInsertBlockGuard &) = delete;
    RdbInsertBlockGuard &operator=(const RdbInsertBlockGuard &) = delete;

private:
    std::shared_ptr<CmRdbDataManager> mgr_;
    bool blocked_ = false;
};

/* Removes the root-owned residue a rollback test leaves when an ASSERT aborts
 * it midway: a credential still installed (whose engine rollback never ran,
 * leaking the imported huks key), the placeholder directory occupying the
 * cert file path, and the isolated uid/user directories created by the
 * install flow. rmdir only removes empty directories, so other owners' data
 * is never touched. */
class RollbackResidueGuard {
public:
    RollbackResidueGuard(const struct CmContext &context, uint32_t store) : context_(context), store_(store) {}

    void TrackCertFilePath(const char *path)
    {
        if (path != nullptr) {
            certFilePath_ = path;
        }
    }

    void TrackUidPath(const char *path)
    {
        if (path != nullptr) {
            uidPath_ = path;
        }
    }

    void TrackKeyUri(const struct CmBlob &keyUri)
    {
        if (keyUri.data == nullptr || keyUri.size == 0) {
            return;
        }
        const char *uri = reinterpret_cast<const char *>(keyUri.data);
        uri_ = std::string(uri, strnlen(uri, keyUri.size));
    }

    ~RollbackResidueGuard()
    {
        if (!uri_.empty()) {
            struct CmBlob keyUri = { static_cast<uint32_t>(uri_.length() + 1),
                reinterpret_cast<uint8_t *>(const_cast<char *>(uri_.c_str())) };
            (void)CmRemoveAppCert(&context_, &keyUri, store_); /* best-effort: no key leak when aborted early */
        }
        if (!certFilePath_.empty()) {
            (void)rmdir(certFilePath_.c_str());
        }
        if (!uidPath_.empty()) {
            (void)rmdir(uidPath_.c_str());
            std::string userPath = uidPath_;
            std::string::size_type lastSlash = userPath.find_last_of('/');
            if (lastSlash != std::string::npos) {
                userPath.resize(lastSlash);
                (void)rmdir(userPath.c_str());
            }
        }
    }

    RollbackResidueGuard(const RollbackResidueGuard &) = delete;
    RollbackResidueGuard &operator=(const RollbackResidueGuard &) = delete;

private:
    struct CmContext context_;
    uint32_t store_;
    std::string uri_;
    std::string certFilePath_;
    std::string uidPath_;
};

/* isolated per-test identity for the rollback tests: a dedicated uid keeps
 * the cert file directory away from the shared suite fixtures */
static struct CmContext MakeRollbackContext(uint32_t uid)
{
    struct CmContext context = { 0 };
    context.userId = TEST_ROLLBACK_USER_ID;
    context.uid = uid;
    const char *pkgName = "cm_sdk_test";
    (void)memcpy_s(context.packageName, sizeof(context.packageName), pkgName, strlen(pkgName));
    return context;
}

/* rmdir-only-empty sweep of the isolated rollback-test uid directories (and
 * their user directory) that a crashed previous run may have left root-owned
 * under the service storage: mirrors CleanupRdbResidue for the cert file
 * tree, keeping the first-touch order harmless for the on-demand SA. */
static void CleanupRollbackCertDirResidue(void)
{
    const uint32_t residueUids[] = { TEST_ROLLBACK_UID, TEST_RDB_ROLLBACK_UID };
    for (uint32_t uid : residueUids) {
        struct CmContext context = MakeRollbackContext(uid);
        char uidPath[CERT_MAX_PATH_LEN] = { 0 };
        if (ConstructUidPath(&context, CM_SYS_CREDENTIAL_STORE, uidPath, sizeof(uidPath)) != CM_SUCCESS) {
            continue;
        }
        (void)rmdir(uidPath);
        char *lastSlash = strrchr(uidPath, '/');
        if (lastSlash != nullptr) {
            *lastSlash = '\0';
            (void)rmdir(uidPath);
        }
    }
}

/* sys credential store install parameter matching the rollback test profile */
static struct CmAppCertParam MakeSysCredCertParam(const struct CmContext &context, struct CmBlob *certAlias)
{
    struct CmAppCertParam certParam = { 0 };
    certParam.appCert = const_cast<struct CmBlob *>(&g_appCert);
    certParam.appCertPwd = const_cast<struct CmBlob *>(&g_appCertPwd);
    certParam.certAlias = certAlias;
    certParam.store = CM_SYS_CREDENTIAL_STORE;
    certParam.userId = context.userId;
    certParam.level = CM_AUTH_STORAGE_LEVEL_EL1;
    certParam.credFormat = FILE_P12;
    certParam.aliasFormat = DEFAULT_FORMAT;
    return certParam;
}

/* in-process probe: whether the huks key referenced by keyUri exists */
static bool CmTestIsSignKeyExist(const struct CmContext *context, const struct CmBlob *keyUri)
{
    struct CmSignatureSpec spec = { CM_KEY_PURPOSE_SIGN, CM_PADDING_PSS, CM_DIGEST_SHA256 };
    uint64_t handleValue = 0;
    struct CmBlob handle = { sizeof(handleValue), reinterpret_cast<uint8_t *>(&handleValue) };

    int32_t ret = CmKeyOpInit(context, keyUri, &spec, CM_AUTH_STORAGE_LEVEL_EL1, &handle);
    if (ret != CM_SUCCESS) {
        return false; /* init fails when the key does not exist */
    }
    (void)CmKeyOpProcess(SIGN_VERIFY_CMD_ABORT, context, &handle, NULL, NULL);
    return true;
}

static bool FindCredentialAbstract(const struct CredentialAbstract *abstract, const struct CredentialList *listCert)
{
    if (abstract == nullptr || listCert == nullptr || listCert->credentialCount == 0) {
        return false;
    }
    for (uint32_t i = 0; i < listCert->credentialCount; ++i) {
        if (CompareCredentialList(abstract, &(listCert->credentialAbstract[i]))) {
            return true;
        }
    }
    return false;
}

class CmAppCertTest : public testing::Test {
public:
    static void SetUpTestCase(void);

    static void TearDownTestCase(void);

    void SetUp();

    void TearDown();
};

void CmAppCertTest::SetUpTestCase(void)
{
    CmTestCommon::CleanupRdbResidue();
    CleanupRollbackCertDirResidue();
    g_selfTokenId = GetSelfTokenID();
    CmTestCommon::SetTestEnvironment(g_selfTokenId);
}

void CmAppCertTest::TearDownTestCase(void)
{
    CmTestCommon::CleanupRdbResidue();
    CleanupRollbackCertDirResidue();
    CmTestCommon::ResetTestEnvironment();
}

void CmAppCertTest::SetUp()
{
    g_MockHap = new (std::nothrow) MockHapToken();
}

void CmAppCertTest::TearDown()
{
    if (g_MockHap != nullptr) {
        delete g_MockHap;
        g_MockHap = nullptr;
    }
}

/**
 * @tc.name: AppCertInstallBaseTest001
 * @tc.desc: Test CertManager Install app cert interface base function
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertInstallBaseTest001, TestSize.Level0)
{
    char retUriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(retUriBuf), reinterpret_cast<uint8_t *>(retUriBuf) };

    uint8_t certAliasBuf[] = "keyA";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    int32_t ret = CmInstallAppCert(&g_appCert, &g_appCertPwd, &certAlias, CM_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertInstallBaseTest001 credentail test failed, retcode:" << ret;

    ret = CmUninstallAllAppCert();
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAllTest test failed, retcode:" << ret;

    ret = CmInstallAppCert(&g_appCert, &g_appCertPwd, &certAlias, CM_PRI_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertInstallBaseTest001 pri_credentail test failed, retcode:" << ret;

    char uriBuf[] = "oh:t=ak;o=keyA;u=0;a=0";
    EXPECT_EQ(strcmp(uriBuf, (char *)keyUri.data), 0) << "strcmp failed";

    ret = CmUninstallAllAppCert();
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAllTest test failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertInstallBaseTest002
 * @tc.desc: Test CertManager Install app cert interface base function
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertInstallBaseTest002, TestSize.Level0)
{
    uint8_t keyUriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(keyUriBuf), keyUriBuf };

    uint8_t appCertPwdBuf[] = "12345678";
    struct CmBlob appCertPwd = { sizeof(appCertPwdBuf), appCertPwdBuf };

    uint8_t certAliasBuf[] = "keyA";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    int32_t ret = CmInstallAppCert(&g_appCert, &appCertPwd, &certAlias, CM_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CMR_ERROR_PASSWORD_IS_ERR) << "AppCertInstallBaseTest002 credentail test failed, retcode:" << ret;

    ret = CmInstallAppCert(&g_appCert, &appCertPwd, &certAlias, CM_PRI_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CMR_ERROR_PASSWORD_IS_ERR)
        << "AppCertInstallBaseTest002 pri_credentail test failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertInstallTest003
 * @tc.desc: Test CertManager Install app cert interface base function
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertInstallTest003, TestSize.Level0)
{
    uint8_t certAliasBuf[] = "AppCertInstallTest003";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    struct CmBlob appCert = { sizeof(P12_ABNORMAL_CERTINFO), const_cast<uint8_t *>(P12_ABNORMAL_CERTINFO) };

    uint8_t keyUriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(keyUriBuf), keyUriBuf };

    int32_t ret = CmInstallAppCert(&appCert, &g_appCertPwd, &certAlias, CM_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_CERT_FORMAT) << "AppCertInstallTest003 credentail test failed, retcode:" << ret;

    ret = CmInstallAppCert(&appCert, &g_appCertPwd, &certAlias, CM_PRI_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_CERT_FORMAT) <<
        "AppCertInstallTest003 pri_credentail test failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertInstallAbnormalTest004
 * @tc.desc: Test CertManager install app cert interface abnormal function
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertInstallAbnormalTest004, TestSize.Level0)
{
    uint8_t certAliasBuf[] = "keyA";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    uint8_t keyUriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(keyUriBuf), keyUriBuf };

    int32_t ret = CmInstallAppCert(&g_appCert, &g_appCertPwd, &certAlias, CM_SYS_CREDENTIAL_STORE + 1, &keyUri);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT) << "AppCertInstallAbnormalTest004 test failed, retcode:" << ret;

    ret = CmInstallAppCert(&g_appCert, &g_appCertPwd, &certAlias, CM_SYS_CREDENTIAL_STORE + 1, &keyUri);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT) << "AppCertInstallAbnormalTest004 privite test failed, retcode:" << ret;

    ret = CmUninstallAllAppCert();
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAllTest 005 test failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertInstallBaseEccTest005
 * @tc.desc: Test CertManager Install app cert interface base function
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertInstallBaseEccTest005, TestSize.Level0)
{
    uint8_t keyUriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(keyUriBuf), keyUriBuf };

    uint8_t certAliasBuf[] = "keyB";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    int32_t ret = CmInstallAppCert(&g_eccAppCert, &g_appCertPwd, &certAlias, CM_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertInstallBaseEccTest005 test failed, retcode:" << ret;

    ret = CmUninstallAllAppCert();
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAllTest 005 test failed, retcode:" << ret;

    ret = CmInstallAppCert(&g_eccAppCert, &g_appCertPwd, &certAlias, CM_PRI_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertInstallBaseEccTest005 privite test failed, retcode:" << ret;

    ret = CmUninstallAllAppCert();
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAllTest 005 test failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertInstallBaseSM2Test001
 * @tc.desc: install public and private sm2, oid is valid
 * @tc.type: FUNC
 */
HWTEST_F(CmAppCertTest, AppCertInstallBaseSM2Test001, TestSize.Level0)
{
    uint8_t keyUriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(keyUriBuf), keyUriBuf };

    uint8_t certAliasBuf[] = "testForSm2";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    int32_t ret = CmInstallAppCert(&g_sm2AppCert, &g_appSM2CertPwd, &certAlias, CM_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "BaseSM2Test001 public test failed, retcode:" << ret;

    ret = CmUninstallAllAppCert();
    EXPECT_EQ(ret, CM_SUCCESS) << "BaseSM2Test001 test failed, retcode:" << ret;

    keyUri.size = sizeof(keyUriBuf);
    ret = CmInstallAppCert(&g_sm2AppCert, &g_appSM2CertPwd, &certAlias, CM_PRI_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "BaseSM2Test001 privite test failed, retcode:" << ret;

    ret = CmUninstallAllAppCert();
    EXPECT_EQ(ret, CM_SUCCESS) << "BaseSM2Test001 test failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertInstallBaseSM2Test002
 * @tc.desc: install public and private sm2, oid is valid data2
 * @tc.type: FUNC
 */
HWTEST_F(CmAppCertTest, AppCertInstallBaseSM2Test002, TestSize.Level0)
{
    uint8_t keyUriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(keyUriBuf), keyUriBuf };

    uint8_t certAliasBuf[] = "testForSm2_2";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    int32_t ret = CmInstallAppCert(&g_sm2AppCert2, &g_appSM2CertPwd, &certAlias, CM_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "BaseSM2Test002 public test failed, retcode:" << ret;

    ret = CmUninstallAllAppCert();
    EXPECT_EQ(ret, CM_SUCCESS) << "BaseSM2Test001 test failed, retcode:" << ret;

    keyUri.size = sizeof(keyUriBuf);
    ret = CmInstallAppCert(&g_sm2AppCert2, &g_appSM2CertPwd, &certAlias, CM_PRI_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "BaseSM2Test002 privite test failed, retcode:" << ret;

    ret = CmUninstallAllAppCert();
    EXPECT_EQ(ret, CM_SUCCESS) << "BaseSM2Test001 test failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertInstallBaseSM2Test003
 * @tc.desc: install public and private sm2, oid is invalid
 * @tc.type: FUNC
 */
HWTEST_F(CmAppCertTest, AppCertInstallBaseSM2Test003, TestSize.Level0)
{
    uint8_t keyUriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(keyUriBuf), keyUriBuf };

    uint8_t certAliasBuf[] = "testForSm2_2";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    int32_t ret = CmInstallAppCert(&g_sm2AppCert3, &g_appSM2CertPwd, &certAlias, CM_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_CERT_FORMAT) << "BaseSM2Test002 public test failed, retcode:" << ret;

    keyUri.size = sizeof(keyUriBuf);
    ret = CmInstallAppCert(&g_sm2AppCert3, &g_appSM2CertPwd, &certAlias, CM_PRI_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_CERT_FORMAT) << "BaseSM2Test002 privite test failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertInstallAbnormalTest005
 * @tc.desc: Test CertManager Install app cert alias not include \0
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertInstallAbnormalTest005, TestSize.Level0)
{
    uint8_t keyUriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(keyUriBuf), keyUriBuf };

    uint8_t aliasBuf[] = "keyB";
    struct CmBlob certAlias = { sizeof(aliasBuf) - 1, aliasBuf }; /* not include '\0' */

    int32_t ret = CmInstallAppCert(&g_eccAppCert, &g_appCertPwd, &certAlias, CM_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT) << "AppCertInstallAbnormalTest005 test failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertInstallBaseEccTest006
 * @tc.desc: Test CertManager Install app cert pwd not include \0
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertInstallAbnormalTest006, TestSize.Level0)
{
    uint8_t keyUriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(keyUriBuf), keyUriBuf };

    uint8_t aliasBuf[] = "keyC";
    struct CmBlob certAlias = { sizeof(aliasBuf), aliasBuf };

    uint8_t pwdBuf[] = "123";
    struct CmBlob pwd = { sizeof(pwdBuf) - 1, pwdBuf }; /* not include '\0' */

    int32_t ret = CmInstallAppCert(&g_eccAppCert, &pwd, &certAlias, CM_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT) << "AppCertInstallAbnormalTest006 test failed, retcode:" << ret;
}

/**
 * @tc.name: CmGetAppCertBaseTest001
 * @tc.desc: Test CertManager get app cert interface base function
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, CmGetAppCertBaseTest001, TestSize.Level0)
{
    uint8_t certAliasBuf[] = "keyA";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    uint8_t uriBuf[MAX_LEN_URI] = {0};
    struct CmBlob retUri = { sizeof(uriBuf), uriBuf };

    int32_t ret = CmInstallAppCert(&g_appCert, &g_appCertPwd, &certAlias, CM_CREDENTIAL_STORE, &retUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "CmGetAppCertBaseTest001 test failed, retcode:" << ret;

    struct Credential certificate;
    (void)memset_s(&certificate, sizeof(Credential), 0, sizeof(Credential));
    certificate.credData.data = static_cast<uint8_t *>(CmMalloc(MAX_LEN_CERTIFICATE_CHAIN));
    ASSERT_TRUE(certificate.credData.data != nullptr);
    certificate.credData.size = MAX_LEN_CERTIFICATE_CHAIN;

    ret = CmGetAppCert(&retUri, CM_CREDENTIAL_STORE, &certificate);
    EXPECT_EQ(ret, CM_SUCCESS) << "CmGetAppCertBaseTest001 test failed, retcode:" << ret;

    FreeCMBlobData(&certificate.credData);
}

/**
 * @tc.name: CmGetAppCertPerformanceTest002
 * @tc.desc: Test CertManager get app cert interface performance
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, CmGetAppCertPerformanceTest002, TestSize.Level0)
{
    uint32_t times = 1;
    uint8_t certAliasBuf[] = "keyA";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    uint8_t uriBuf[MAX_LEN_URI] = {0};
    struct CmBlob retUri = { sizeof(uriBuf), uriBuf };

    int32_t ret = CmInstallAppCert(&g_appCert, &g_appCertPwd, &certAlias, CM_CREDENTIAL_STORE, &retUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "CmGetAppCertPerformanceTest002 install failed, retcode:" << ret;

    struct Credential certificate;
    for (uint32_t i = 0; i < times; i++) {
        (void)memset_s(&certificate, sizeof(Credential), 0, sizeof(Credential));
        certificate.credData.data = static_cast<uint8_t *>(CmMalloc(MAX_LEN_CERTIFICATE_CHAIN));
        ASSERT_TRUE(certificate.credData.data != nullptr);
        certificate.credData.size = MAX_LEN_CERTIFICATE_CHAIN;

        ret = CmGetAppCert(&retUri, CM_CREDENTIAL_STORE, &certificate);
        EXPECT_EQ(ret, CM_SUCCESS) << "CmGetAppCertPerformanceTest002 get failed,retcode:" << ret;

        EXPECT_EQ(CompareCredential(&certificate, &(g_credentialexpectResult[0].certificate)), true);
        FreeCMBlobData(&(certificate.credData));
    }
}

/**
 * @tc.name: CmGetAppBaseCertTest003
 * @tc.desc: Test CertManager get app cert interface base function
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, CmGetAppBaseCertTest003, TestSize.Level0)
{
    uint8_t certAliasBuf[] = "keyC";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    uint8_t uriBuf[MAX_LEN_URI] = {0};
    struct CmBlob retUri = { sizeof(uriBuf), uriBuf };

    int32_t ret = CmInstallAppCert(&g_appCert, &g_appCertPwd, &certAlias, CM_CREDENTIAL_STORE, &retUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "CmGetAppBaseCertTest003 install failed, retcode:" << ret;

    struct Credential firstcertificate;
    (void)memset_s(&firstcertificate, sizeof(Credential), 0, sizeof(Credential));
    firstcertificate.credData.data = static_cast<uint8_t *>(CmMalloc(MAX_LEN_CERTIFICATE_CHAIN));
    ASSERT_TRUE(firstcertificate.credData.data != nullptr);
    firstcertificate.credData.size = MAX_LEN_CERTIFICATE_CHAIN;

    ret = CmGetAppCert(&retUri, CM_CREDENTIAL_STORE, &firstcertificate);
    EXPECT_EQ(ret, CM_SUCCESS) << "first CmGetAppCert failed, retcode:" << ret;

    struct Credential secondcertificate;
    (void)memset_s(&secondcertificate, sizeof(Credential), 0, sizeof(Credential));
    secondcertificate.credData.data = static_cast<uint8_t *>(CmMalloc(MAX_LEN_CERTIFICATE_CHAIN));
    ASSERT_TRUE(secondcertificate.credData.data != nullptr);
    secondcertificate.credData.size = MAX_LEN_CERTIFICATE_CHAIN;

    ret = CmGetAppCert(&retUri, CM_CREDENTIAL_STORE, &secondcertificate);
    EXPECT_EQ(ret, CM_SUCCESS) << "second CmGetAppCert failed, retcode:" << ret;

    EXPECT_EQ(CompareCredential(&firstcertificate, &secondcertificate), true);
    FreeCMBlobData(&(firstcertificate.credData));
    FreeCMBlobData(&(secondcertificate.credData));

    (void)CmUninstallAppCert(&retUri, CM_CREDENTIAL_STORE);
}

/**
 * @tc.name: CmGetAppCertAbnormalTest004
 * @tc.desc: Test CertManager get app cert interface abnormal function
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, CmGetAppCertAbnormalTest004, TestSize.Level0)
{
    uint8_t keyUriBuf[] = "oh:t=ak;o=key004;u=0;a=0";
    struct CmBlob keyUri = { sizeof(keyUriBuf), keyUriBuf };

    struct Credential certificate;
    (void)memset_s(&certificate, sizeof(Credential), 0, sizeof(Credential));
    certificate.credData.data = static_cast<uint8_t *>(CmMalloc(MAX_LEN_CERTIFICATE_CHAIN));
    ASSERT_TRUE(certificate.credData.data != nullptr);
    certificate.credData.size = MAX_LEN_CERTIFICATE_CHAIN;

    int32_t ret = CmGetAppCert(nullptr, CM_CREDENTIAL_STORE, &certificate);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT) << "CmGetAppCertAbnormalTest004 01 failed, retcode:" << ret;

    ret = CmGetAppCert(&keyUri, CM_CREDENTIAL_STORE, nullptr);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT) << "CmGetAppCertAbnormalTest004 02 failed, retcode:" << ret;

    ret = CmGetAppCert(&keyUri, CM_SYS_CREDENTIAL_STORE + 1, &certificate);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT) << "CmGetAppCertAbnormalTest004 03 failed, retcode:" << ret;

    ret = CmUninstallAllAppCert();
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAllTest 004 test failed, retcode:" << ret;

    FreeCMBlobData(&(certificate.credData));
}

/**
 * @tc.name: CmGetAppCertListPerformanceTest001
 * @tc.desc: Test CertManager get app cert list interface performance
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, CmGetAppCertListPerformanceTest001, TestSize.Level0)
{
    uint8_t certAliasBuf[] = "keyA";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    uint8_t uriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(uriBuf), uriBuf };

    int32_t ret = CmInstallAppCert(&g_appCert, &g_appCertPwd, &certAlias, CM_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "CmGetAppCertListPerformanceTest001 install failed, retcode:" << ret;

    ret = CmUninstallAllAppCert();
    EXPECT_EQ(ret, CM_SUCCESS) << "CmGetAppCertListPerformanceTest001 test failed, retcode:" << ret;

    ret = CmInstallAppCert(&g_appCert, &g_appCertPwd, &certAlias, CM_PRI_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "CmGetAppCertListPerformanceTest001 private install failed, retcode:" << ret;

    struct CredentialList certificateList = { 0, nullptr };
    uint32_t buffSize = MAX_COUNT_CERTIFICATE * sizeof(struct CredentialAbstract);
    certificateList.credentialAbstract = static_cast<struct CredentialAbstract *>(CmMalloc(buffSize));
    ASSERT_TRUE(certificateList.credentialAbstract != nullptr);

    uint32_t times = 1;
    for (uint32_t i = 0; i < times; i++) {
        certificateList.credentialCount = MAX_COUNT_CERTIFICATE;
        (void)memset_s(certificateList.credentialAbstract, buffSize, 0, buffSize);
        ret = CmGetAppCertList(CM_PRI_CREDENTIAL_STORE, &certificateList);
        EXPECT_EQ(ret, CM_SUCCESS) << "CmGetAppCertListTest test failed, retcode:" << ret;
    }

    if (certificateList.credentialAbstract != nullptr) {
        CmFree(certificateList.credentialAbstract);
    }
}

/**
 * @tc.name: CmGetAppCertListBaseTest002
 * @tc.desc: Test CertManager get app cert list interface base function
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, CmGetAppCertListBaseTest002, TestSize.Level0)
{
    uint8_t certAliasBuf[] = "keyA";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    uint8_t uriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(uriBuf), uriBuf };

    int32_t ret = CmInstallAppCert(&g_appCert, &g_appCertPwd, &certAlias, CM_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "CmGetAppCertListBaseTest002 install failed, retcode:" << ret;

    struct CredentialList certificateList = { 0, nullptr };
    uint32_t buffSize = MAX_COUNT_CERTIFICATE * sizeof(struct CredentialAbstract);
    certificateList.credentialAbstract = static_cast<struct CredentialAbstract *>(CmMalloc(buffSize));
    ASSERT_TRUE(certificateList.credentialAbstract != nullptr);
    certificateList.credentialCount = MAX_COUNT_CERTIFICATE;
    (void)memset_s(certificateList.credentialAbstract, buffSize, 0, buffSize);

    ret = CmGetAppCertList(CM_CREDENTIAL_STORE, &certificateList);
    EXPECT_EQ(ret, CM_SUCCESS) << "CmGetAppCertListBaseTest002 test failed, retcode:" << ret;

    uint32_t length = sizeof(g_expectList) / sizeof(g_expectList[0]);
    for (uint32_t j = 0; j < length; ++j) {
        bool bFind = FindCredentialAbstract(&(g_expectList[j].credentialAbstract), &certificateList);
        EXPECT_EQ(bFind, g_expectList[j].bExpectResult);
    }

    if (certificateList.credentialAbstract != nullptr) {
        CmFree(certificateList.credentialAbstract);
    }
}

/**
 * @tc.name: CmGetAppCertListBaseTest003
 * @tc.desc: Test CertManager get app cert list interface base function
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, CmGetAppCertListBaseTest003, TestSize.Level0)
{
    int32_t ret = CmGetAppCertList(CM_CREDENTIAL_STORE, nullptr);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT) << "Abnormal CmGetAppCertListBaseTest003 test failed, retcode:" << ret;
}

/**
 * @tc.name: CmGetAppCertListAbnormalTest004
 * @tc.desc: Test CertManager get app cert list interface abnormal function
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, CmGetAppCertListAbnormalTest004, TestSize.Level0)
{
    struct CredentialList certificateList = { 0, nullptr };
    uint32_t buffSize = MAX_COUNT_CERTIFICATE * sizeof(struct CredentialAbstract);
    certificateList.credentialAbstract = static_cast<struct CredentialAbstract *>(CmMalloc(buffSize));
    ASSERT_TRUE(certificateList.credentialAbstract != nullptr);
    certificateList.credentialCount = MAX_COUNT_CERTIFICATE;
    (void)memset_s(certificateList.credentialAbstract, buffSize, 0, buffSize);

    int32_t ret = CmGetAppCertList(CM_SYS_CREDENTIAL_STORE + 1, &certificateList);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT) << "Abnormal AppCertInstallTest04 test failed, retcode:" << ret;

    if (certificateList.credentialAbstract != nullptr) {
        CmFree(certificateList.credentialAbstract);
    }
}

/**
 * @tc.name: CmGetCallingAppCertListPriCert005
 * @tc.desc: Test CertManager get app cert list interface own private
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, CmGetCallingAppCertListPriCert005, TestSize.Level0)
{
    uint8_t certAliasBuf[] = "OtherKeyA";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    uint8_t uriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(uriBuf), uriBuf };

    int32_t ret = CmInstallAppCert(&g_appCert, &g_appCertPwd, &certAlias, CM_PRI_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "CmGetCallingAppCertListPriCert005 install failed, retcode:" << ret;

    struct CredentialList certificateList = { 0, nullptr };
    uint32_t buffSize = MAX_COUNT_CERTIFICATE * sizeof(struct CredentialAbstract);
    certificateList.credentialAbstract = static_cast<struct CredentialAbstract *>(CmMalloc(buffSize));
    ASSERT_TRUE(certificateList.credentialAbstract != nullptr);
    certificateList.credentialCount = MAX_COUNT_CERTIFICATE;
    (void)memset_s(certificateList.credentialAbstract, buffSize, 0, buffSize);

    ret = CmCallingGetAppCertList(CM_PRI_CREDENTIAL_STORE, &certificateList);
    EXPECT_EQ(ret, CM_SUCCESS) << "CmGetCallingAppCertListPriCert005 test failed, retcode:" << ret;

    struct CredentialAbstractResult expectList[] = {
        {
            { "ak", "OtherKeyA", "oh:t=ak;o=keyA;u=100;a=500" }, false
        }
    };
    uint32_t length = sizeof(expectList) / sizeof(expectList[0]);
    for (uint32_t j = 0; j < length; ++j) {
        bool bFind = FindCredentialAbstract(&(expectList[j].credentialAbstract), &certificateList);
        EXPECT_EQ(bFind, expectList[j].bExpectResult);
    }

    if (certificateList.credentialAbstract != nullptr) {
        CmFree(certificateList.credentialAbstract);
    }
}

/**
 * @tc.name: AppCertUnInstallBaseTest001
 * @tc.desc: Test CertManager unInstall app cert interface base function
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertUnInstallBaseTest001, TestSize.Level0)
{
    uint8_t certAliasBuf[] = "keyA";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    uint8_t uriBuf[MAX_LEN_URI] = {0};
    struct CmBlob retUri = { sizeof(uriBuf), uriBuf };

    int32_t ret = CmInstallAppCert(&g_appCert, &g_appCertPwd, &certAlias, CM_CREDENTIAL_STORE, &retUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallBaseTest001 install failed, retcode:" << ret;

    ret = CmUninstallAppCert(&retUri, CM_CREDENTIAL_STORE);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallBaseTest001 uninstall failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertUnInstallAbnormalTest002
 * @tc.desc: Test CertManager unInstall app cert interface abnormal function
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertUnInstallAbnormalTest002, TestSize.Level0)
{
    int32_t ret = CmUninstallAppCert(nullptr, CM_CREDENTIAL_STORE);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT) << "AppCertUnInstallAbnormalTest002 test failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertUnInstallAbnormalTest003
 * @tc.desc: Test CertManager unInstall app cert interface abnormal function
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertUnInstallAbnormalTest003, TestSize.Level0)
{
    uint8_t keyUriBuf[] = "oh:t=ak;o=keyA;u=0;a=0";
    struct CmBlob keyUri = { sizeof(keyUriBuf), keyUriBuf };

    int32_t ret = CmUninstallAppCert(&keyUri, CM_SYS_CREDENTIAL_STORE + 1);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT) << "AppCertUnInstallAbnormalTest003 test failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertUnInstallAbnormalTest004
 * @tc.desc: Test CertManager unInstall app cert interface abnormal function
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertUnInstallAbnormalTest004, TestSize.Level0)
{
    uint8_t keyUriBuf[] = "oh:t=ak;o=NOTEXIST;u=0;a=0";
    struct CmBlob keyUri = { sizeof(keyUriBuf), keyUriBuf };

    int32_t ret = CmUninstallAppCert(&keyUri, CM_CREDENTIAL_STORE);
    EXPECT_EQ(ret, CMR_ERROR_NOT_EXIST) << "AppCertUnInstallAbnormalTest004 test failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertUnInstallAbnormalTest005
 * @tc.desc: Test uninstall credential with mismatched store, rdb data must not be deleted
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertUnInstallAbnormalTest005, TestSize.Level0)
{
    uint8_t certAliasBuf[] = "keyA";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    uint8_t uriBuf[MAX_LEN_URI] = {0};
    struct CmBlob retUri = { sizeof(uriBuf), uriBuf };

    int32_t ret = CmInstallAppCert(&g_appCert, &g_appCertPwd, &certAlias, CM_CREDENTIAL_STORE, &retUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAbnormalTest005 install failed, retcode:" << ret;

    /* mismatched store: credential cert uninstalled with PRI store must fail */
    ret = CmUninstallAppCert(&retUri, CM_PRI_CREDENTIAL_STORE);
    EXPECT_EQ(ret, CMR_ERROR_NOT_EXIST) << "AppCertUnInstallAbnormalTest005 mismatch failed, retcode:" << ret;

    /* rdb record must still exist (mismatched uninstall must not delete rdb data) */
    (void)CreateCertPropertyRdb();
    struct CertProperty certProp;
    (void)memset_s(&certProp, sizeof(struct CertProperty), 0, sizeof(struct CertProperty));
    ret = QueryCertProperty((char *)uriBuf, &certProp);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAbnormalTest005 query rdb failed, retcode:" << ret;
    EXPECT_TRUE(strlen(certProp.uri) != 0)
        << "AppCertUnInstallAbnormalTest005 rdb record was deleted by mismatched uninstall";

    /* credential must still exist in list (rdb record not deleted by mistake) */
    struct CredentialList certificateList = { 0, nullptr };
    uint32_t buffSize = MAX_COUNT_CERTIFICATE * sizeof(struct CredentialAbstract);
    certificateList.credentialAbstract = static_cast<struct CredentialAbstract *>(CmMalloc(buffSize));
    ASSERT_TRUE(certificateList.credentialAbstract != nullptr);
    certificateList.credentialCount = MAX_COUNT_CERTIFICATE;
    (void)memset_s(certificateList.credentialAbstract, buffSize, 0, buffSize);

    ret = CmGetAppCertList(CM_CREDENTIAL_STORE, &certificateList);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAbnormalTest005 get list failed, retcode:" << ret;

    struct CredentialAbstract expectAbstract = { .type = "ak", .alias = "keyA" };
    (void)memcpy_s(expectAbstract.keyUri, MAX_LEN_URI, uriBuf, MAX_LEN_URI);
    bool bFind = FindCredentialAbstract(&expectAbstract, &certificateList);
    EXPECT_TRUE(bFind) << "AppCertUnInstallAbnormalTest005 cert was deleted by mismatched uninstall";

    if (certificateList.credentialAbstract != nullptr) {
        CmFree(certificateList.credentialAbstract);
    }

    /* cleanup with correct store */
    ret = CmUninstallAppCert(&retUri, CM_CREDENTIAL_STORE);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAbnormalTest005 cleanup failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertUnInstallAbnormalTest006
 * @tc.desc: Test uninstall private credential with mismatched store, rdb data must not be deleted
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertUnInstallAbnormalTest006, TestSize.Level0)
{
    uint8_t certAliasBuf[] = "keyA";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    uint8_t uriBuf[MAX_LEN_URI] = {0};
    struct CmBlob retUri = { sizeof(uriBuf), uriBuf };

    int32_t ret = CmInstallAppCert(&g_appCert, &g_appCertPwd, &certAlias, CM_PRI_CREDENTIAL_STORE, &retUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAbnormalTest006 install failed, retcode:" << ret;

    /* mismatched store: private cert uninstalled with CREDENTIAL store must fail */
    ret = CmUninstallAppCert(&retUri, CM_CREDENTIAL_STORE);
    EXPECT_EQ(ret, CMR_ERROR_NOT_EXIST) << "AppCertUnInstallAbnormalTest006 mismatch failed, retcode:" << ret;

    /* rdb record must still exist (mismatched uninstall must not delete rdb data) */
    (void)CreateCertPropertyRdb();
    struct CertProperty certProp;
    (void)memset_s(&certProp, sizeof(struct CertProperty), 0, sizeof(struct CertProperty));
    ret = QueryCertProperty((char *)uriBuf, &certProp);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAbnormalTest006 query rdb failed, retcode:" << ret;
    EXPECT_TRUE(strlen(certProp.uri) != 0)
        << "AppCertUnInstallAbnormalTest006 rdb record was deleted by mismatched uninstall";

    /* private credential must still exist in list (rdb record not deleted by mistake) */
    struct CredentialList certificateList = { 0, nullptr };
    uint32_t buffSize = MAX_COUNT_CERTIFICATE * sizeof(struct CredentialAbstract);
    certificateList.credentialAbstract = static_cast<struct CredentialAbstract *>(CmMalloc(buffSize));
    ASSERT_TRUE(certificateList.credentialAbstract != nullptr);
    certificateList.credentialCount = MAX_COUNT_CERTIFICATE;
    (void)memset_s(certificateList.credentialAbstract, buffSize, 0, buffSize);

    ret = CmGetAppCertList(CM_PRI_CREDENTIAL_STORE, &certificateList);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAbnormalTest006 get list failed, retcode:" << ret;

    struct CredentialAbstract expectAbstract = { .type = "ak", .alias = "keyA" };
    (void)memcpy_s(expectAbstract.keyUri, MAX_LEN_URI, uriBuf, MAX_LEN_URI);
    bool bFind = FindCredentialAbstract(&expectAbstract, &certificateList);
    EXPECT_TRUE(bFind) << "AppCertUnInstallAbnormalTest006 cert was deleted by mismatched uninstall";

    if (certificateList.credentialAbstract != nullptr) {
        CmFree(certificateList.credentialAbstract);
    }

    /* cleanup with correct store */
    ret = CmUninstallAppCert(&retUri, CM_PRI_CREDENTIAL_STORE);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAbnormalTest006 cleanup failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertUnInstallAbnormalTest007
 * @tc.desc: Test uninstall private credential of another app, rdb data must not be deleted
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertUnInstallAbnormalTest007, TestSize.Level0)
{
    /* simulate the victim app's private credential rdb record: user 100, uid 96101 */
    const char *victimUri = "oh:t=ak;o=victim007;u=100;a=96101";
    struct CertProperty victimProp;
    (void)memset_s(&victimProp, sizeof(struct CertProperty), 0, sizeof(struct CertProperty));
    (void)memcpy_s(victimProp.uri, MAX_LEN_URI, victimUri, strlen(victimUri));
    (void)memcpy_s(victimProp.alias, MAX_LEN_CERT_ALIAS, "victim007", strlen("victim007"));
    (void)memcpy_s(victimProp.subjectName, MAX_LEN_SUBJECT_NAME, "C=OH,O=UnitTest,CN=victim007",
        strlen("C=OH,O=UnitTest,CN=victim007"));
    (void)memcpy_s(victimProp.certType, MAX_LEN_CERT_TYPE, "ak", strlen("ak"));
    victimProp.certStore = CM_PRI_CREDENTIAL_STORE;
    victimProp.userId = 100; /* victim user */
    victimProp.uid = 96101; /* victim app uid */
    victimProp.level = CM_AUTH_STORAGE_LEVEL_EL1;

    (void)CreateCertPropertyRdb();
    int32_t ret = InsertCertProperty(&victimProp);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAbnormalTest007 insert victim rdb failed, retcode:" << ret;

    uint8_t keyUriBuf[MAX_LEN_URI] = {0};
    (void)memcpy_s(keyUriBuf, MAX_LEN_URI, victimUri, strlen(victimUri) + 1);
    struct CmBlob keyUri = { sizeof(keyUriBuf), keyUriBuf };

    /* caller(user 0, uid 0) uninstalling another app's private credential must be denied */
    ret = CmUninstallAppCert(&keyUri, CM_PRI_CREDENTIAL_STORE);
    EXPECT_EQ(ret, CMR_ERROR_PERMISSION_DENIED)
        << "AppCertUnInstallAbnormalTest007 test failed, retcode:" << ret;

    /* victim's rdb record must not be deleted by unauthorized uninstall */
    struct CertProperty queryProp;
    (void)memset_s(&queryProp, sizeof(struct CertProperty), 0, sizeof(struct CertProperty));
    ret = QueryCertProperty(victimUri, &queryProp);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAbnormalTest007 query rdb failed, retcode:" << ret;
    EXPECT_TRUE(strlen(queryProp.uri) != 0)
        << "AppCertUnInstallAbnormalTest007 rdb record was deleted by unauthorized uninstall";

    /* cleanup: remove the simulated victim record */
    ret = DeleteCertProperty(victimUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAbnormalTest007 cleanup failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertUnInstallAbnormalTest008
 * @tc.desc: Test uninstall private credential whose rdb owner mismatches the caller, rdb data must not be deleted
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertUnInstallAbnormalTest008, TestSize.Level0)
{
    /* install a real private credential to learn the caller identity:
       the engine writes u=<caller userId>;a=<caller uid> into the uri at install time */
    uint8_t certAliasBuf[] = "keyA";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    uint8_t uriBuf[MAX_LEN_URI] = {0};
    struct CmBlob retUri = { sizeof(uriBuf), uriBuf };

    int32_t ret = CmInstallAppCert(&g_appCert, &g_appCertPwd, &certAlias, CM_PRI_CREDENTIAL_STORE, &retUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAbnormalTest008 install failed, retcode:" << ret;

    struct CMUri uriObj;
    (void)memset_s(&uriObj, sizeof(uriObj), 0, sizeof(uriObj));
    ret = CertManagerUriDecode(&uriObj, (char *)uriBuf);
    ASSERT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAbnormalTest008 decode uri failed, retcode:" << ret;
    ASSERT_TRUE((uriObj.user != nullptr) && (uriObj.app != nullptr))
        << "AppCertUnInstallAbnormalTest008 decoded uri has no owner fields";

    /* forge a uri whose u/a fields claim the caller as producer, so the producer check passes */
    char victimUriBuf[MAX_LEN_URI] = {0};
    ret = sprintf_s(victimUriBuf, sizeof(victimUriBuf), "oh:t=ak;o=victim008;u=%s;a=%s", uriObj.user, uriObj.app);
    ASSERT_TRUE(ret > 0) << "AppCertUnInstallAbnormalTest008 construct victim uri failed";
    (void)CertManagerFreeUri(&uriObj);

    /* simulate the victim app's rdb record: the uri claims the caller, but the owner columns are the victim's */
    struct CertProperty victimProp;
    (void)memset_s(&victimProp, sizeof(struct CertProperty), 0, sizeof(struct CertProperty));
    (void)memcpy_s(victimProp.uri, MAX_LEN_URI, victimUriBuf, strlen(victimUriBuf));
    (void)memcpy_s(victimProp.alias, MAX_LEN_CERT_ALIAS, "victim008", strlen("victim008"));
    (void)memcpy_s(victimProp.subjectName, MAX_LEN_SUBJECT_NAME, "C=OH,O=UnitTest,CN=victim008",
        strlen("C=OH,O=UnitTest,CN=victim008"));
    (void)memcpy_s(victimProp.certType, MAX_LEN_CERT_TYPE, "ak", strlen("ak"));
    victimProp.certStore = CM_PRI_CREDENTIAL_STORE;
    victimProp.userId = 100; /* victim user */
    victimProp.uid = 96101; /* victim app uid, differs from the caller */
    victimProp.level = CM_AUTH_STORAGE_LEVEL_EL1;

    (void)CreateCertPropertyRdb();
    ret = InsertCertProperty(&victimProp);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAbnormalTest008 insert victim rdb failed, retcode:" << ret;

    uint8_t keyUriBuf[MAX_LEN_URI] = {0};
    (void)memcpy_s(keyUriBuf, MAX_LEN_URI, victimUriBuf, strlen(victimUriBuf) + 1);
    struct CmBlob keyUri = { sizeof(keyUriBuf), keyUriBuf };

    /* the uri claims the caller as producer so the producer check passes; only the rdb
       owner mismatch can deny: the rdb record belongs to user 100 uid 96101 */
    ret = CmUninstallAppCert(&keyUri, CM_PRI_CREDENTIAL_STORE);
    EXPECT_EQ(ret, CMR_ERROR_PERMISSION_DENIED)
        << "AppCertUnInstallAbnormalTest008 test failed, retcode:" << ret;

    /* victim's rdb record must not be deleted by unauthorized uninstall */
    struct CertProperty queryProp;
    (void)memset_s(&queryProp, sizeof(struct CertProperty), 0, sizeof(struct CertProperty));
    ret = QueryCertProperty(victimUriBuf, &queryProp);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAbnormalTest008 query rdb failed, retcode:" << ret;
    EXPECT_TRUE(strlen(queryProp.uri) != 0)
        << "AppCertUnInstallAbnormalTest008 rdb record was deleted by unauthorized uninstall";

    /* cleanup: remove the simulated victim record and the real credential */
    ret = DeleteCertProperty(victimUriBuf);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAbnormalTest008 cleanup rdb failed, retcode:" << ret;
    ret = CmUninstallAppCert(&retUri, CM_PRI_CREDENTIAL_STORE);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAbnormalTest008 cleanup failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertUnInstallAbnormalTest009
 * @tc.desc: Test uninstall private credential with malformed uri, param error must be kept instead of permission denied
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertUnInstallAbnormalTest009, TestSize.Level0)
{
    /* non-numeric owner fields: uri decodes fine but producer parse fails with param error */
    uint8_t badOwnerUriBuf[] = "oh:t=ak;o=victim009;u=abc;a=xyz";
    struct CmBlob badOwnerUri = { sizeof(badOwnerUriBuf), badOwnerUriBuf };

    /* the producer check itself must keep the fine-grained param error */
    struct CmContext context = { 0, 0, {0} };
    int32_t ret = CmCheckCallerIsProducer(&context, &badOwnerUri);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT_URI)
        << "AppCertUnInstallAbnormalTest009 check bad owner fields failed, retcode:" << ret;

    /* over IPC, ConvertErrorCode in cm_response.cpp folds the -10000~-19999
     * invalid-argument segment to the coarse CMR_ERROR_INVALID_ARGUMENT for
     * ABI compatibility, so the client-visible param error is -7; the check
     * layer must not fold it further into a permission error (-2/-23) */
    ret = CmUninstallAppCert(&badOwnerUri, CM_PRI_CREDENTIAL_STORE);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT)
        << "AppCertUnInstallAbnormalTest009 bad owner fields failed, retcode:" << ret;

    /* mismatched uri type: format check fails with param error, must not fold to permission denied */
    uint8_t badTypeUriBuf[] = "oh:t=c;o=victim009;u=0;a=0";
    struct CmBlob badTypeUri = { sizeof(badTypeUriBuf), badTypeUriBuf };

    ret = CmCheckCallerIsProducer(&context, &badTypeUri);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT_URI)
        << "AppCertUnInstallAbnormalTest009 check bad uri type failed, retcode:" << ret;

    ret = CmUninstallAppCert(&badTypeUri, CM_PRI_CREDENTIAL_STORE);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT)
        << "AppCertUnInstallAbnormalTest009 bad uri type failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertUnInstallAllAppCertBaseTest001
 * @tc.desc: Test CertManager unInstall all app cert interface base function
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertUnInstallAllAppCertBaseTest001, TestSize.Level0)
{
    uint8_t certAliasBuf[] = "keyB";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    uint8_t uriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(uriBuf), uriBuf };

    int32_t ret = CmInstallAppCert(&g_appCert, &g_appCertPwd, &certAlias, CM_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAllAppCertBaseTest001 1 failed, retcode:" << ret;

    ret = CmUninstallAllAppCert();
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAllAppCertBaseTest001 test failed, retcode:" << ret;

    ret = CmInstallAppCert(&g_appCert, &g_appCertPwd, &certAlias, CM_PRI_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAllAppCertBaseTest001 2 failed, retcode:" << ret;

    ret = CmUninstallAllAppCert();
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAllAppCertBaseTest001 test failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertUnInstallAllAppCertAbnormalTest002
 * @tc.desc: Test CertManager unInstall all app cert interface abnormal function
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertUnInstallAllAppCertAbnormalTest002, TestSize.Level0)
{
    int32_t ret = CmUninstallAllAppCert();
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertUnInstallAllAppCertAbnormalTest002 test failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertInstallPwdTest001
 * @tc.desc: Test CertManager Install app cert interface base function with 12 bytes special pwd, success
 * @tc.type: FUNC
 */
HWTEST_F(CmAppCertTest, AppCertInstallPwdTest001, TestSize.Level0)
{
    uint8_t appCertPwdBuf[] = "123456!@#$%^";
    struct CmBlob appCertPwd = { sizeof(appCertPwdBuf), appCertPwdBuf };

    const struct CmBlob appCert = { sizeof(g_rsa2048P12CertInfoPwd12),
        const_cast<uint8_t *>(g_rsa2048P12CertInfoPwd12) };

    char retUriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(retUriBuf), reinterpret_cast<uint8_t *>(retUriBuf) };

    uint8_t certAliasBuf[] = "keyA";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    int32_t ret = CmInstallAppCert(&appCert, &appCertPwd, &certAlias, CM_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertInstallPwdTest001 12 bytes sepcial pwd test failed, retcode:" << ret;

    (void)CmUninstallAppCert(&keyUri, CM_CREDENTIAL_STORE);
}

/**
 * @tc.name: AppCertInstallPwdTest002
 * @tc.desc: Test CertManager Install app cert interface base function with 32 bytes special pwd, success
 * @tc.type: FUNC
 */
HWTEST_F(CmAppCertTest, AppCertInstallPwdTest002, TestSize.Level0)
{
    uint8_t appCertPwdBuf[] = "1234567890!@#$%^&*()_+0987654321";
    struct CmBlob appCertPwd = { sizeof(appCertPwdBuf), appCertPwdBuf };

    const struct CmBlob appCert = { sizeof(g_rsa2048P12CertInfoPwd32),
        const_cast<uint8_t *>(g_rsa2048P12CertInfoPwd32) };

    char retUriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(retUriBuf), reinterpret_cast<uint8_t *>(retUriBuf) };

    uint8_t certAliasBuf[] = "keyA";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    int32_t ret = CmInstallAppCert(&appCert, &appCertPwd, &certAlias, CM_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CM_SUCCESS) << "AppCertInstallPwdTest002 32 bytes sepcial pwd test failed, retcode:" << ret;

    (void)CmUninstallAppCert(&keyUri, CM_CREDENTIAL_STORE);
}

/**
 * @tc.name: AppCertInstallPwdTest003
 * @tc.desc: Test CertManager Install app cert interface base function with 33 bytes special pwd, failed
 * @tc.type: FUNC
 */
HWTEST_F(CmAppCertTest, AppCertInstallPwdTest003, TestSize.Level0)
{
    uint8_t appCertPwdBuf[] = "1234567890!@#$%^&*()_+0987654321~";
    struct CmBlob appCertPwd = { sizeof(appCertPwdBuf), appCertPwdBuf };

    const struct CmBlob appCert = { sizeof(g_rsa2048P12CertInfoPwd33),
        const_cast<uint8_t *>(g_rsa2048P12CertInfoPwd33) };

    char retUriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(retUriBuf), reinterpret_cast<uint8_t *>(retUriBuf) };

    uint8_t certAliasBuf[] = "keyA";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

    int32_t ret = CmInstallAppCert(&appCert, &appCertPwd, &certAlias, CM_CREDENTIAL_STORE, &keyUri);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT) << \
        "AppCertInstallPwdTest003 33 bytes sepcial pwd test failed, retcode:" << ret;
}

/**
 * @tc.name: AppCertInstallStoreFailRollbackTest001
 * @tc.desc: Test huks key is rolled back when install fails on storing the app cert file
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertInstallStoreFailRollbackTest001, TestSize.Level0)
{
    (void)CreateCertPropertyRdb();

    struct CmContext context = MakeRollbackContext(TEST_ROLLBACK_UID);
    uint8_t certAliasBuf[] = "keyA";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };
    struct CmAppCertParam certParam = MakeSysCredCertParam(context, &certAlias);
    RollbackResidueGuard residueGuard(context, CM_SYS_CREDENTIAL_STORE);

    /* step 1: install success, the huks key must exist */
    uint8_t uriBuf[MAX_LEN_URI] = { 0 };
    struct CmBlob keyUri = { sizeof(uriBuf), uriBuf };
    int32_t ret = CmInstallAppCertPro(&context, &certParam, &keyUri);
    if (ret == CM_SUCCESS) {
        residueGuard.TrackKeyUri(keyUri); /* aborted later: do not leak the credential */
    }
    ASSERT_EQ(ret, CM_SUCCESS) << "AppCertInstallStoreFailRollbackTest001 install failed, retcode:" << ret;
    ASSERT_TRUE(CmTestIsSignKeyExist(&context, &keyUri))
        << "AppCertInstallStoreFailRollbackTest001 huks key must exist after install";

    /* step 2: normal uninstall to restore clean state */
    ret = CmRemoveAppCert(&context, &keyUri, CM_SYS_CREDENTIAL_STORE);
    ASSERT_EQ(ret, CM_SUCCESS) << "AppCertInstallStoreFailRollbackTest001 uninstall failed, retcode:" << ret;
    ASSERT_FALSE(CmTestIsSignKeyExist(&context, &keyUri))
        << "AppCertInstallStoreFailRollbackTest001 huks key must be deleted after uninstall";

    /* step 3: occupy the cert file path with a directory to make storing the cert file fail */
    char uidPath[CERT_MAX_PATH_LEN] = { 0 };
    ret = ConstructUidPath(&context, CM_SYS_CREDENTIAL_STORE, uidPath, sizeof(uidPath));
    ASSERT_EQ(ret, CM_SUCCESS) << "AppCertInstallStoreFailRollbackTest001 get uid path failed, retcode:" << ret;
    residueGuard.TrackUidPath(uidPath);
    char certFilePath[CERT_MAX_PATH_LEN] = { 0 };
    ASSERT_GE(snprintf_s(certFilePath, sizeof(certFilePath), sizeof(certFilePath) - 1, "%s/%s",
        uidPath, uriBuf), 0);
    residueGuard.TrackCertFilePath(certFilePath);
    ASSERT_TRUE(mkdir(certFilePath, S_IRWXU) == 0 || errno == EEXIST);

    /* step 4: reinstall must fail on storing the cert file; aborting here
     * keeps step 5 from reporting a misleading "key leaked" cascade when the
     * reinstall unexpectedly succeeded */
    uint8_t uriBuf2[MAX_LEN_URI] = { 0 };
    struct CmBlob keyUri2 = { sizeof(uriBuf2), uriBuf2 };
    ret = CmInstallAppCertPro(&context, &certParam, &keyUri2);
    if (ret == CM_SUCCESS) {
        residueGuard.TrackKeyUri(keyUri2); /* unexpected success: do not leak the credential */
    }
    ASSERT_EQ(ret, CMR_ERROR_WRITE_FILE_FAIL)
        << "AppCertInstallStoreFailRollbackTest001 reinstall must fail, retcode:" << ret;

    /* step 5: the huks key imported by the failed install must be rolled back */
    EXPECT_FALSE(CmTestIsSignKeyExist(&context, &keyUri2))
        << "AppCertInstallStoreFailRollbackTest001 huks key leaked after install failed";

    /* cleanup: the placeholder directory, the installed credential and the
     * isolated uid/user directories are removed by residueGuard on every
     * path, including the ASSERT aborts above */
}

/**
 * @tc.name: AppCertInstallRdbFailRollbackTest001
 * @tc.desc: Test huks key is rolled back when install fails on inserting the cert property row
 * @tc.type: FUNC
 * @tc.require: AR000H0MI8 /SR000H09N9
 */
HWTEST_F(CmAppCertTest, AppCertInstallRdbFailRollbackTest001, TestSize.Level0)
{
    (void)CreateCertPropertyRdb();

    struct CmContext context = MakeRollbackContext(TEST_RDB_ROLLBACK_UID);
    uint8_t certAliasBuf[] = "keyA";
    struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };
    struct CmAppCertParam certParam = MakeSysCredCertParam(context, &certAlias);
    RollbackResidueGuard residueGuard(context, CM_SYS_CREDENTIAL_STORE);

    /* step 1: install success, the huks key must exist */
    uint8_t uriBuf[MAX_LEN_URI] = { 0 };
    struct CmBlob keyUri = { sizeof(uriBuf), uriBuf };
    int32_t ret = CmInstallAppCertPro(&context, &certParam, &keyUri);
    if (ret == CM_SUCCESS) {
        residueGuard.TrackKeyUri(keyUri); /* aborted later: do not leak the credential */
    }
    ASSERT_EQ(ret, CM_SUCCESS) << "AppCertInstallRdbFailRollbackTest001 install failed, retcode:" << ret;
    ASSERT_TRUE(CmTestIsSignKeyExist(&context, &keyUri)) <<
        "AppCertInstallRdbFailRollbackTest001 huks key must exist after install";

    /* step 2: normal uninstall to restore clean state */
    ret = CmRemoveAppCert(&context, &keyUri, CM_SYS_CREDENTIAL_STORE);
    ASSERT_EQ(ret, CM_SUCCESS) << "AppCertInstallRdbFailRollbackTest001 uninstall failed, retcode:" << ret;
    ASSERT_FALSE(CmTestIsSignKeyExist(&context, &keyUri)) <<
        "AppCertInstallRdbFailRollbackTest001 huks key must be deleted after uninstall";

    char uidPath[CERT_MAX_PATH_LEN] = { 0 };
    ret = ConstructUidPath(&context, CM_SYS_CREDENTIAL_STORE, uidPath, sizeof(uidPath));
    ASSERT_EQ(ret, CM_SUCCESS) << "AppCertInstallRdbFailRollbackTest001 get uid path failed, retcode:" << ret;
    residueGuard.TrackUidPath(uidPath);
    char certFilePath[CERT_MAX_PATH_LEN] = { 0 };
    ASSERT_GE(snprintf_s(certFilePath, sizeof(certFilePath), sizeof(certFilePath) - 1, "%s/%s",
        uidPath, uriBuf), 0);

    /* step 3: block inserts into cert_property with a TEMP trigger on the
     * process's shared rdb store: the level query inside the install still
     * reads, only the insert fails, so the install fails exactly at
     * RdbInsertCertProperty */
    RdbConfig rdbConfig;
    rdbConfig.dbName = CERT_MANAGER_RDB_NAME;
    rdbConfig.tableName = CERT_PROPERTY_TABLE_NAME;
    auto rdbMgr = std::make_shared<CmRdbDataManager>(rdbConfig);
    RdbInsertBlockGuard insertBlock(rdbMgr);
    ASSERT_TRUE(insertBlock.IsBlocked()) <<
        "AppCertInstallRdbFailRollbackTest001 failed to block the rdb insert";

    /* step 4: reinstall must fail on inserting the rdb property row; aborting
     * here keeps step 5 from reporting a misleading "key leaked" cascade when
     * the reinstall unexpectedly failed elsewhere or succeeded */
    uint8_t uriBuf2[MAX_LEN_URI] = { 0 };
    struct CmBlob keyUri2 = { sizeof(uriBuf2), uriBuf2 };
    ret = CmInstallAppCertPro(&context, &certParam, &keyUri2);
    if (ret == CM_SUCCESS) {
        residueGuard.TrackKeyUri(keyUri2); /* unexpected success: do not leak the credential */
    }
    ASSERT_EQ(ret, CMR_ERROR_INSERT_RDB_DATA_FAIL) <<
        "AppCertInstallRdbFailRollbackTest001 reinstall must fail, retcode:" << ret;

    /* step 5: the huks key imported by the failed install must be rolled back */
    EXPECT_FALSE(CmTestIsSignKeyExist(&context, &keyUri2)) <<
        "AppCertInstallRdbFailRollbackTest001 huks key leaked after install failed";
    /* and the cert file written before the failed insert must be rolled back too */
    EXPECT_NE(access(certFilePath, F_OK), 0) <<
        "AppCertInstallRdbFailRollbackTest001 cert file leaked after install failed";

    /* cleanup: the TEMP trigger is dropped by insertBlock and the isolated
     * uid/user directories (plus any still-installed credential) are removed
     * by residueGuard on every path, including the ASSERT aborts above */
}
} // end of namespace

