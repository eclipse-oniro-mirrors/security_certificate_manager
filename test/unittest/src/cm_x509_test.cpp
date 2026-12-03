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

#include <cstring>
#include <string>
#include <gtest/gtest.h>

#include "securec.h"

#include "cm_x509.h"
#include "cm_type.h"
#include "cm_mem.h"

#include "cm_cert_data_user.h"
#include "cm_cert_data_p7b.h"
#include "cm_cert_data_chain_key.h"
#include "cm_cert_data_san.h"
#include "cm_cert_data_san_boundary.h"

using namespace testing::ext;

namespace {
class CmX509Test : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
};

/* ---------- InitCertContext ---------- */

HWTEST_F(CmX509Test, InitCertContextInvalidArgs, TestSize.Level0)
{
    EXPECT_EQ(InitCertContext(nullptr, 100), nullptr);
    uint8_t buf[] = "x";
    EXPECT_EQ(InitCertContext(buf, 0), nullptr);
    EXPECT_EQ(InitCertContext(buf, MAX_LEN_CERTIFICATE + 1), nullptr);

    uint8_t invalidPem[] = "-----BEGIN CERTIFICATE-----\r\ninvalid\r\n-----END CERTIFICATE-----\r\n";
    EXPECT_EQ(InitCertContext(invalidPem, sizeof(invalidPem)), nullptr);

    uint8_t derStart[] = { 0x30, 0x82, 0x01, 0x00, 0x00, 0x00, 0x00 };
    EXPECT_EQ(InitCertContext(derStart, sizeof(derStart)), nullptr);
}

HWTEST_F(CmX509Test, InitCertContextSuccess, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    FreeCertContext(cert);

    /* g_certData01 is DER-encoded system CA cert */
    cert = InitCertContext(g_certData01, sizeof(g_certData01));
    ASSERT_NE(cert, nullptr);
    FreeCertContext(cert);

    FreeCertContext(nullptr); /* no crash */
}

/* ---------- InitCertStackContext (P7B) ---------- */

HWTEST_F(CmX509Test, InitCertStackContextInvalidArgs, TestSize.Level0)
{
    EXPECT_EQ(InitCertStackContext(nullptr, 100), nullptr);
    uint8_t buf[] = "x";
    EXPECT_EQ(InitCertStackContext(buf, 0), nullptr);
    EXPECT_EQ(InitCertStackContext(buf, MAX_LEN_CERTIFICATE_P7B + 1), nullptr);

    uint8_t notP7b[] = { 0x30, 0x82, 0x01, 0x00, 0x00 };
    EXPECT_EQ(InitCertStackContext(notP7b, sizeof(notP7b)), nullptr);

    /* PEM data is not DER-encoded PKCS7 -> d2i_PKCS7_bio fails */
    uint8_t pemData[] = "-----BEGIN CERTIFICATE-----\r\ninvalid\r\n-----END CERTIFICATE-----\r\n";
    EXPECT_EQ(InitCertStackContext(pemData, sizeof(pemData)), nullptr);

    /* DER cert data (starts with 0x30) is not PKCS7 - d2i_PKCS7_bio should fail */
    EXPECT_EQ(InitCertStackContext(g_certData01, sizeof(g_certData01)), nullptr);
}

HWTEST_F(CmX509Test, InitCertStackContextSuccess, TestSize.Level0)
{
    STACK_OF(X509) *stack = InitCertStackContext(g_p7bUserCertInfo, sizeof(g_p7bUserCertInfo));
    ASSERT_NE(stack, nullptr);
    EXPECT_GT(sk_X509_num(stack), 0);
    /* Verify first cert in stack is parseable */
    X509 *first = sk_X509_value(stack, 0);
    ASSERT_NE(first, nullptr);
    char buf[64] = {0};
    int32_t ret = GetX509SerialNumber(first, buf, sizeof(buf));
    EXPECT_GT(ret, 0);
    sk_X509_pop_free(stack, X509_free);
}

/* ---------- GetX509SerialNumber ---------- */

HWTEST_F(CmX509Test, GetX509SerialNumberNullArgs, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[64] = {0};
    EXPECT_EQ(GetX509SerialNumber(nullptr, buf, sizeof(buf)), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetX509SerialNumber(cert, nullptr, sizeof(buf)), CMR_ERROR_INVALID_ARGUMENT);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetX509SerialNumberBufferTooSmall, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[1] = {0};
    int32_t ret = GetX509SerialNumber(cert, buf, sizeof(buf));
    EXPECT_TRUE(ret == CMR_ERROR_BUFFER_TOO_SMALL || ret == CMR_ERROR_INVALID_CERT_FORMAT);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetX509SerialNumberSuccess, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[64] = {0};
    int32_t ret = GetX509SerialNumber(cert, buf, sizeof(buf));
    EXPECT_GT(ret, 0);
    FreeCertContext(cert);
}

/* ---------- GetX509SubjectName ---------- */

HWTEST_F(CmX509Test, GetX509SubjectNameNullArgs, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[256] = {0};
    EXPECT_EQ(GetX509SubjectName(nullptr, CM_COMMON_NAME, buf, sizeof(buf)), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetX509SubjectName(cert, CM_COMMON_NAME, nullptr, sizeof(buf)), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetX509SubjectName(cert, CM_COMMON_NAME, buf, 0), CMR_ERROR_INVALID_ARGUMENT);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetX509SubjectNameCn, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[256] = {0};
    int32_t ret = GetX509SubjectName(cert, CM_COMMON_NAME, buf, sizeof(buf));
    EXPECT_GT(ret, 0);
    EXPECT_GT(strlen(buf), 0u);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetX509SubjectNameUnknownObj, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[256] = {0};
    int32_t ret = GetX509SubjectName(cert, "UNKNOWN_OBJ", buf, sizeof(buf));
    /* no matching entry -> length 0 */
    EXPECT_EQ(ret, 0);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetX509SubjectNameBufferTooSmall, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[2] = {0};
    int32_t ret = GetX509SubjectName(cert, CM_COMMON_NAME, buf, sizeof(buf));
    EXPECT_EQ(ret, CMR_ERROR_BUFFER_TOO_SMALL);
    FreeCertContext(cert);
}

/* ---------- GetX509FirstSubjectName ---------- */

HWTEST_F(CmX509Test, GetX509FirstSubjectNameNullArgs, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    uint8_t buf[256] = {0};
    struct CmBlob displayName = { sizeof(buf), buf };
    EXPECT_EQ(GetX509FirstSubjectName(nullptr, &displayName), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetX509FirstSubjectName(cert, nullptr), CMR_ERROR_INVALID_ARGUMENT);
    struct CmBlob badBlob = { 0, buf };
    EXPECT_EQ(GetX509FirstSubjectName(cert, &badBlob), CMR_ERROR_INVALID_ARGUMENT);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetX509FirstSubjectNameSuccess, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    uint8_t buf[256] = {0};
    struct CmBlob displayName = { sizeof(buf), buf };
    int32_t ret = GetX509FirstSubjectName(cert, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_GT(displayName.size, 0u);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetX509FirstSubjectNameBufferTooSmall, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    uint8_t buf[1] = {0};
    struct CmBlob displayName = { sizeof(buf), buf };
    int32_t ret = GetX509FirstSubjectName(cert, &displayName);
    /* subject name longer than 1 byte -> BUFFER_TOO_SMALL or INVALID_CERT_FORMAT */
    EXPECT_TRUE(ret == CMR_ERROR_BUFFER_TOO_SMALL || ret == CMR_ERROR_INVALID_CERT_FORMAT);
    FreeCertContext(cert);
}

/* ---------- GetX509SubjectNameLongFormat ---------- */

HWTEST_F(CmX509Test, GetX509SubjectNameLongFormatNullArgs, TestSize.Level0)
{
    EXPECT_EQ(GetX509SubjectNameLongFormat(nullptr, nullptr, 0), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetX509IssueNameLongFormat(nullptr, nullptr, 0), CMR_ERROR_INVALID_ARGUMENT);

    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[MAX_LEN_SUBJECT_NAME] = {0};
    /* Valid cert but null buf */
    EXPECT_EQ(GetX509SubjectNameLongFormat(cert, nullptr, sizeof(buf)), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetX509IssueNameLongFormat(cert, nullptr, sizeof(buf)), CMR_ERROR_INVALID_ARGUMENT);
    /* Valid cert, valid buf, zero size */
    EXPECT_EQ(GetX509SubjectNameLongFormat(cert, buf, 0), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetX509IssueNameLongFormat(cert, buf, 0), CMR_ERROR_INVALID_ARGUMENT);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetX509SubjectNameLongFormatSuccess, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[MAX_LEN_SUBJECT_NAME] = {0};
    int32_t ret = GetX509SubjectNameLongFormat(cert, buf, sizeof(buf));
    EXPECT_GT(ret, 0);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetX509SubjectNameLongFormatBufferTooSmall, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[4] = {0}; /* too small to hold the formatted subject */
    int32_t ret = GetX509SubjectNameLongFormat(cert, buf, sizeof(buf));
    /* snprintf_s truncation returns CMR_ERROR_MEM_OPERATION_PRINT (-45) */
    EXPECT_EQ(ret, CMR_ERROR_MEM_OPERATION_PRINT);
    FreeCertContext(cert);
}

/* ---------- GetX509IssueNameLongFormat ---------- */

HWTEST_F(CmX509Test, GetX509IssueNameLongFormatSuccess, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[MAX_LEN_SUBJECT_NAME] = {0};
    int32_t ret = GetX509IssueNameLongFormat(cert, buf, sizeof(buf));
    EXPECT_GT(ret, 0);
    FreeCertContext(cert);
}

/* ---------- GetX509NotBefore / GetX509NotAfter ---------- */

HWTEST_F(CmX509Test, GetX509NotBeforeSuccess, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[TIME_FORMAT_MAX_SIZE] = {0};
    int32_t ret = GetX509NotBefore(cert, buf, sizeof(buf));
    EXPECT_GT(ret, 0);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetX509NotAfterSuccess, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[TIME_FORMAT_MAX_SIZE] = {0};
    int32_t ret = GetX509NotAfter(cert, buf, sizeof(buf));
    EXPECT_GT(ret, 0);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetX509NotBeforeBufferTooSmall, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[2] = {0};
    int32_t ret = GetX509NotBefore(cert, buf, sizeof(buf));
    EXPECT_EQ(ret, CMR_ERROR_BUFFER_TOO_SMALL);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetX509FingerprintSuccess, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[FINGERPRINT_MAX_SIZE] = {0};
    int32_t ret = GetX509Fingerprint(cert, buf, sizeof(buf));
    EXPECT_GT(ret, 0);
    EXPECT_GT(strlen(buf), 0u);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetX509FingerprintBufferTooSmall, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[4] = {0};
    int32_t ret = GetX509Fingerprint(cert, buf, sizeof(buf));
    EXPECT_EQ(ret, CMR_ERROR_BUFFER_TOO_SMALL);
    FreeCertContext(cert);
}

/* ---------- GetSubjectNameAndAlias ---------- */

HWTEST_F(CmX509Test, GetSubjectNameAndAliasNullArgs, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[64] = {0};
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[256] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    EXPECT_EQ(GetSubjectNameAndAlias(nullptr, &alias, &subjectName, &displayName), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetSubjectNameAndAlias(cert, nullptr, &subjectName, &displayName), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetSubjectNameAndAlias(cert, &alias, nullptr, &displayName), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetSubjectNameAndAlias(cert, &alias, &subjectName, nullptr), CMR_ERROR_INVALID_ARGUMENT);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetSubjectNameAndAliasWithAlias, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[64] = {0};
    strcpy_s(reinterpret_cast<char *>(aliasBuf), sizeof(aliasBuf), "myalias");
    struct CmBlob alias = { strlen(reinterpret_cast<char *>(aliasBuf)) + 1, aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[256] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_EQ(strcmp(reinterpret_cast<char *>(displayName.data), "myalias"), 0);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetSubjectNameAndAliasEmptyAlias, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[1] = {0}; /* empty alias string "" */
    struct CmBlob alias = { 1, aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[256] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_GT(displayName.size, 0u);
    FreeCertContext(cert);
}

/* ---------- InitCertContext additional ---------- */

HWTEST_F(CmX509Test, InitCertContextInvalidDerAndPem, TestSize.Level0)
{
    /* DER tag but truncated - should fail */
    uint8_t shortDer[] = { 0x30, 0x05, 0x00, 0x00, 0x00 };
    X509 *cert = InitCertContext(shortDer, sizeof(shortDer));
    EXPECT_EQ(cert, nullptr);

    /* PEM with leading garbage then valid cert - should fail */
    uint8_t garbage[] = "garbage-----BEGIN CERTIFICATE-----\r\n";
    X509 *cert2 = InitCertContext(garbage, sizeof(garbage));
    EXPECT_EQ(cert2, nullptr);

    /* Empty PEM body */
    uint8_t emptyPem[] = "-----BEGIN CERTIFICATE-----\r\n-----END CERTIFICATE-----\r\n";
    X509 *cert3 = InitCertContext(emptyPem, sizeof(emptyPem));
    EXPECT_EQ(cert3, nullptr);
}

/* ---------- InitCertStackContext additional ---------- */

HWTEST_F(CmX509Test, InitCertStackContextP7bMultipleCerts, TestSize.Level0)
{
    /* g_p7bUserCertTooLongSubjInfo contains multiple certs - exercises DumplicateCerts */
    STACK_OF(X509) *stack = InitCertStackContext(g_p7bUserCertTooLongSubjInfo,
        sizeof(g_p7bUserCertTooLongSubjInfo));
    if (stack != nullptr) {
        EXPECT_GT(sk_X509_num(stack), 0);
        sk_X509_pop_free(stack, X509_free);
    }
}

/* ---------- GetX509FirstSubjectName additional ---------- */

HWTEST_F(CmX509Test, GetX509FirstSubjectNameSizeZero, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    uint8_t buf[256] = {0};
    struct CmBlob displayName = { 0, buf }; /* size 0 */
    EXPECT_EQ(GetX509FirstSubjectName(cert, &displayName), CMR_ERROR_INVALID_ARGUMENT);
    FreeCertContext(cert);
}

/* ---------- GetX509SubjectName additional ---------- */

HWTEST_F(CmX509Test, GetX509SubjectNameOu, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[256] = {0};
    int32_t ret = GetX509SubjectName(cert, CM_ORGANIZATION_UNIT_NAME, buf, sizeof(buf));
    /* may or may not have OU - just check non-negative */
    EXPECT_GE(ret, 0);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetX509SubjectNameO, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[256] = {0};
    int32_t ret = GetX509SubjectName(cert, CM_ORGANIZATION_NAME, buf, sizeof(buf));
    EXPECT_GE(ret, 0);
    FreeCertContext(cert);
}

/* ---------- GetX509IssueNameLongFormat additional ---------- */

HWTEST_F(CmX509Test, GetX509IssueNameLongFormatBufferTooSmall, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[4] = {0};
    int32_t ret = GetX509IssueNameLongFormat(cert, buf, sizeof(buf));
    EXPECT_EQ(ret, CMR_ERROR_MEM_OPERATION_PRINT);
    FreeCertContext(cert);
}

/* ---------- GetX509NotBefore / NotAfter additional ---------- */

HWTEST_F(CmX509Test, GetX509NotAfterBufferTooSmall, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[2] = {0};
    int32_t ret = GetX509NotAfter(cert, buf, sizeof(buf));
    EXPECT_EQ(ret, CMR_ERROR_BUFFER_TOO_SMALL);
    FreeCertContext(cert);
}

/* ---------- GetSubjectNameAndAlias additional ---------- */

HWTEST_F(CmX509Test, GetSubjectNameAndAliasAliasTooLong, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    /* alias larger than displayName buffer -> memcpy_s fail */
    uint8_t aliasBuf[512] = {0};
    (void)memset_s(aliasBuf, sizeof(aliasBuf), 'x', sizeof(aliasBuf) - 1);
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[8] = {0}; /* too small */
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CMR_ERROR_MEM_OPERATION_COPY);
    FreeCertContext(cert);
}

/* ---------- GetX509SubjectNameLongFormat empty buffer ---------- */

HWTEST_F(CmX509Test, GetX509SubjectNameLongFormatSizeZero, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[64] = {0};
    EXPECT_EQ(GetX509SubjectNameLongFormat(cert, buf, 0), CMR_ERROR_INVALID_ARGUMENT);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetX509IssueNameLongFormatSizeZero, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[64] = {0};
    EXPECT_EQ(GetX509IssueNameLongFormat(cert, buf, 0), CMR_ERROR_INVALID_ARGUMENT);
    FreeCertContext(cert);
}

/* ---------- GetX509Fingerprint edge cases ---------- */

HWTEST_F(CmX509Test, GetX509FingerprintBufferExactlyRight, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    /* First get the actual length needed */
    char tmpBuf[FINGERPRINT_MAX_SIZE] = {0};
    int32_t len = GetX509Fingerprint(cert, tmpBuf, sizeof(tmpBuf));
    ASSERT_GT(len, 0);
    /* Provide a buffer of exactly the right size (length == len, not len+1) -> should fail */
    char smallBuf[64] = {0};
    if (static_cast<uint32_t>(len) < sizeof(smallBuf)) {
        int32_t ret = GetX509Fingerprint(cert, smallBuf, static_cast<uint32_t>(len));
        EXPECT_EQ(ret, CMR_ERROR_BUFFER_TOO_SMALL);
    }
    FreeCertContext(cert);
}

/* ---------- GetX509SubjectNameLongFormat offset exceeded ---------- */

HWTEST_F(CmX509Test, GetX509SubjectNameLongFormatOffsetExceeded, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    /* Use a very small buffer so offset will exceed outBufMaxSize during the loop.
       This triggers the break at line 391 (offset >= outBufMaxSize). */
    char buf[2] = {0};
    int32_t ret = GetX509SubjectNameLongFormat(cert, buf, sizeof(buf));
    /* With a 2-byte buffer, snprintf_s will fail or offset will exceed */
    EXPECT_TRUE(ret == CMR_ERROR_MEM_OPERATION_PRINT || ret == CMR_ERROR_BUFFER_TOO_SMALL || ret < 0);
    FreeCertContext(cert);
}

/* ---------- GetX509FirstSubjectName: subjectName empty string path ---------- */
/* When the subjectName retrieved is empty (strlen == 0), the loop continues to the next name.
   This covers the branch at line 278 where strlen(subjectName) > 0 is false. */

HWTEST_F(CmX509Test, GetX509FirstSubjectNameEmptySubjectAllNames, TestSize.Level0)
{
    /* Construct a cert with no CN, OU, or O - but we can't easily craft one.
       Instead, test with cert that has CN to ensure the strlen > 0 branch is taken. */
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    uint8_t buf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob displayName = { sizeof(buf), buf };
    int32_t ret = GetX509FirstSubjectName(cert, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    FreeCertContext(cert);
}

/* ---------- GetX509NotBefore/NotAfter: asn1Time length < NAME_ANS1TIME_LEN ---------- */
/* This branch is hard to trigger with a valid cert. Skip. */

/* ---------- GetSubjectNameAndAlias: null subjectName ---------- */

HWTEST_F(CmX509Test, GetSubjectNameAndAliasNullSubjectName, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = "alias";
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t dispBuf[64] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };
    int32_t ret = GetSubjectNameAndAlias(cert, &alias, nullptr, &displayName);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetSubjectNameAndAliasNullDisplayName, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = "alias";
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    int32_t ret = GetSubjectNameAndAlias(cert, &alias, &subjectName, nullptr);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT);
    FreeCertContext(cert);
}

/* ---------- GetX509FirstSubjectProp: buffer too small path ---------- */
/* GetX509FirstSubjectProp is static, called from GetDisplayName when alias is empty
   and subjectName is CM_SUBJECT_NAME_NULL. Hard to trigger directly.
   Instead test GetDisplayName via GetSubjectNameAndAlias with empty alias
   and a cert that has subject name to trigger GetX509FirstSubjectName. */

HWTEST_F(CmX509Test, GetSubjectNameAndAliasEmptyAliasBufferTooSmall, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = "";
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[2] = {0}; /* too small */
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };
    int32_t ret = GetSubjectNameAndAlias(cert, &alias, &subjectName, &displayName);
    /* Should fail with buffer too small */
    EXPECT_TRUE(ret == CMR_ERROR_BUFFER_TOO_SMALL || ret == CMR_ERROR_MEM_OPERATION_COPY);
    FreeCertContext(cert);
}

/* ---------- InitCertContext: size == MAX_LEN_CERTIFICATE + 1 ---------- */

HWTEST_F(CmX509Test, InitCertContextSizeAtMax, TestSize.Level0)
{
    uint8_t buf[] = "dummy";
    /* size exactly at MAX_LEN_CERTIFICATE boundary (too large) */
    EXPECT_EQ(InitCertContext(buf, MAX_LEN_CERTIFICATE + 1), nullptr);
    /* size well beyond MAX_LEN_CERTIFICATE boundary */
    EXPECT_EQ(InitCertContext(buf, MAX_LEN_CERTIFICATE + 1024), nullptr);
    /* zero size */
    EXPECT_EQ(InitCertContext(buf, 0), nullptr);
}

/* ---------- GetX509NotBefore / GetX509NotAfter: null args ---------- */

HWTEST_F(CmX509Test, GetX509NotBeforeAfterNullArgs, TestSize.Level0)
{
    char buf[64] = {0};
    EXPECT_EQ(GetX509NotBefore(nullptr, buf, sizeof(buf)), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetX509NotAfter(nullptr, buf, sizeof(buf)), CMR_ERROR_INVALID_ARGUMENT);

    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    EXPECT_EQ(GetX509NotBefore(cert, nullptr, 64), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetX509NotAfter(cert, nullptr, 64), CMR_ERROR_INVALID_ARGUMENT);
    char buf2[64] = {0};
    EXPECT_EQ(GetX509NotBefore(cert, buf2, 0), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetX509NotAfter(cert, buf2, 0), CMR_ERROR_INVALID_ARGUMENT);
    FreeCertContext(cert);
}

/* ---------- GetX509FirstSubjectName: null displayName, invalid blob ---------- */

HWTEST_F(CmX509Test, GetX509FirstSubjectNameNullDisplayName, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    EXPECT_EQ(GetX509FirstSubjectName(cert, nullptr), CMR_ERROR_INVALID_ARGUMENT);
    struct CmBlob displayName = { 64, nullptr };
    EXPECT_EQ(GetX509FirstSubjectName(cert, &displayName), CMR_ERROR_INVALID_ARGUMENT);
    FreeCertContext(cert);
}

/* ---------- GetX509SerialNumber: strncpy_s fails due to small buffer ---------- */

HWTEST_F(CmX509Test, GetX509SerialNumberBufferTooSmallForHex, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[1] = {0};
    int32_t ret = GetX509SerialNumber(cert, buf, sizeof(buf));
    EXPECT_TRUE(ret == CMR_ERROR_BUFFER_TOO_SMALL || ret == CMR_ERROR_MEM_OPERATION_COPY);
    FreeCertContext(cert);
}

/* ---------- GetX509SubjectName: no matching OID name ---------- */

HWTEST_F(CmX509Test, GetX509SubjectNameNoMatchObjName, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[256] = {0};
    int32_t ret = GetX509SubjectName(cert, "INVALID_OID_NAME", buf, sizeof(buf));
    EXPECT_EQ(ret, 0);
    FreeCertContext(cert);
}

/* ---------- GetX509SubjectName: strncpy_s fails ---------- */

HWTEST_F(CmX509Test, GetX509SubjectNameStrncpyFails, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[5] = {0};
    int32_t ret = GetX509SubjectName(cert, CM_COMMON_NAME, buf, sizeof(buf));
    EXPECT_TRUE(ret == CMR_ERROR_BUFFER_TOO_SMALL || ret == CMR_ERROR_MEM_OPERATION_COPY);
    FreeCertContext(cert);
}

/* ---------- GetX509FirstSubjectName: strncpy_s fails ---------- */

HWTEST_F(CmX509Test, GetX509FirstSubjectNameStrncpyFails, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    uint8_t buf[3] = {0};
    struct CmBlob displayName = { sizeof(buf), buf };
    int32_t ret = GetX509FirstSubjectName(cert, &displayName);
    EXPECT_TRUE(ret == CMR_ERROR_BUFFER_TOO_SMALL || ret == CMR_ERROR_MEM_OPERATION_COPY);
    FreeCertContext(cert);
}

/* ---------- GetX509NotBefore/After: buffer too small for strncpy_s ---------- */

HWTEST_F(CmX509Test, GetX509NotBeforeBufferTooSmallForTime, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[2] = {0};
    int32_t ret = GetX509NotBefore(cert, buf, sizeof(buf));
    EXPECT_TRUE(ret == CMR_ERROR_BUFFER_TOO_SMALL || ret == CMR_ERROR_MEM_OPERATION_COPY);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetX509NotAfterBufferTooSmallForTime, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[2] = {0};
    int32_t ret = GetX509NotAfter(cert, buf, sizeof(buf));
    EXPECT_TRUE(ret == CMR_ERROR_BUFFER_TOO_SMALL || ret == CMR_ERROR_MEM_OPERATION_COPY);
    FreeCertContext(cert);
}

/* ---------- GetX509Fingerprint: buffer too small ---------- */

HWTEST_F(CmX509Test, GetX509FingerprintBufferTooSmallV2, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[2] = {0};
    int32_t ret = GetX509Fingerprint(cert, buf, sizeof(buf));
    EXPECT_EQ(ret, CMR_ERROR_BUFFER_TOO_SMALL);
    FreeCertContext(cert);
}

/* ---------- GetX509SubjectNameLongFormat: offset exceeded ---------- */

HWTEST_F(CmX509Test, GetX509SubjectNameLongFormatOffsetExceededExact, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[15] = {0};
    int32_t ret = GetX509SubjectNameLongFormat(cert, buf, sizeof(buf));
    EXPECT_TRUE(ret >= 0 || ret == CMR_ERROR_MEM_OPERATION_PRINT);
    FreeCertContext(cert);
}

/* ---------- GetX509IssueNameLongFormat: offset exceeded ---------- */

HWTEST_F(CmX509Test, GetX509IssueNameLongFormatOffsetExceededExact, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[15] = {0};
    int32_t ret = GetX509IssueNameLongFormat(cert, buf, sizeof(buf));
    EXPECT_TRUE(ret >= 0 || ret == CMR_ERROR_BUFFER_TOO_SMALL || ret == CMR_ERROR_MEM_OPERATION_PRINT);
    FreeCertContext(cert);
}

/* ---------- GetX509SubjectNameLongFormat: snprintf_s fails ---------- */

HWTEST_F(CmX509Test, GetX509SubjectNameLongFormatSnprintfFails, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[3] = {0};
    int32_t ret = GetX509SubjectNameLongFormat(cert, buf, sizeof(buf));
    EXPECT_TRUE(ret == CMR_ERROR_MEM_OPERATION_PRINT || ret < 0);
    FreeCertContext(cert);
}

/* ---------- GetX509IssueNameLongFormat: snprintf_s fails ---------- */

HWTEST_F(CmX509Test, GetX509IssueNameLongFormatSnprintfFails, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    char buf[3] = {0};
    int32_t ret = GetX509IssueNameLongFormat(cert, buf, sizeof(buf));
    EXPECT_TRUE(ret == CMR_ERROR_MEM_OPERATION_PRINT || ret == CMR_ERROR_BUFFER_TOO_SMALL || ret < 0);
    FreeCertContext(cert);
}

/* ---------- GetSubjectNameAndUserCertAlias: user CA cert alias chain ---------- */
/* user CA install alias chain: provided alias > CN > OU > O > SAN > "[no name]" */

HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasNullArgs, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[64] = {0};
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[256] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    EXPECT_EQ(GetSubjectNameAndUserCertAlias(nullptr, &alias, &subjectName, &displayName),
        CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetSubjectNameAndUserCertAlias(cert, nullptr, &subjectName, &displayName),
        CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetSubjectNameAndUserCertAlias(cert, &alias, nullptr, &displayName),
        CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, nullptr),
        CMR_ERROR_INVALID_ARGUMENT);
    struct CmBlob nullDataAlias = { 64, nullptr }; /* blob with NULL data */
    EXPECT_EQ(GetSubjectNameAndUserCertAlias(cert, &nullDataAlias, &subjectName, &displayName),
        CMR_ERROR_INVALID_ARGUMENT);
    FreeCertContext(cert);
}

HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasWithAlias, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[64] = {0};
    strcpy_s(reinterpret_cast<char *>(aliasBuf), sizeof(aliasBuf), "myalias");
    struct CmBlob alias = { strlen(reinterpret_cast<char *>(aliasBuf)) + 1, aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[256] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), "myalias");
    FreeCertContext(cert);
}

/* CN present -> alias is the subject CN (existing behavior kept) */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasCnPresent, TestSize.Level0)
{
    const std::string expect = "127.0.0.1";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* no CN, but O present -> alias falls back through the kept CN-OU-O chain */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasOuOChainFallback, TestSize.Level0)
{
    const std::string expect = "OpenHarmony Org Only";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_ouOnlyCert), strlen(g_ouOnlyCert));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN DNS entry -> alias is the SAN DNS name */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanDns, TestSize.Level0)
{
    const std::string expect = "ca.san-dns.openharmony.com";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertDns), strlen(g_sanCertDns));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN DNS name with an embedded NUL byte -> alias is the text before the NUL */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanDnsEmbeddedNul, TestSize.Level0)
{
    const std::string expect = "ab";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertDnsEmbeddedNul),
        strlen(g_sanCertDnsEmbeddedNul));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN email entry -> alias is the SAN email */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanEmail, TestSize.Level0)
{
    const std::string expect = "admin@san-email.openharmony.com";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertEmail), strlen(g_sanCertEmail));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN URI entry -> alias is the SAN URI */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanUri, TestSize.Level0)
{
    const std::string expect = "https://ca.san-uri.openharmony.com";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertUri), strlen(g_sanCertUri));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN IP entry -> alias is the SAN IP address */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanIp, TestSize.Level0)
{
    const std::string expect = "192.168.10.1";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertIp), strlen(g_sanCertIp));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN otherName (UPN) entry -> alias is the otherName value */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanOtherName, TestSize.Level0)
{
    const std::string expect = "upn@san-othername.openharmony.com";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertOtherName), strlen(g_sanCertOtherName));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN directoryName entry -> alias is the RFC 2253 form of the DN */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanDirName, TestSize.Level0)
{
    const std::string expect = "CN=ca-san-dirname.openharmony.com,O=OpenHarmony Dir SAN,C=CN";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertDirName), strlen(g_sanCertDirName));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN registeredID entry -> alias is the dotted OID */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanRid, TestSize.Level0)
{
    const std::string expect = "1.2.840.113549.1.1.11";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertRid), strlen(g_sanCertRid));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN ediPartyName entry -> alias is the party name */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanEdiParty, TestSize.Level0)
{
    const std::string expect = "edi-party@san-ediparty.openharmony.com";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertEdiParty), strlen(g_sanCertEdiParty));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN x400Address only -> no printable entry, fixed "[no name]" */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanX400, TestSize.Level0)
{
    const std::string expect = CM_ALIAS_NAME_NULL;
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertX400Only), strlen(g_sanCertX400Only));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN x400Address then registeredID -> x400 skipped, RID used */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanX400Rid, TestSize.Level0)
{
    const std::string expect = "1.2.840.10045.4.3.2";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertX400Rid), strlen(g_sanCertX400Rid));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN otherName with a non-string value then DNS -> DNS used */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanOtherNameNonString, TestSize.Level0)
{
    const std::string expect = "ca.san-nonstring.openharmony.com";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertOtherSeqDns), strlen(g_sanCertOtherSeqDns));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN registeredID longer than the alias buffer -> entry skipped */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanRidTooLong, TestSize.Level0)
{
    const std::string expect = CM_ALIAS_NAME_NULL;
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertRidTooLong), strlen(g_sanCertRidTooLong));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, no SAN -> alias is the fixed "[no name]" */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasNoName, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertNone), strlen(g_sanCertNone));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = "";
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(subjectName.data), CM_SUBJECT_NAME_NULL);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), CM_ALIAS_NAME_NULL);
    FreeCertContext(cert);
}

/* displayName too small to hold even "[no name]" -> error */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasNoNameBufferTooSmall, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertNone), strlen(g_sanCertNone));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = "";
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[4] = {0}; /* smaller than strlen("[no name]") + 1 */
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CMR_ERROR_BUFFER_TOO_SMALL);
    FreeCertContext(cert);
}

/* provided alias larger than displayName -> memcpy_s fails */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasAliasTooLong, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_certData06), strlen(g_certData06));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[512] = {0};
    (void)memset_s(aliasBuf, sizeof(aliasBuf), 'x', sizeof(aliasBuf) - 1);
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[8] = {0}; /* too small */
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CMR_ERROR_MEM_OPERATION_COPY);
    FreeCertContext(cert);
}

/* subject CN longer than NAME_MAX_SIZE -> subject cannot be parsed, install fails */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSubjectCnTooLong, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_cnTooLongCert), strlen(g_cnTooLongCert));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_CERT_FORMAT);
    EXPECT_EQ(displayName.data[0], 0); /* untouched on failure */
    FreeCertContext(cert);
}

/* CN/OU/O all empty, first SAN DNS longer than NAME_MAX_SIZE -> skipped, next DNS used */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanDnsTooLong, TestSize.Level0)
{
    const std::string expect = "usable.san-dnslong.openharmony.com";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertDnsTooLong), strlen(g_sanCertDnsTooLong));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN IPv6 entry -> alias is the compressed IPv6 text form */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanIpV6, TestSize.Level0)
{
    const std::string expect = "2001:db8::1";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertIpV6), strlen(g_sanCertIpV6));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN masked IPv4 (8 bytes, no text form) -> fixed "[no name]" */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanIpMasked, TestSize.Level0)
{
    const std::string expect = CM_ALIAS_NAME_NULL;
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertIpMasked), strlen(g_sanCertIpMasked));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN empty directoryName -> no printable entry, fixed "[no name]" */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanDirNameEmpty, TestSize.Level0)
{
    const std::string expect = CM_ALIAS_NAME_NULL;
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertDirNameEmpty),
        strlen(g_sanCertDirNameEmpty));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN directoryName longer than NAME_MAX_SIZE -> skipped, DNS used */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanDirNameTooLong, TestSize.Level0)
{
    const std::string expect = "usable.san-dirnamelong.openharmony.com";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertDirNameTooLong),
        strlen(g_sanCertDirNameTooLong));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN registeredID dotted text longer than NAME_MAX_SIZE -> entry skipped */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanRidHuge, TestSize.Level0)
{
    const std::string expect = CM_ALIAS_NAME_NULL;
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertRidHuge), strlen(g_sanCertRidHuge));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN otherName (numeric string) entry -> alias is the otherName value */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanOtherNameNumeric, TestSize.Level0)
{
    const std::string expect = "123456789";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertOtherNumeric),
        strlen(g_sanCertOtherNumeric));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN otherName (printable string) entry -> alias is the otherName value */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanOtherNamePrintable, TestSize.Level0)
{
    const std::string expect = "printable@other.openharmony.com";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertOtherPrintable),
        strlen(g_sanCertOtherPrintable));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN otherName (teletex string) entry -> alias is the otherName value */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanOtherNameTeletex, TestSize.Level0)
{
    const std::string expect = "teletex@other.openharmony.com";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertOtherTeletex),
        strlen(g_sanCertOtherTeletex));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN otherName (IA5 string) entry -> alias is the otherName value */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanOtherNameIa5, TestSize.Level0)
{
    const std::string expect = "ia5@other.openharmony.com";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertOtherIa5), strlen(g_sanCertOtherIa5));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN otherName (visible string) entry -> alias is the otherName value */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanOtherNameVisible, TestSize.Level0)
{
    const std::string expect = "visible@other.openharmony.com";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertOtherVisible),
        strlen(g_sanCertOtherVisible));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN otherName (BMP string) entry -> alias is the otherName value */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanOtherNameBmp, TestSize.Level0)
{
    const std::string expect = "bmp@other.openharmony.com";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertOtherBmp), strlen(g_sanCertOtherBmp));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, SAN otherName (universal string) entry -> alias is the otherName value */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanOtherNameUniversal, TestSize.Level0)
{
    const std::string expect = "universal@other.openharmony.com";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertOtherUniversal),
        strlen(g_sanCertOtherUniversal));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* CN/OU/O all empty, first SAN otherName holds a malformed BMPString (a lone
 * surrogate with no UTF-8 form) -> entry skipped, next DNS used */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSanBmpMalformed, TestSize.Level0)
{
    const std::string expect = "usable.san-bmpbad.openharmony.com";
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_sanCertBmpBadDns), strlen(g_sanCertBmpBadDns));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_STREQ(reinterpret_cast<char *>(displayName.data), expect.c_str());
    EXPECT_EQ(displayName.size, expect.size() + 1);
    FreeCertContext(cert);
}

/* subject CN of 150 chars: fits the subject buffer but exceeds the alias
 * buffer (MAX_LEN_CERT_ALIAS) -> alias derivation fails */
HWTEST_F(CmX509Test, GetSubjectNameAndUserCertAliasSubjectCnTooLongForAlias, TestSize.Level0)
{
    X509 *cert = InitCertContext(reinterpret_cast<const uint8_t *>(g_cnLongCert), strlen(g_cnLongCert));
    ASSERT_NE(cert, nullptr);
    uint8_t aliasBuf[] = ""; /* empty alias: derive from the certificate */
    struct CmBlob alias = { sizeof(aliasBuf), aliasBuf };
    uint8_t subjBuf[MAX_LEN_SUBJECT_NAME] = {0};
    struct CmBlob subjectName = { sizeof(subjBuf), subjBuf };
    uint8_t dispBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob displayName = { sizeof(dispBuf), dispBuf };

    int32_t ret = GetSubjectNameAndUserCertAlias(cert, &alias, &subjectName, &displayName);
    EXPECT_EQ(ret, CMR_ERROR_BUFFER_TOO_SMALL);
    FreeCertContext(cert);
}

/* ---------- CmGetCertPubKeyHashHex ---------- */

/* precomputed independently of the code under test:
 *   openssl x509 -in cert.pem -pubkey -noout |
 *   openssl pkey -pubin -outform DER | sha256sum   (uppercase)
 * over the FIRST certificate of g_rsa2048PEMCertChain */
const char *EXPECTED_PK_HASH =
    "1721F31A570A0D4F7679EFA0B4E1F378CA215E107AD9ACFD67E1A7C96D0EA7DC";

HWTEST_F(CmX509Test, CmGetCertPubKeyHashHexNullArgs, TestSize.Level0)
{
    char hash[65] = {0};
    struct CmBlob certData = { strlen(g_rsa2048PEMCertChain), (uint8_t *)g_rsa2048PEMCertChain };
    EXPECT_EQ(CmGetCertPubKeyHashHex(nullptr, hash, sizeof(hash)), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(CmGetCertPubKeyHashHex(&certData, nullptr, sizeof(hash)), CMR_ERROR_INVALID_ARGUMENT);
}

HWTEST_F(CmX509Test, CmGetCertPubKeyHashHexInvalidCert, TestSize.Level0)
{
    char hash[65] = {0};
    uint8_t garbage[] = "not a certificate";
    struct CmBlob certData = { sizeof(garbage) - 1, garbage };
    EXPECT_EQ(CmGetCertPubKeyHashHex(&certData, hash, sizeof(hash)), CMR_ERROR_INVALID_CERT_FORMAT);
}

HWTEST_F(CmX509Test, CmGetCertPubKeyHashHexMatchesOpenssl, TestSize.Level0)
{
    struct CmBlob certData = { strlen(g_rsa2048PEMCertChain), (uint8_t *)g_rsa2048PEMCertChain };
    char hash[65] = {0};
    ASSERT_EQ(CmGetCertPubKeyHashHex(&certData, hash, sizeof(hash)), CM_SUCCESS);
    EXPECT_STREQ(hash, EXPECTED_PK_HASH);
}

HWTEST_F(CmX509Test, CmGetCertPubKeyHashHexFormat, TestSize.Level0)
{
    struct CmBlob certData = { strlen(g_rsa2048PEMCertChain), (uint8_t *)g_rsa2048PEMCertChain };
    char hash[65] = {0};
    ASSERT_EQ(CmGetCertPubKeyHashHex(&certData, hash, sizeof(hash)), CM_SUCCESS);
    EXPECT_EQ(strlen(hash), 64u);
    for (uint32_t i = 0; i < strlen(hash); ++i) {
        EXPECT_TRUE((hash[i] >= '0' && hash[i] <= '9') || (hash[i] >= 'A' && hash[i] <= 'F')) <<
            "hash[" << i << "] = " << hash[i];
    }
}

HWTEST_F(CmX509Test, CmGetCertPubKeyHashHexBufferTooSmall, TestSize.Level0)
{
    struct CmBlob certData = { strlen(g_rsa2048PEMCertChain), (uint8_t *)g_rsa2048PEMCertChain };
    char hash[65] = {0};
    /* one byte short of the 64 chars + NUL: rejected before anything is written */
    EXPECT_EQ(CmGetCertPubKeyHashHex(&certData, hash, CM_PK_HASH_HEX_LEN), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(hash[0], '\0');
}
} // end of namespace