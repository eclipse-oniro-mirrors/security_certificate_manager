/*
 * Copyright (c) 2022-2026 Huawei Device Co., Ltd.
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

#ifndef CERT_MANAGER_X509_H
#define CERT_MANAGER_X509_H

#include <stdint.h>
#include <stdlib.h>
#include <openssl/x509.h>
#include <openssl/safestack.h>
#include "cm_type.h"
#ifdef __cplusplus
extern "C" {
#endif

#define SN_MAX_SIZE 64
#define TIME_FORMAT_MAX_SIZE 16
#define NAME_MAX_SIZE 256
#define FINGERPRINT_MAX_SIZE  128
#define NAME_DELIMITER_SIZE 2
#define NAME_ANS1TIME_LEN   12

#define CM_SUBJECT_NAME_NULL "CN=,OU=,O="
#define CM_ALIAS_NAME_NULL "[no name]"
#define CM_COMMON_NAME "CN"
#define CM_SURNAME   "SN"
#define CM_COUNTRY_NAME "C"
#define CM_LOCALITY_NAME "L"
#define CM_STATE_OR_PROVINCE_NAME "ST"
#define CM_STREET_ADDRESS "street"
#define CM_ORGANIZATION_NAME "O"
#define CM_ORGANIZATION_UNIT_NAME  "OU"

#define ASN1_TAG_TYPE_SEQ 0x30

DEFINE_STACK_OF(char)

enum CmCertFormat {
    CM_CERT_FORMAT_PEM,
    CM_CERT_FORMAT_DER
};

struct DataTime {
    uint32_t year;
    uint32_t month;
    uint32_t day;
    uint32_t hour;
    uint32_t min;
    uint32_t second;
};

X509 *InitCertContext(const uint8_t *certBuf, uint32_t size);

/**
 * @brief Create STACKOF(X509) from a buffer
 *
 * @param[in] certBuf P7B file buffer.
 * @param[in] size Buffer's size.
 * @return STACK_OF(X509)* Stack of X509 certificate.
 */
STACK_OF(X509) *InitCertStackContext(const uint8_t *certBuf, uint32_t size);

int32_t GetX509SerialNumber(X509 *x509cert, char *outBuf, uint32_t outBufMaxSize);

int32_t GetX509SubjectName(const X509 *x509cert, const char *subjectObjName, char *outBuf, uint32_t outBufMaxSize);

int32_t GetX509FirstSubjectName(const X509 *x509cert, struct CmBlob *displayName);

int32_t GetX509SubjectNameLongFormat(const X509 *x509cert, char *outBuf, uint32_t outBufMaxSize);

int32_t GetSubjectNameAndAlias(X509 *x509cert, const struct CmBlob *certAlias,
    struct CmBlob *subjectName, struct CmBlob *displayName);

/**
 * @brief Derive subject name and alias for user CA certificate installation.
 *
 * When certAlias is empty the alias is derived from the certificate:
 * subject CN, then OU, then O; when CN/OU/O are all empty (CM_SUBJECT_NAME_NULL)
 * the first printable subjectAltName entry is used; when the SAN is empty too
 * the alias is the fixed value CM_ALIAS_NAME_NULL ("[no name]").
 * A non-empty certAlias always wins.
 *
 * subjectName->data must point to a buffer of at least MAX_LEN_SUBJECT_NAME bytes.
 */
int32_t GetSubjectNameAndUserCertAlias(X509 *x509cert, const struct CmBlob *certAlias,
    struct CmBlob *subjectName, struct CmBlob *displayName);

int32_t GetX509IssueNameLongFormat(const X509 *x509cert, char* outBuf, uint32_t outBufMaxSize);

int32_t GetX509NotBefore(const X509 *x509cert, char* outBuf, uint32_t outBufMaxSize);
int32_t GetX509NotAfter(const X509 *x509cert, char* outBuf, uint32_t outBufMaxSize);

int32_t GetX509Fingerprint(const X509 *x509cert, char *outBuf, uint32_t outBufMaxSize);

/* length in hex chars of the SHA256 SubjectPublicKeyInfo digest:
 * 64 uppercase chars, without the NUL terminator */
#define CM_PK_HASH_HEX_LEN 64

/* hash of the certificate SubjectPublicKeyInfo DER (the whole SPKI, not
 * just the public key BIT STRING), SHA256 as CM_PK_HASH_HEX_LEN uppercase
 * hex chars
 * @param outPkHashHex buffer receiving the NUL-terminated hash; nothing is
 *        written when outPkHashHexLen is too small
 * @param outPkHashHexLen size of outPkHashHex in bytes; must be at least
 *        CM_PK_HASH_HEX_LEN + 1 */
int32_t CmGetCertPubKeyHashHex(const struct CmBlob *certData, char *outPkHashHex,
    uint32_t outPkHashHexLen);

void FreeCertContext(X509 *x509cert);
#ifdef __cplusplus
}
#endif
#endif
