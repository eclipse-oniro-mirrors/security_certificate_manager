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

#include "cm_x509.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/pkcs7.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <string.h>
#include <time.h>

#include "securec.h"

#include "cm_log.h"
#include "cm_mem.h"

typedef X509_NAME *(FUNC)(const X509 *);
typedef ASN1_TIME *(TIME_FUNC)(const X509 *);
#define CONVERT(p) (((p)[0] - '0') * 10 + (p)[1] - '0')
#define BASE_YEAR 1900
#define CM_X509_HEX_CHARS_PER_BYTE 2
#define CM_X509_HEX_BITS_PER_NIBBLE 4

X509 *InitCertContext(const uint8_t *certBuf, uint32_t size)
{
    if (certBuf == NULL || size > MAX_LEN_CERTIFICATE || size == 0) {
        return NULL;
    }
    X509 *x509 = NULL;
    BIO *bio = NULL;

    do {
        bio = BIO_new_mem_buf(certBuf, (int)size);
        if (!bio) {
            break;
        }

        if (certBuf[0] == ASN1_TAG_TYPE_SEQ) {
            // Der format
            x509 = d2i_X509_bio(bio, NULL);
            break;
        }

        // PEM format
        x509 = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    } while (0);

    if (bio != NULL) {
        BIO_free(bio);
    }
    return x509;
}

static int32_t FindStringInStack(STACK_OF(char) *sk, const char *target)
{
    if (sk == NULL || target == NULL) {
        CM_LOG_E("null pointer");
        return CMR_ERROR;
    }
    int num = sk_char_num(sk);
    for (int i = 0; i < num; i++) {
        char *str = sk_char_value(sk, i);
        if (str && strcmp(str, target) == 0) {
            CM_LOG_I("found fingerprint");
            return i;
        }
    }
    return CMR_ERROR;
}

static int32_t PushDedupCertAndFingerprint(X509 *cert, const char *fingerprint,
    STACK_OF(X509) *deduplicateStack, STACK_OF(char) *fingerprintStack)
{
    X509 *dupCert = X509_dup(cert);
    if (dupCert == NULL) {
        CM_LOG_E("dupCert is null");
        return CMR_ERROR_NULL_POINTER;
    }
    char *dupFingerprint = strdup(fingerprint);
    if (dupFingerprint == NULL) {
        X509_free(dupCert);
        CM_LOG_E("dupFingerprint is null");
        return CMR_ERROR_NULL_POINTER;
    }
    if (sk_X509_push(deduplicateStack, dupCert) <= 0) {
        X509_free(dupCert);
        free(dupFingerprint);
        CM_LOG_E("sk_X509_push failed");
        return CMR_ERROR_MALLOC_FAIL;
    }
    if (sk_char_push(fingerprintStack, dupFingerprint) <= 0) {
        free(dupFingerprint);
        CM_LOG_E("sk_char_push failed");
        return CMR_ERROR_MALLOC_FAIL;
    }
    return CM_SUCCESS;
}

static int32_t DumplicateCerts(STACK_OF(X509) *certStack, STACK_OF(X509) *deduplicateStack)
{
    if (certStack == NULL || deduplicateStack == NULL) {
        CM_LOG_E("certStack or deduplicateStack is null");
        return CMR_ERROR_NULL_POINTER;
    }
    STACK_OF(char) *fingerprintStack = sk_char_new_null();
    if (fingerprintStack == NULL) {
        CM_LOG_E("fingerprintStack is null");
        return CMR_ERROR_MALLOC_FAIL;
    }
    int32_t ret = CM_SUCCESS;
    int certNum = sk_X509_num(certStack);
    for (int i = 0; i < certNum; ++i) {
        X509 *cert = sk_X509_value(certStack, i);
        char fingerprint[FINGERPRINT_MAX_SIZE] = {0};
        int32_t fingerprintLength = GetX509Fingerprint(cert, fingerprint, sizeof(fingerprint));
        if (fingerprintLength < 0) {
            CM_LOG_E("get x509 fingerprint failed, ret = %d", fingerprintLength);
            ret = fingerprintLength;
            continue;
        }
        // check is fingerprint exist or not.
        int32_t fpIdx = FindStringInStack(fingerprintStack, fingerprint);
        if (fpIdx != CMR_ERROR) {
            continue;
        }
        ret = PushDedupCertAndFingerprint(cert, fingerprint, deduplicateStack, fingerprintStack);
        if (ret != CM_SUCCESS) {
            break;
        }
    }
    sk_char_pop_free(fingerprintStack, (void (*)(char *))free);
    return ret;
}

STACK_OF(X509) *InitCertStackContext(const uint8_t *certBuf, uint32_t size)
{
    if (certBuf == NULL || size > MAX_LEN_CERTIFICATE_P7B || size == 0) {
        CM_LOG_E("invalid params");
        return NULL;
    }
    BIO *bio = BIO_new_mem_buf(certBuf, (int)size);
    if (bio == NULL) {
        CM_LOG_E("bio is null");
        return NULL;
    }
    PKCS7 *p7 = d2i_PKCS7_bio(bio, NULL);
    BIO_free(bio);
    if (p7 == NULL) {
        CM_LOG_E("p7 is null");
        return NULL;
    }
    if (OBJ_obj2nid(p7->type) != NID_pkcs7_signed) {
        CM_LOG_E("p7 type is not signed");
        PKCS7_free(p7);
        return NULL;
    }
    if (p7->d.sign == NULL) {
        CM_LOG_E("p7->d.sign is null");
        PKCS7_free(p7);
        return NULL;
    }
    STACK_OF(X509) *certStack = p7->d.sign->cert;
    if (certStack == NULL) {
        CM_LOG_E("certStack is null");
        PKCS7_free(p7);
        return NULL;
    }
    STACK_OF(X509) *deduplicateStack = sk_X509_new_null();
    if (deduplicateStack == NULL) {
        CM_LOG_E("deduplicateStack is null");
        PKCS7_free(p7);
        return NULL;
    }
    int32_t ret = DumplicateCerts(certStack, deduplicateStack);
    PKCS7_free(p7);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("deduplicate certs failed, ret = %d", ret);
        sk_X509_pop_free(deduplicateStack, X509_free);
        return NULL;
    }
    return deduplicateStack;
}

int32_t GetX509SerialNumber(X509 *x509cert, char *outBuf, uint32_t outBufMaxSize)
{
    if (outBuf == NULL || x509cert == NULL) {
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    ASN1_INTEGER *serial = X509_get_serialNumber(x509cert);
    if (serial == NULL) {
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }
    BIGNUM *bn = ASN1_INTEGER_to_BN(serial, NULL);
    if (bn == NULL) {
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }

    char *hex = BN_bn2hex(bn);
    if (hex == NULL) {
        BN_free(bn);
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }

    uint32_t len = (uint32_t)strlen(hex);
    if (len >= outBufMaxSize) {
        OPENSSL_free(hex);
        BN_free(bn);
        return CMR_ERROR_BUFFER_TOO_SMALL;
    }
    if (strncpy_s(outBuf, outBufMaxSize, hex, len) != EOK) {
        OPENSSL_free(hex);
        BN_free(bn);
        return CMR_ERROR_MEM_OPERATION_COPY;
    }

    OPENSSL_free(hex);
    BN_free(bn);
    return (int32_t)len;
}
static int32_t ToStringName(FUNC func, const X509 *x509cert, const char *objname, char *outBuf, uint32_t outBufMaxSize)
{
    int32_t length = 0;
    if (func == NULL || x509cert == NULL || outBuf == NULL || outBufMaxSize == 0) {
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    X509_NAME *name = func(x509cert);
    if (name == NULL) {
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }

    for (int i = 0; i < X509_NAME_entry_count(name); ++i) {
        X509_NAME_ENTRY *entry = X509_NAME_get_entry(name, i);
        const char *strname = OBJ_nid2sn(OBJ_obj2nid(X509_NAME_ENTRY_get_object(entry)));

        if (strname == NULL) {
            continue;
        }

        if (strcmp(objname, strname) == 0) {
            char *data = NULL;
            length = ASN1_STRING_to_UTF8((unsigned char **)&data, X509_NAME_ENTRY_get_data(entry));
            if (length < 0) {
                return CMR_ERROR_INVALID_CERT_FORMAT;
            } else if ((uint32_t)length >= outBufMaxSize) {
                OPENSSL_free(data);
                return CMR_ERROR_BUFFER_TOO_SMALL;
            }
            if (strncpy_s(outBuf, outBufMaxSize, data, length) != EOK) {
                OPENSSL_free(data);
                return CMR_ERROR_MEM_OPERATION_COPY;
            }
            OPENSSL_free(data);
            break;
        }
    }
    return length;
}

static int32_t GetX509IssueName(const X509 *x509cert, const char *issuerObjName, char *outBuf, uint32_t outBufMaxSize)
{
    return ToStringName(X509_get_issuer_name, x509cert, issuerObjName, outBuf, outBufMaxSize);
}

int32_t GetX509FirstSubjectName(const X509 *x509cert, struct CmBlob *displayName)
{
    if ((x509cert == NULL) || (CmCheckBlob(displayName) != CM_SUCCESS)) {
        CM_LOG_E("input param is invalid");
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    char *outBuf = (char *)displayName->data;
    const char *subjectNameList[] = {CM_COMMON_NAME, CM_ORGANIZATION_UNIT_NAME, CM_ORGANIZATION_NAME};
    uint32_t sizeList = sizeof(subjectNameList) / sizeof(subjectNameList[0]);
    for (uint32_t j = 0; j < sizeList; ++j) {
        int32_t length = 0;
        char subjectName[NAME_MAX_SIZE] = { 0 };
        length = GetX509SubjectName(x509cert, subjectNameList[j], subjectName, NAME_MAX_SIZE);
        if (length < 0) {
            return CMR_ERROR_INVALID_CERT_FORMAT;
        } else if ((uint32_t)length >= displayName->size) {
            return CMR_ERROR_BUFFER_TOO_SMALL;
        }
        if (strlen(subjectName) > 0) {
            if (strncpy_s(outBuf, displayName->size, subjectName, strlen(subjectName)) != EOK) {
                return CMR_ERROR_MEM_OPERATION_COPY;
            }
            outBuf[length] = '\0';
            displayName->size = (uint32_t)(length + 1);
            break;
        }
    }
    return CM_SUCCESS;
}

static int32_t GetX509FirstSubjectProp(const X509 *x509cert, struct CmBlob *displayName)
{
    int32_t length = 0;
    char *outBuf = (char *)displayName->data;
    X509_NAME *name = X509_get_subject_name(x509cert);
    if (name == NULL) {
        CM_LOG_E("X509_get_subject_name get name faild");
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }
    X509_NAME_ENTRY *entry = X509_NAME_get_entry(name, 0);
    if (entry == NULL) {
        CM_LOG_E("X509_NAME_get_entry get entry faild");
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }
    char *data = NULL;
    length = ASN1_STRING_to_UTF8((unsigned char **)&data, X509_NAME_ENTRY_get_data(entry));
    if (length < 0 || data == NULL) {
        return CMR_ERROR_INVALID_CERT_FORMAT;
    } else if ((uint32_t)length >= displayName->size) {
        OPENSSL_free(data);
        return CMR_ERROR_BUFFER_TOO_SMALL;
    }
    if (strncpy_s(outBuf, displayName->size, data, length) != EOK) {
        OPENSSL_free(data);
        return CMR_ERROR_MEM_OPERATION_COPY;
    }
    outBuf[length] = '\0';
    displayName->size = (uint32_t)(length + 1);
    OPENSSL_free(data);
    return CM_SUCCESS;
}

static int32_t GetDisplayName(X509 *x509cert, const struct CmBlob *certAlias,
    const char *subjectName, struct CmBlob *displayName)
{
    int32_t ret = CM_SUCCESS;
    if (strcmp("", (char *)certAlias->data) == 0) {
        if (strcmp(CM_SUBJECT_NAME_NULL, subjectName) == 0) {
            ret = GetX509FirstSubjectProp(x509cert, displayName);
            if (ret != CM_SUCCESS) {
                CM_LOG_E("GetX509FirstSubjectProp failed");
                return ret;
            }
        } else {
            ret = GetX509FirstSubjectName(x509cert, displayName);
            if (ret != CM_SUCCESS) {
                CM_LOG_E("GetX509FirstSubjectName failed");
                return ret;
            }
        }
    } else {
        if (memcpy_s(displayName->data, displayName->size, certAlias->data, certAlias->size) != EOK) {
            CM_LOG_E("copy displayname failed");
            return CMR_ERROR_MEM_OPERATION_COPY;
        }
        displayName->size = certAlias->size;
        displayName->data[displayName->size - 1] = '\0';
    }
    return ret;
}

int32_t GetSubjectNameAndAlias(X509 *x509cert, const struct CmBlob *certAlias,
    struct CmBlob *subjectName, struct CmBlob *displayName)
{
    if ((x509cert == NULL) || (CmCheckBlob(certAlias) != CM_SUCCESS) ||
        (subjectName == NULL) || (displayName == NULL)) {
        CM_LOG_E("input param is invalid");
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    int32_t subjectLen = GetX509SubjectNameLongFormat(x509cert, (char *)subjectName->data, MAX_LEN_SUBJECT_NAME);
    if (subjectLen <= 0) {
        CM_LOG_E("get cert subjectName failed");
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }
    subjectName->size = (uint32_t)subjectLen + 1;

    int32_t ret = GetDisplayName(x509cert, certAlias, (char *)subjectName->data, displayName);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("GetDisplayName failed");
        return ret;
    }
    return CM_SUCCESS;
}

/* Copy one SAN entry of an ASN1_STRING type (DNS/email/URI) as UTF-8, return its length. */
static int32_t CopyGeneralNameString(const ASN1_STRING *asnStr, char *outBuf, uint32_t outBufMaxSize)
{
    char *data = NULL;
    int32_t length = ASN1_STRING_to_UTF8((unsigned char **)&data, (ASN1_STRING *)asnStr);
    if (length < 0 || data == NULL) { /* malformed string data, e.g. an invalid BMPString */
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }
    /* the UTF-8 bytes may contain embedded NULs; the text ends at the first one */
    size_t textLen = strnlen(data, (size_t)length);
    /* strncpy_s fails exactly when the text does not fit into outBuf */
    if (strncpy_s(outBuf, outBufMaxSize, data, textLen) != EOK) {
        OPENSSL_free(data);
        return CMR_ERROR_BUFFER_TOO_SMALL;
    }
    OPENSSL_free(data);
    return (int32_t)textLen;
}

/* Copy one SAN IP entry as the dotted/colon text form, return its length. */
static int32_t CopyGeneralNameIp(const ASN1_OCTET_STRING *ipAddr, char *outBuf, uint32_t outBufMaxSize)
{
    int family = 0;
    if (ipAddr->length == 4) { /* 4: IPv4 bytes */
        family = AF_INET;
    } else if (ipAddr->length == 16) { /* 16: IPv6 bytes */
        family = AF_INET6;
    } else {
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }
    /* returns NULL only for an unsupported family or a too-small buffer,
     * neither of which can happen after the checks above */
    if (inet_ntop(family, ipAddr->data, outBuf, outBufMaxSize) == NULL) {
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }
    return (int32_t)strlen(outBuf);
}

/*
 * Copy one SAN otherName entry: use the value directly when it carries an
 * ASN.1 string type (e.g. the Microsoft UPN); other value kinds have no
 * printable name form and are rejected.
 */
static int32_t CopyGeneralNameOtherName(const OTHERNAME *otherName, char *outBuf, uint32_t outBufMaxSize)
{
    switch (otherName->value->type) {
        case V_ASN1_UTF8STRING:
        case V_ASN1_NUMERICSTRING:
        case V_ASN1_PRINTABLESTRING:
        case V_ASN1_T61STRING:
        case V_ASN1_IA5STRING:
        case V_ASN1_VISIBLESTRING:
        case V_ASN1_BMPSTRING:
        case V_ASN1_UNIVERSALSTRING:
            return CopyGeneralNameString(otherName->value->value.asn1_string, outBuf, outBufMaxSize);
        default:
            return CMR_ERROR_INVALID_CERT_FORMAT;
    }
}

/* Copy one SAN directoryName entry in RFC 2253 text form, return its length. */
static int32_t CopyGeneralNameDirName(const X509_NAME *dirName, char *outBuf, uint32_t outBufMaxSize)
{
    int32_t ret = CMR_ERROR_INVALID_CERT_FORMAT;
    BIO *bio = BIO_new(BIO_s_mem());
    if (bio != NULL) {
        char *data = NULL;
        int32_t length = 0;
        if (X509_NAME_print_ex(bio, dirName, 0, XN_FLAG_RFC2253) > 0) {
            length = (int32_t)BIO_get_mem_data(bio, &data);
        }
        if (length > 0) {
            /* strncpy_s fails exactly when the text does not fit into outBuf */
            if (strncpy_s(outBuf, outBufMaxSize, data, (size_t)length) != EOK) {
                ret = CMR_ERROR_BUFFER_TOO_SMALL;
            } else {
                ret = length;
            }
        }
        BIO_free(bio);
    }
    return ret;
}

/* Copy one SAN ediPartyName entry: the party name is the printable name. */
static int32_t CopyGeneralNameEdiPartyName(const EDIPARTYNAME *ediPartyName,
    char *outBuf, uint32_t outBufMaxSize)
{
    if (ediPartyName == NULL || ediPartyName->partyName == NULL) {
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }
    return CopyGeneralNameString(ediPartyName->partyName, outBuf, outBufMaxSize);
}

/* Copy one SAN registeredID entry as dotted OID text, return its length. */
static int32_t CopyGeneralNameRid(const ASN1_OBJECT *registeredID, char *outBuf, uint32_t outBufMaxSize)
{
    /* returns the full dotted text length even when the text is truncated */
    int32_t length = OBJ_obj2txt(outBuf, (int)outBufMaxSize, registeredID, 1);
    if ((uint32_t)length >= outBufMaxSize) { /* also catches a negative return */
        return CMR_ERROR_BUFFER_TOO_SMALL;
    }
    return length;
}

/*
 * Render one subjectAltName entry into text form and return its length.
 * All nine GeneralName types are covered: otherName (string values, e.g.
 * the UPN), rfc822Name, dNSName, uniformResourceIdentifier, iPAddress,
 * directoryName (RFC 2253 form), ediPartyName (party name) and registeredID
 * (dotted OID); an x400Address keeps the raw ORAddress DER, which has no
 * printable name form, so such entries are rejected.
 */
static int32_t CopyGeneralNameText(const GENERAL_NAME *genName, char *outBuf, uint32_t outBufMaxSize)
{
    if (genName == NULL) {
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }
    switch (genName->type) {
        case GEN_OTHERNAME:
            return CopyGeneralNameOtherName(genName->d.otherName, outBuf, outBufMaxSize);
        case GEN_DNS:
            return CopyGeneralNameString(genName->d.dNSName, outBuf, outBufMaxSize);
        case GEN_EMAIL:
            return CopyGeneralNameString(genName->d.rfc822Name, outBuf, outBufMaxSize);
        case GEN_DIRNAME:
            return CopyGeneralNameDirName(genName->d.directoryName, outBuf, outBufMaxSize);
        case GEN_EDIPARTY:
            return CopyGeneralNameEdiPartyName(genName->d.ediPartyName, outBuf, outBufMaxSize);
        case GEN_URI:
            return CopyGeneralNameString(genName->d.uniformResourceIdentifier, outBuf, outBufMaxSize);
        case GEN_IPADD:
            return CopyGeneralNameIp(genName->d.iPAddress, outBuf, outBufMaxSize);
        case GEN_RID:
            return CopyGeneralNameRid(genName->d.registeredID, outBuf, outBufMaxSize);
        default: /* GEN_X400 and unknown types have no printable name form */
            return CMR_ERROR_INVALID_CERT_FORMAT;
    }
}

/*
 * Fill displayName with the first subjectAltName entry that converts to a
 * printable name and fits into the buffer.
 * Return CM_SUCCESS when an entry is used, CMR_ERROR_NOT_EXIST otherwise.
 */
static int32_t GetX509SanName(const X509 *x509cert, struct CmBlob *displayName)
{
    GENERAL_NAMES *sanNames = X509_get_ext_d2i((X509 *)x509cert, NID_subject_alt_name, NULL, NULL);
    if (sanNames == NULL) {
        CM_LOG_I("no subjectAltName extension in cert");
        return CMR_ERROR_NOT_EXIST;
    }
    int32_t ret = CMR_ERROR_NOT_EXIST;
    char sanBuf[NAME_MAX_SIZE] = { 0 };
    for (int i = 0; i < sk_GENERAL_NAME_num(sanNames); ++i) {
        GENERAL_NAME *genName = sk_GENERAL_NAME_value(sanNames, i);
        int32_t sanLen = CopyGeneralNameText(genName, sanBuf, sizeof(sanBuf));
        /* sanLen + 1 must stay inside sanBuf to avoid an out-of-bounds read in memcpy_s */
        if (sanLen <= 0 || sanLen >= (int32_t)sizeof(sanBuf)) {
            continue; /* no printable name or text too long, try the next one */
        }
        if (memcpy_s(displayName->data, displayName->size, sanBuf, (size_t)sanLen + 1) != EOK) {
            continue; /* entry does not fit the alias buffer, try the next one */
        }
        displayName->size = (uint32_t)sanLen + 1;
        ret = CM_SUCCESS;
        break;
    }
    GENERAL_NAMES_free(sanNames);
    return ret;
}

static int32_t CopyNoNameAlias(struct CmBlob *displayName)
{
    uint32_t noNameLen = (uint32_t)strlen(CM_ALIAS_NAME_NULL);
    /* memcpy_s fails exactly when the no-name alias does not fit */
    if (memcpy_s(displayName->data, displayName->size, CM_ALIAS_NAME_NULL, noNameLen + 1) != EOK) {
        CM_LOG_E("displayName size[%u] too small for no-name alias", displayName->size);
        return CMR_ERROR_BUFFER_TOO_SMALL;
    }
    displayName->size = noNameLen + 1;
    return CM_SUCCESS;
}

/*
 * User CA cert alias chain: provided alias > subject CN > OU > O >
 * first printable subjectAltName entry > fixed "[no name]".
 */
static int32_t GetUserCertDisplayName(X509 *x509cert, const struct CmBlob *certAlias,
    const char *subjectName, struct CmBlob *displayName)
{
    int32_t ret = CM_SUCCESS;
    if (strcmp("", (char *)certAlias->data) != 0) {
        if (memcpy_s(displayName->data, displayName->size, certAlias->data, certAlias->size) != EOK) {
            CM_LOG_E("copy displayname failed");
            return CMR_ERROR_MEM_OPERATION_COPY;
        }
        displayName->size = certAlias->size;
        displayName->data[displayName->size - 1] = '\0';
        return CM_SUCCESS;
    }
    if (strcmp(CM_SUBJECT_NAME_NULL, subjectName) != 0) {
        /* at least one of CN/OU/O present: keep the CN-OU-O fallback chain */
        ret = GetX509FirstSubjectName(x509cert, displayName);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("GetX509FirstSubjectName failed");
            return ret;
        }
        return CM_SUCCESS;
    }
    /* CN/OU/O all empty: fall back to the subjectAltName, then the fixed "[no name]" */
    ret = GetX509SanName(x509cert, displayName);
    if (ret == CM_SUCCESS) {
        return CM_SUCCESS;
    }
    return CopyNoNameAlias(displayName);
}

int32_t GetSubjectNameAndUserCertAlias(X509 *x509cert, const struct CmBlob *certAlias,
    struct CmBlob *subjectName, struct CmBlob *displayName)
{
    if ((x509cert == NULL) || (CmCheckBlob(certAlias) != CM_SUCCESS) ||
        (subjectName == NULL) || (displayName == NULL)) {
        CM_LOG_E("input param is invalid");
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    int32_t subjectLen = GetX509SubjectNameLongFormat(x509cert, (char *)subjectName->data, MAX_LEN_SUBJECT_NAME);
    if (subjectLen <= 0) {
        CM_LOG_E("get cert subjectName failed");
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }
    subjectName->size = (uint32_t)subjectLen + 1;

    int32_t ret = GetUserCertDisplayName(x509cert, certAlias, (char *)subjectName->data, displayName);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("GetUserCertDisplayName failed");
        return ret;
    }
    return CM_SUCCESS;
}

int32_t GetX509SubjectName(const X509 *x509cert, const char *subjectObjName, char *outBuf, uint32_t outBufMaxSize)
{
    return ToStringName(X509_get_subject_name, x509cert, subjectObjName, outBuf, outBufMaxSize);
}

int32_t GetX509SubjectNameLongFormat(const X509 *x509cert, char *outBuf, uint32_t outBufMaxSize)
{
    if (outBuf == NULL || outBufMaxSize == 0) {
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    uint32_t offset = 0;
    const char *subjectNameList[] = {CM_COMMON_NAME, CM_ORGANIZATION_UNIT_NAME, CM_ORGANIZATION_NAME};
    uint32_t sizeList = sizeof(subjectNameList) / sizeof(subjectNameList[0]);
    for (uint32_t j = 0; j < sizeList; ++j) {
        if (offset >= outBufMaxSize) {
            CM_LOG_E("offset exceeded outBufMaxSize");
            break;
        }
        char subjectName[NAME_MAX_SIZE] = {0};
        int32_t length = GetX509SubjectName(x509cert, subjectNameList[j], subjectName, NAME_MAX_SIZE);
        if (length < 0) {
            return length;
        }
        if (snprintf_s(outBuf + offset, outBufMaxSize - offset, outBufMaxSize - offset - 1, "%s=%s%c",
            subjectNameList[j], subjectName, (char)(((j + 1) == sizeList) ? '\0' : ',')) < 0) {
            return CMR_ERROR_MEM_OPERATION_PRINT;
        }
        offset += strlen(subjectNameList[j]) + strlen(subjectName) + NAME_DELIMITER_SIZE;
    }
    return (int32_t)strlen(outBuf);
}

int32_t GetX509IssueNameLongFormat(const X509 *x509cert, char *outBuf, uint32_t outBufMaxSize)
{
    if (outBuf == NULL || outBufMaxSize == 0) {
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    uint32_t offset = 0;

    const char *issueNameList[] = {CM_COMMON_NAME, CM_ORGANIZATION_UNIT_NAME, CM_ORGANIZATION_NAME};
    uint32_t sizeList = sizeof(issueNameList) / sizeof(issueNameList[0]);
    for (uint32_t j = 0; j < sizeList; ++j) {
        if (offset >= outBufMaxSize) {
            CM_LOG_E("offset exeeded outBufMaxSize");
            return CMR_ERROR_BUFFER_TOO_SMALL;
        }
        char issueName[NAME_MAX_SIZE] = {0};
        int32_t length = GetX509IssueName(x509cert, issueNameList[j], issueName, NAME_MAX_SIZE);
        if (length < 0) {
            return length;
        }
        if (snprintf_s(outBuf + offset, outBufMaxSize - offset, outBufMaxSize - offset - 1, "%s=%s%c",
            issueNameList[j], issueName, (char)(((j + 1) == sizeList) ? '\0' : ',')) < 0) {
            return CMR_ERROR_MEM_OPERATION_PRINT;
        }
        offset += strlen(issueNameList[j]) + strlen(issueName) + NAME_DELIMITER_SIZE;
    }
    return (int32_t)strlen(outBuf);
}

static struct tm *GetLocalTime(ASN1_TIME *asn1Time)
{
    time_t curLocalTimeSec = time(NULL);
    if (curLocalTimeSec < 0) {
        CM_LOG_E("Failed to get current local time");
        return NULL;
    }

    struct tm gmTimeResult;
    struct tm *gmTime = gmtime_r(&curLocalTimeSec, &gmTimeResult);
    if (gmTime == NULL) {
        CM_LOG_E("Failed to convert current local time to utc time");
        return NULL;
    }

    time_t curUtcTimeSec = mktime(gmTime);
    if (curUtcTimeSec < 0) {
        CM_LOG_E("Failed to get current utc time");
        return NULL;
    }

    struct tm utcTime;
    int ret = ASN1_TIME_to_tm(asn1Time, &utcTime);
    if (ret == 0) {
        CM_LOG_E("invalid asn1 time format");
        return NULL;
    }

    time_t utcTimeSec = mktime(&utcTime);
    if (utcTimeSec < 0) {
        CM_LOG_E("Failed to get utc time");
        return NULL;
    }

    time_t localTimeSec = utcTimeSec + curLocalTimeSec - curUtcTimeSec;
    struct tm *localTimeResult = CmMalloc(sizeof(struct tm));
    if (localTimeResult == NULL) {
        CM_LOG_E("Failed to allocate memory for local time result");
        return NULL;
    }
    struct tm *retLocalTime = localtime_r(&localTimeSec, localTimeResult);
    if (retLocalTime == NULL) {
        CM_LOG_E("Failed to get local time.");
        CM_FREE_PTR(localTimeResult);
    }
    return retLocalTime;
}

static int32_t GetX509Time(TIME_FUNC fuc, const X509 *x509cert, struct DataTime *pDataTime)
{
    if (x509cert == NULL || fuc == NULL || pDataTime == NULL) {
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    ASN1_TIME *asn1Time = fuc(x509cert);
    if (asn1Time == NULL) {
        CM_LOG_E("Failed to get asn1 time from x509Cert");
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }

    if (asn1Time->length < NAME_ANS1TIME_LEN) {
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }

    struct tm *localTime = GetLocalTime(asn1Time);
    if (localTime == NULL) {
        CM_LOG_E("Failed to get local time by utc time");
        return CMR_ERROR_GET_LOCAL_TIME_FAILED;
    }

    pDataTime->year = (uint32_t)(localTime->tm_year + BASE_YEAR);
    pDataTime->month = (uint32_t)(localTime->tm_mon + 1);
    pDataTime->day = (uint32_t)localTime->tm_mday;
    pDataTime->hour = (uint32_t)localTime->tm_hour;
    pDataTime->min = (uint32_t)localTime->tm_min;
    pDataTime->second = (uint32_t)localTime->tm_sec;

    CM_FREE_PTR(localTime);
    return CM_SUCCESS;
}

static int32_t GetX509TimeFormat(TIME_FUNC fuc, const X509 *x509cert, char *outBuf, uint32_t outBufMaxSize)
{
    if (x509cert == NULL || outBuf == NULL || outBufMaxSize == 0) {
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    struct DataTime dataTime;
    int32_t ret = GetX509Time(fuc, x509cert, &dataTime);
    if (ret != CM_SUCCESS) {
        return ret;
    }

    char buf[TIME_FORMAT_MAX_SIZE] = {0};
    if (snprintf_s(buf, TIME_FORMAT_MAX_SIZE, TIME_FORMAT_MAX_SIZE - 1,
        "%d-%d-%d", (int)dataTime.year, (int)dataTime.month, (int)dataTime.day) < 0) {
        return  CMR_ERROR_MEM_OPERATION_PRINT;
    }

    uint32_t length = (uint32_t)strlen(buf);
    if (length >= outBufMaxSize) {
        CM_LOG_E("GetX509TimeFormat buffer too small");
        return CMR_ERROR_BUFFER_TOO_SMALL;
    }
    if (strncpy_s(outBuf, outBufMaxSize, buf, length) != EOK) {
        return  CMR_ERROR_MEM_OPERATION_COPY;
    }
    return (int32_t)length;
}
int32_t GetX509NotBefore(const X509 *x509cert, char *outBuf, uint32_t outBufMaxSize)
{
    return GetX509TimeFormat(X509_getm_notBefore, x509cert, outBuf, outBufMaxSize);
}

int32_t GetX509NotAfter(const X509 *x509cert, char *outBuf, uint32_t outBufMaxSize)
{
    return GetX509TimeFormat(X509_getm_notAfter, x509cert, outBuf, outBufMaxSize);
}

int32_t GetX509Fingerprint(const X509 *x509cert, char *outBuf, uint32_t outBufMaxSize)
{
    uint32_t size = 0;
    uint8_t md[EVP_MAX_MD_SIZE] = {0};
    if (x509cert == NULL) {
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    int32_t res = X509_digest(x509cert, EVP_sha256(), md, &size);
    if (res < 0) {
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }
    char buf[FINGERPRINT_MAX_SIZE] = {0};
    for (uint32_t i = 0; i < size; ++i) {
        if (snprintf_s(buf + 3 * i, FINGERPRINT_MAX_SIZE - 3 * i, /* 3 is  array index */
            FINGERPRINT_MAX_SIZE - 3 * i - 1,  /* 3 is  array index */
            "%02X%c", md[i], (char)(((i + 1) == size) ? '\0' : ':')) < 0) {
            return  CMR_ERROR_MEM_OPERATION_PRINT;
        }
    }
    uint32_t length = (uint32_t)strlen(buf);
    if (length >= outBufMaxSize) {
        CM_LOG_E("GetX509Fingerprint buffer too small");
        return CMR_ERROR_BUFFER_TOO_SMALL;
    }

    if (strncpy_s(outBuf, outBufMaxSize, buf, length) != EOK) {
        return  CMR_ERROR_MEM_OPERATION_PRINT;
    }
    return (int32_t)length;
}

/* SHA256 over the whole SubjectPublicKeyInfo DER: the pkHash
 * contract of root_ca_cert_store and the force-check policy
 * file. X509_pubkey_digest is deliberately NOT used: it hashes
 * only the public key BIT STRING payload, not the SPKI. The
 * i2d_X509_PUBKEY re-encoding preserves the certificate's own
 * SPKI bytes for any key type (no EVP_PKEY roundtrip, so
 * curves unknown to the running OpenSSL still digest). */
static int32_t GetCertSpkiSha256Digest(const X509 *cert, uint8_t *md, unsigned int *mdLen)
{
    X509_PUBKEY *pubkey = X509_get_X509_PUBKEY(cert);
    if (pubkey == NULL) {
        CM_LOG_E("X509_get_X509_PUBKEY failed");
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }
    unsigned char *spkiDer = NULL;
    int spkiLen = i2d_X509_PUBKEY(pubkey, &spkiDer);
    if (spkiLen <= 0 || spkiDer == NULL) {
        CM_LOG_E("i2d_X509_PUBKEY failed");
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }
    int digested = EVP_Digest(spkiDer, (size_t)spkiLen, md, mdLen, EVP_sha256(), NULL);
    OPENSSL_free(spkiDer);
    if (digested != 1 || *mdLen == 0) {
        CM_LOG_E("digest spki failed");
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }
    return CM_SUCCESS;
}

/* two uppercase hex chars per byte, NUL terminated */
static void EncodeDigestToUppercaseHex(const uint8_t *md, uint32_t mdLen, char *outPkHashHex)
{
    static const char hexTbl[] = "0123456789ABCDEF";
    for (uint32_t i = 0; i < mdLen; i++) {
        outPkHashHex[CM_X509_HEX_CHARS_PER_BYTE * i] =
            hexTbl[md[i] >> CM_X509_HEX_BITS_PER_NIBBLE]; /* high nibble */
        outPkHashHex[CM_X509_HEX_CHARS_PER_BYTE * i + 1] = hexTbl[md[i] & 0x0F]; /* low nibble */
    }
    outPkHashHex[CM_X509_HEX_CHARS_PER_BYTE * mdLen] = '\0';
}

int32_t CmGetCertPubKeyHashHex(const struct CmBlob *certData, char *outPkHashHex,
    uint32_t outPkHashHexLen)
{
    if (certData == NULL || certData->data == NULL || outPkHashHex == NULL) {
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    if (outPkHashHexLen < CM_PK_HASH_HEX_LEN + 1) {
        CM_LOG_E("outPkHashHex buffer too small: %u bytes", outPkHashHexLen);
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    X509 *cert = InitCertContext(certData->data, certData->size);
    if (cert == NULL) {
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }

    uint8_t md[EVP_MAX_MD_SIZE] = {0};
    unsigned int mdLen = 0;
    int32_t ret = GetCertSpkiSha256Digest(cert, md, &mdLen);
    if (ret == CM_SUCCESS) {
        /* the entry check already sized the buffer, this only guards a
         * digest longer than SHA256 */
        if ((CM_X509_HEX_CHARS_PER_BYTE * mdLen + 1) > CM_PK_HASH_HEX_LEN + 1) {
            CM_LOG_E("unexpected pubkey digest length %u", mdLen);
            ret = CMR_ERROR;
        } else {
            EncodeDigestToUppercaseHex(md, mdLen, outPkHashHex);
        }
    }
    FreeCertContext(cert);
    return ret;
}

void FreeCertContext(X509 *x509cert)
{
    if (!x509cert) {
        return;
    }
    X509_free(x509cert);
}
 