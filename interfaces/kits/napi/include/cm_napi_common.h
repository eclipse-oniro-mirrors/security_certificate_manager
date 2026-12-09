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

#ifndef CM_NAPI_COMMON_H
#define CM_NAPI_COMMON_H

#include <string>

#include "napi/native_api.h"
#include "napi/native_node_api.h"

#include "securec.h"

#include "cm_mem.h"
#include "cm_metrics.h"
#include "cm_type.h"

#ifndef CM_HIDDEN_INLINE
#define CM_HIDDEN_INLINE __attribute__((visibility("hidden"))) inline
#endif

namespace CMNapi {
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_URI = "uri";
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_TYPE = "type";
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_CREDENTIAL_ALIAS = "alias";
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_KEY_URI = "keyUri";
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_KEY_NUM = "keyNum";
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_CERT_NUM = "certNum";
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_CREDENTIAL_DATA = "credData";
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_CREDENTIAL_DATA_NEW = "credentialData";

CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_CERTALIAS = "certAlias";
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_ISSUERNAME = "issuerName";
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_SUBJECTNAME = "subjectName";
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_SERIAL = "serial";
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_BEFORE = "notBefore";
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_AFTER = "notAfter";
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_FINGERSHA1 = "fingerprintSha1";
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_FINGERSHA256 = "fingerprintSha256";
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_CERT_DATA = "cert";
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_STATUS = "status";
CM_HIDDEN_INLINE const std::string CM_CERT_PROPERTY_STATE = "state";

CM_HIDDEN_INLINE const std::string BUSINESS_ERROR_PROPERTY_CODE = "code";
CM_HIDDEN_INLINE const std::string BUSINESS_ERROR_PROPERTY_MESSAGE = "message";

CM_HIDDEN_INLINE const std::string CM_RESULT_PRPPERTY_CERTLIST = "certList";
CM_HIDDEN_INLINE const std::string CM_RESULT_PRPPERTY_CERTINFO = "certInfo";
CM_HIDDEN_INLINE const std::string CM_RESULT_PRPPERTY_CREDENTIAL_LIST = "credentialList";
CM_HIDDEN_INLINE const std::string CM_RESULT_PRPPERTY_CREDENTIAL = "credential";
CM_HIDDEN_INLINE const std::string CM_RESULT_PROPERTY_CREDENTIAL_DETAIL_LIST = "credentialDetailList";

CM_HIDDEN_INLINE const std::string CM_CERT_SCOPE_STR = "certScope";
CM_HIDDEN_INLINE const std::string CM_CERT_TYPE_STR = "certType";
CM_HIDDEN_INLINE const std::string CM_CERT_ALG_STR = "certAlg";

CM_HIDDEN_INLINE const std::string CM_CERT_PURPOSE = "certPurpose";

CM_HIDDEN_INLINE const std::string GENERIC_MSG = "There is an internal error. Possible causes: "
    "1.IPC communication failed. 2.Memory operation error.";

static const int32_t RESULT_NUMBER = 2;
static const uint32_t APPLICATION_CERTIFICATE_STORE = 0;
static const uint32_t APPLICATION_PRIVATE_CERTIFICATE_STORE = 3;
static const uint32_t APPLICATION_SYSTEM_CERTIFICATE_STORE = 4;

napi_value ParseUint32(napi_env env, napi_value object, uint32_t &store);
napi_value ParseBoolean(napi_env env, napi_value object, bool &status);
napi_value ParseCertAlias(napi_env env, napi_value napiObj, CmBlob *&certAlias);
napi_value ParseString(napi_env env, napi_value object, CmBlob *&stringBlob);
napi_value ParsePasswd(napi_env env, napi_value object, CmBlob *&stringBlob);
napi_value GetUint8Array(napi_env env, napi_value object, CmBlob &arrayBlob);
napi_value ParseStringOrEmpty(napi_env env, napi_value object, CmBlob *&stringBlob);

napi_ref GetCallback(napi_env env, napi_value object);
int32_t GetCallback(napi_env env, napi_value object, napi_ref &callback);

napi_value GenerateCertAbstractArray(
    napi_env env, const struct CertAbstract *certAbstract, const uint32_t certCount);

napi_value GenerateCredentialAbstractArray(napi_env env,
    const struct CredentialAbstract *credentialAbstract, const uint32_t credentialCount);

napi_value GenerateCredentialArray(napi_env env,
    const struct Credential *credentialList, const uint32_t credentialCount);

napi_value GenerateCertInfo(napi_env env, const struct CertInfo *certInfo);
napi_value GenerateAppCertInfo(napi_env env, const struct Credential *credential);
void ThrowError(napi_env env, int32_t errorCode, std::string errMsg,
    OHOS::Security::CertManager::CmMetricsReport *metricsReport = nullptr);
// ukey
void GenerateUkeyCertList(struct CredentialDetailList *certificateList);
napi_value GenerateBusinessError(napi_env env, int32_t errorCode,
    OHOS::Security::CertManager::CmMetricsReport *metricsReport = nullptr);

void DeleteNapiContext(napi_env env, napi_async_work &asyncWork, napi_ref &callback);

void GeneratePromise(napi_env env, napi_deferred deferred, int32_t resultCode,
    napi_value *result, int32_t arrLength);
void GenerateCallback(napi_env env, napi_ref callback, napi_value *result, int32_t arrLength, int32_t ret);
void GenerateNapiPromise(napi_env env, napi_ref callback, napi_deferred *deferred, napi_value *promise);
napi_value GenerateUkeyCertInfo(napi_env env, const struct Credential *credential);
bool CheckUkeyParamsType(napi_env env, napi_value* argv, size_t argc);

void DeferredResolveUndefined(napi_env env, napi_deferred deferred);

bool IsValidCertType(const uint32_t certType);
bool IsValidCertScope(const uint32_t scope);
bool IsValidCertAlg(const uint32_t certAlg);

inline napi_value GetNull(napi_env env)
{
    napi_value result = nullptr;
    NAPI_CALL(env, napi_get_null(env, &result));
    return result;
}

inline napi_value GetInt32(napi_env env, int32_t value)
{
    napi_value result = nullptr;
    NAPI_CALL(env, napi_create_int32(env, value, &result));
    return result;
}

void FreeCmBlob(CmBlob *&blob);

void FreeCmContext(CmContext *&context);

inline void FreeCertAbstract(CertAbstract *&certAbstract)
{
    if (certAbstract == nullptr) {
        return;
    }

    certAbstract->status = false;

    CmFree(certAbstract);
    certAbstract = nullptr;
}

inline void FreeCredentialAbstract(CredentialAbstract *&credentialAbstract)
{
    if (credentialAbstract == nullptr) {
        return;
    }

    CmFree(credentialAbstract);
    credentialAbstract = nullptr;
}

void FreeCertList(CertList *&certList);
void FreeCredentialList(CredentialList *&credentialList);
void FreeCertInfo(CertInfo *&certInfo);
void FreeCredential(Credential *&credential);

enum ErrorCode {
    SUCCESS = 0,
    HAS_NO_PERMISSION = 201,
    NOT_SYSTEM_APP = 202,
    PARAM_ERROR = 401,
    CAPABILITY_NOT_SUPPORTED = 801,
    INNER_FAILURE = 17500001,
    NOT_FOUND = 17500002,
    INVALID_CERT_FORMAT = 17500003,
    MAX_CERT_COUNT_REACHED = 17500004,
    NO_AUTHORIZATION = 17500005,
    DEVICE_ENTER_ADVSECMODE = 17500007,
    PASSWORD_IS_ERROR = 17500008,
    STORE_PATH_NOT_SUPPORTED = 17500009,
    ACCESS_UKEY_SERVICE_FAILED = 17500010,
    PARAMETER_VALIDATION_FAILED = 17500011,
};

enum CmJSKeyDigest {
    CM_JS_DIGEST_NONE = 0,
    CM_JS_DIGEST_MD5 = 1,
    CM_JS_DIGEST_SHA1 = 2,
    CM_JS_DIGEST_SHA224 = 3,
    CM_JS_DIGEST_SHA256 = 4,
    CM_JS_DIGEST_SHA384 = 5,
    CM_JS_DIGEST_SHA512 = 6,
    CM_JS_DIGEST_SM3 = 7,
};

enum CmJSKeyPadding {
    CM_JS_PADDING_NONE = 0,
    CM_JS_PADDING_PSS = 1,
    CM_JS_PADDING_PKCS1_V1_5 = 2,
};

enum CmCertAlg {
    CM_ALG_INTERNATIONAL = 1,
    CM_ALG_SM = 2,
};

struct CertInfoValue {
    napi_value uri;
    napi_value certAlias;
    napi_value status;
    napi_value issuerName;
    napi_value subjectName;
    napi_value serial;
    napi_value notBefore;
    napi_value notAfter;
    napi_value fingerprintSha256;
    napi_value certInfoBlob;
};

enum CertificatePurpose {
    PURPOSE_DEFAULT = 0, //default purpose, sign cert
    PURPOSE_ALL = 1, // all user cert
    PURPOSE_SIGN = 2, // sign cert
    PURPOSE_ENCRYPT = 3, // encrypt cert
};
}  // namespace CertManagerNapi

#endif
