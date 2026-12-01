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

#include "cm_cert_status_event.h"
#include "cm_ipc_service.h"

#include "cm_log.h"
#include "cm_mem.h"
#include "cm_ipc_service_cert_pack.h"
#include "cm_type_free.h"

#include "cm_param.h"
#include "cm_pfx.h"
#include "cm_report_wrapper.h"
#include "cm_response.h"
#include "cm_root_ca_store_rdb.h"
#include "cm_security_guard_info.h"
#include "cm_type.h"
#include "cm_ipc_service_serialization.h"
#include "cert_manager_service_ipc_interface_code.h"
#include "cert_manager_ukey_operation.h"
#include "cm_revocation_cache.h"

#include "cert_manager.h"
#include "cert_manager_check.h"
#include "cert_manager_key_operation.h"
#include "cert_manager_permission_check.h"
#include "cert_manager_query.h"
#include "cert_manager_revocation_cache.h"
#include "cert_manager_service.h"
#include "cert_manager_status.h"
#include "cert_manager_uri.h"
#include "cert_manager_updateflag.h"
#include "cert_manager_storage.h"
#include "cert_manager_file_operator.h"

#define MAX_LEN_CERTIFICATE     8196
#define LIST_UKEY    1
#define SINGLE_UKEY  2

static int32_t GetInputParams(const struct CmBlob *paramSetBlob, struct CmParamSet **paramSet,
    struct CmContext *cmContext, struct CmParamOut *params, uint32_t paramsCount)
{
    int32_t ret = CmGetProcessInfoForIPC(cmContext);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("get ipc info failed, ret = %d", ret);
        return ret;
    }

    /* The paramSet blob pointer needs to be refreshed across processes. */
    ret = CmGetParamSet((struct CmParamSet *)paramSetBlob->data, paramSetBlob->size, paramSet);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("get paramSet failed, ret = %d", ret);
        return ret;
    }

    ret = CmParamSetToParams(*paramSet, params, paramsCount);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("get params from paramSet failed, ret = %d", ret);
    }

    return ret;
}

static inline void CleanAppCert(struct CmBlob *appCertPwd, struct CmBlob *appCertPrivKey)
{
    (void)memset_s(appCertPwd->data, appCertPwd->size, 0, appCertPwd->size);
    (void)memset_s(appCertPrivKey->data, appCertPrivKey->size, 0, appCertPrivKey->size);
}

static int32_t GetOptionalCertAlg(const struct CmParamSet *paramSet, uint32_t *certAlg)
{
    *certAlg = CM_CERT_ALG_ALL; /* default ALL for backward compatibility */
    struct CmParam *algParam = NULL;
    if (CmGetParam(paramSet, CM_TAG_PARAM1_UINT32, &algParam) != CM_SUCCESS || algParam == NULL) {
        return CM_SUCCESS;
    }
        if (algParam->uint32Param >= CM_CERT_ALG_BUTT) {
        CM_LOG_E("invalid certAlg: %u", algParam->uint32Param);
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    *certAlg = algParam->uint32Param;
    return CM_SUCCESS;
}

void CmIpcServiceGetCertificateList(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    int32_t ret;
    uint32_t store;
    uint32_t certAlg = CM_CERT_ALG_ALL; /* optional, default ALL for backward compatibility */
    struct CmContext cmContext = {0};
    struct CmMutableBlob certFileList = { 0, NULL };
    struct CmCertStoreInfo certStoreInfo = {0};
    struct CmParamSet *paramSet = NULL;
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = &store },
    };

    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("GetCaCertList get input params failed, ret = %d", ret);
            break;
        }

        ret = GetOptionalCertAlg(paramSet, &certAlg);
        if (ret != CM_SUCCESS) {
            break;
        }

        ret = CmServiceGetSystemCertListCheck(store);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmIpcServiceGetSystemCertCheck fail, ret = %d", ret);
            break;
        }

        const struct UserCAProperty prop = { INIT_INVALID_VALUE, CM_ALL_USER };
        ret = CmServiceGetCertList(&cmContext, &prop, store, &certFileList);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get cert list failed, ret = %d", ret);
            break;
        }

        ret = CmServiceGetSystemTrustedCertListPack(&cmContext, (enum CmCertAlgorithm)certAlg,
            &certFileList, &certStoreInfo, outData);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("system trusted cert list pack fail, ret = %d", ret);
            break;
        }

        CmSendResponse(context, ret, outData);
    } while (0);
    CmReport(__func__, &cmContext, NULL, ret);

    if (ret != CM_SUCCESS) {
        CmSendResponse(context, ret, NULL);
    }

    if (certFileList.data != NULL) {
        CmFreeCertFiles((struct CertFileInfo *)certFileList.data, certFileList.size);
    }
    CmFreeParamSet(&paramSet);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceGetCertificateInfo(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    int32_t ret;
    uint32_t status = 0;
    uint32_t store;
    struct CmContext cmContext = {0};
    struct CmBlob certificateData = { 0, NULL };
    struct CmBlob certUri = { 0, NULL };
    struct CmParamSet *paramSet = NULL;
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_BUFFER, .blob = &certUri},
        { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = &store},
    };

    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("GetUserCertInfo get input params failed, ret = %d", ret);
            break;
        }

        ret = CmServiceGetSystemCertCheck(store, &certUri);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmServiceGetSystemCertCheck failed, ret = %d", ret);
            break;
        }

        ret = CmServiceGetCertInfo(&cmContext, &certUri, store, &certificateData, &status);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get cert info failed, ret = %d", ret);
            break;
        }

        ret = CmServiceGetCertInfoPack(store, &certificateData, status, &certUri, outData);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("cert info data pack failed, ret = %d", ret);
            break;
        }

        CmSendResponse(context, ret, outData);
    } while (0);
    CmReport(__func__, &cmContext, &certUri, ret);

    if (ret != CM_SUCCESS) {
        CmSendResponse(context, ret, NULL);
    }
    CM_FREE_BLOB(certificateData);
    CmFreeParamSet(&paramSet);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceSetCertStatus(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    int32_t ret;
    uint32_t store = CM_SYSTEM_TRUSTED_STORE;
    uint32_t status = INIT_INVALID_VALUE;
    struct CmContext cmContext = {0};
    struct CmBlob certUri = { 0, NULL };
    /* pk hash of the committed certificate, fetched after the commit and
     * handed to the status event */
    char certPkHash[CM_ROOT_CA_PK_HASH_HEX_LEN + 1] = { 0 };
    struct CmParamSet *paramSet = NULL;
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_BUFFER, .blob = &certUri},
        { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = &store},
        { .tag = CM_TAG_PARAM1_UINT32, .uint32Param = &status},
    };

    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("SetUserCertStatus get input params failed, ret = %d", ret);
            break;
        }

        ret = CmServiceSetCertStatusCheck(store, &certUri, status);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmServiceSetCertStatusCheck check failed, ret = %d", ret);
            break;
        }

        ret = CmSetSystemCertStatus(&cmContext, &certUri, status);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmSetSystemCertStatus failed, ret = %d", ret);
            break;
        }

        /* the status change is committed; notify subscribers best-effort:
         * the pk hash is fetched from the committed certificate and a
         * failed fetch or broadcast must not fail the already committed
         * status update (the event is skipped instead) */
        if (CmGetSystemCertPkHash(&cmContext, &certUri, certPkHash, sizeof(certPkHash)) != CM_SUCCESS) {
            CM_LOG_E("get committed cert pk hash failed, skip the status event");
        } else {
            (void)CmPublishSystemCaStatusEvent(certPkHash, status);
        }
    } while (0);
    CmReport(__func__, &cmContext, &certUri, ret);

    CmSendResponse(context, ret, NULL);
    CmReportSGSetCertStatus(&certUri, store, status, ret);
    CmFreeParamSet(&paramSet);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceInstallAppCert(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    uint32_t store = CM_CREDENTIAL_STORE;
    uint32_t userId = 0;
    struct CmBlob appCert = { 0, NULL };
    struct CmBlob appCertPwd = { 0, NULL };
    struct CmBlob certAlias = { 0, NULL };
    enum CmAuthStorageLevel level;
    enum CredFormat credFormat;
    enum AliasTransFormat aliasFormat;
    struct CmBlob appCertPrivKey = { 0, NULL };
    struct CmParamOut params[] = { { .tag = CM_TAG_PARAM0_BUFFER, .blob = &appCert },
        { .tag = CM_TAG_PARAM1_BUFFER, .blob = &appCertPwd }, { .tag = CM_TAG_PARAM2_BUFFER, .blob = &certAlias },
        { .tag = CM_TAG_PARAM3_BUFFER, .blob = &appCertPrivKey },
        { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = &store },
        { .tag = CM_TAG_PARAM1_UINT32, .uint32Param = &userId },
        { .tag = CM_TAG_PARAM2_UINT32, .uint32Param = &level },
        { .tag = CM_TAG_PARAM3_UINT32, .uint32Param = &credFormat },
        { .tag = CM_TAG_PARAM4_UINT32, .uint32Param = &aliasFormat } };

    int32_t ret;
    struct CmContext cmContext = { 0 };
    struct CmContext oriContext = { 0 };
    struct CmParamSet *paramSet = NULL;
    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("install app cert get input params failed, ret = %d", ret);
            break;
        }
        oriContext.userId = cmContext.userId;
        oriContext.uid = cmContext.uid;

        struct CmAppCertParam certParam = { &appCert, &appCertPwd, &certAlias, store, userId, level,
            credFormat, &appCertPrivKey, aliasFormat };
        ret = CmServicInstallAppCert(&cmContext, &certParam, outData);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("service install app cert failed, ret = %d", ret);
            break;
        }
    } while (0);

    struct CmBlob tempBlob = { 0, NULL };
    CmReport(__func__, &oriContext, &tempBlob, ret);

    CmSendResponse(context, ret, outData);
    CmReportSGInstallAppCert(&certAlias, store, ret);
    CleanAppCert(&appCertPwd, &appCertPrivKey);
    CmFreeParamSet(&paramSet);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceUninstallAppCert(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    int32_t ret;
    (void)outData;
    uint32_t store = CM_CREDENTIAL_STORE;
    struct CmParamSet *paramSet = NULL;
    struct CmBlob keyUri = { 0, NULL };
    struct CmContext cmContext = {0};
    struct CmContext oriContext = {0};

    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_BUFFER, .blob = &keyUri },
        { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = &store },
    };

    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("UninstallAppCert get input params failed, ret = %d", ret);
            break;
        }
        oriContext.userId = cmContext.userId;
        oriContext.uid = cmContext.uid;

        ret = CmServiceUninstallAppCertCheck(&cmContext, store, &keyUri);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("UninstallAppCert CmServiceGetSystemCertCheck failed, ret = %d", ret);
            break;
        }

        ret = CmServiceRemoveAppCert(&cmContext, &keyUri, store);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmServiceRemoveAppCert fail, ret = %d", ret);
        }
    } while (0);

    (void)CmReportBehavior(__func__, &oriContext, &keyUri, ret);
    CmSendResponse(context, ret, NULL);
    CmReportSGUninstallAppCert(&keyUri, store, false, ret);
    CmFreeParamSet(&paramSet);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceUninstallAllAppCert(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    (void)outData;
    (void)paramSetBlob;
    int32_t ret = CM_SUCCESS;
    struct CmContext cmContext = {0};

    do {
        ret = CmGetProcessInfoForIPC(&cmContext);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmGetProcessInfoForIPC fail, ret = %d", ret);
            break;
        }

        ret = CmServiceRemoveAllAppCert(&cmContext);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmServiceRemoveAllAppCert fail, ret = %d", ret);
            break;
        }
    } while (0);

    CmReport(__func__, &cmContext, NULL, ret);
    CmSendResponse(context, ret, NULL);
    CmReportSGUninstallAppCert(NULL, INIT_INVALID_VALUE, true, ret);

    CM_LOG_I("leave: ret = %d", ret);
}

static int32_t GetAppCertInfo(const struct CmBlob *keyUri, struct CmBlob *certType,
    struct CmBlob *certUri, struct CmBlob *cerAlias)
{
    int32_t ret;
    struct CMUri uri;
    (void)memset_s(&uri, sizeof(struct CMUri), 0, sizeof(struct CMUri));

    do {
        ret = CertManagerUriDecode(&uri, (char *)keyUri->data);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CertManagerUriDecode failed");
            break;
        }
        if ((uri.type >= TYPE_COUNT) || (uri.object == NULL)) {
            CM_LOG_E("uri's type[%u] or object is invalid after decode", uri.type);
            ret = CMR_ERROR_INVALID_ARGUMENT_URI;
            break;
        }

        if (memcpy_s(certType->data, certType->size, g_types[uri.type], strlen(g_types[uri.type]) + 1) != EOK) {
            CM_LOG_E("Failed to copy certType->data");
            ret = CMR_ERROR_MEM_OPERATION_COPY;
            break;
        }
        certType->size = strlen(g_types[uri.type]) + 1;

        if (memcpy_s(certUri->data, certUri->size, keyUri->data, keyUri->size) != EOK) {
            CM_LOG_E("Failed to copy certUri->data");
            ret = CMR_ERROR_MEM_OPERATION_COPY;
            break;
        }
        certUri->size = keyUri->size;

        ret = CmGetDisplayNameByURI(keyUri, uri.object, cerAlias);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Failed to CMGetDisplayNameByURI");
            break;
        }
    } while (0);

    CertManagerFreeUri(&uri);
    return ret;
}

static int32_t CmCertListGetAppCertInfo(const struct CmBlob *filePath, struct CmBlob *certType,
    struct CmBlob *certUri,  struct CmBlob *certAlias)
{
    char uriBuf[MAX_LEN_URI] = {0};
    struct CmBlob keyUri = { sizeof(uriBuf), (uint8_t *)uriBuf };

    int32_t ret = CmGetUri((char *)filePath->data, &keyUri);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Get uri failed");
        return ret;
    }

    ret = GetAppCertInfo(&keyUri, certType, certUri, certAlias);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("GetAppCertInfo failed");
        return ret;
    }

    return ret;
}

static int32_t CmServiceGetAppCertListPack(struct CmBlob *credentialList, const struct CmBlob *credFilePaths,
    const uint32_t fileCount)
{
    /* buff struct: cert count + (cert type +  cert uri +  cert alias) * fileCount */
    uint32_t buffSize = sizeof(uint32_t) + (sizeof(uint32_t) + MAX_LEN_SUBJECT_NAME + sizeof(uint32_t) +
        MAX_LEN_URI + sizeof(uint32_t) + MAX_LEN_CERT_ALIAS) * fileCount;
    credentialList->data = (uint8_t *)CmMalloc(buffSize);
    if (credentialList->data == NULL) {
        return CMR_ERROR_MALLOC_FAIL;
    }
    credentialList->size = buffSize;
    (void)memset_s(credentialList->data, buffSize, 0, buffSize);

    uint32_t offset = 0;
    int32_t ret = CopyUint32ToBuffer(fileCount, credentialList, &offset);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Copy certificate count failed");
        return ret;
    }

    for (uint32_t i = 0; i < fileCount; i++) {
        uint8_t typeBuf[MAX_LEN_SUBJECT_NAME] = {0};
        struct CmBlob certType = { sizeof(typeBuf), typeBuf };
        uint8_t certUriBuf[MAX_LEN_URI] = {0};
        struct CmBlob certUri = { sizeof(certUriBuf), certUriBuf };
        uint8_t aliasBuf[MAX_LEN_CERT_ALIAS] = {0};
        struct CmBlob certAlias = { sizeof(aliasBuf), aliasBuf };

        ret = CmCertListGetAppCertInfo(&credFilePaths[i], &certType, &certUri, &certAlias);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmCertListGetAppCertInfo failed");
            return ret;
        }

        ret = CopyBlobToBuffer(&certType, credentialList, &offset);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Copy certType failed");
            return ret;
        }

        ret = CopyBlobToBuffer(&certUri, credentialList, &offset);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Copy certUri failed");
            return ret;
        }

        ret = CopyBlobToBuffer(&certAlias, credentialList, &offset);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Copy certAlies failed");
            return ret;
        }
    }

    credentialList->size = offset;
    return ret;
}

static int32_t CmServiceCheckAppPermissionPack(struct CmBlob *permissionInfo, uint32_t *hasPermission,
    const struct CmBlob *huksAlias)
{
    uint32_t offset = 0;
    int32_t ret = CopyUint32ToBuffer(*hasPermission, permissionInfo, &offset);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Copy hasPermission failed");
        return ret;
    }
    ret = CopyBlobToBuffer(huksAlias, permissionInfo, &offset);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Copy huksAlias failed");
        return ret;
    }
    return ret;
}

void CmIpcServiceGetAppCertList(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    int32_t ret;
    (void)outData;
    uint32_t store;
    uint32_t fileCount = 0;
    struct CmContext cmContext = {0};
    struct CmBlob credentialList = { 0, NULL };
    struct CmBlob credFilePaths[MAX_COUNT_CERTIFICATE];
    uint32_t len = MAX_COUNT_CERTIFICATE * sizeof(struct CmBlob);
    (void)memset_s(credFilePaths, len, 0, len);

    struct CmParamSet *paramSet = NULL;
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = &store },
    };

    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmIpcServiceGetAppCertList get input params failed, ret = %d", ret);
            break;
        }

        ret = CmServiceGetAppCertListCheck(&cmContext, store);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmServiceGetAppCertListCheck fail, ret = %d", ret);
            break;
        }

        // Get the certificate file path
        ret = CmServiceGetAppCertList(&cmContext, store, credFilePaths, MAX_COUNT_CERTIFICATE, &fileCount);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Get App cert list fail, ret = %d", ret);
            break;
        }

        // Get certificate file details based on the path
        ret = CmServiceGetAppCertListPack(&credentialList, credFilePaths, fileCount);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmServiceGetAppCertListPack pack fail, ret = %d", ret);
        }
    } while (0);

    CmReport(__func__, &cmContext, NULL, ret);
    CmSendResponse(context, ret, &credentialList);
    CmFreeParamSet(&paramSet);
    CmFreeFileNames(credFilePaths, fileCount);
    CM_FREE_BLOB(credentialList);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceGetAppCertListByUid(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    int32_t ret;
    (void)outData;
    uint32_t store;
    uint32_t appUid;
    uint32_t fileCount = 0;
    struct CmContext cmContext = {0};
    struct CmBlob certificateList = { 0, NULL };
    struct CmBlob filePaths[MAX_COUNT_CERTIFICATE];
    uint32_t len = MAX_COUNT_CERTIFICATE * sizeof(struct CmBlob);
    (void)memset_s(filePaths, len, 0, len);
    struct CmParamSet *paramSet = NULL;
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = &store },
        { .tag = CM_TAG_PARAM1_UINT32, .uint32Param = &appUid },
    };

    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmIpcServiceGetAppCertList get input params failed, ret = %d", ret);
            break;
        }
        cmContext.uid = appUid; // set appUid
        ret = CmServiceGetAppCertListCheck(&cmContext, store);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmServiceGetAppCertListCheck fail, ret = %d", ret);
            break;
        }

        ret = CmServiceGetAppCertListByUid(&cmContext, store, filePaths, MAX_COUNT_CERTIFICATE, &fileCount);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Get App cert list fail, ret = %d", ret);
            break;
        }

        ret = CmServiceGetAppCertListPack(&certificateList, filePaths, fileCount);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmServiceGetAppCertListPack pack fail, ret = %d", ret);
        }
    } while (0);

    CmReport(__func__, &cmContext, NULL, ret);
    CmSendResponse(context, ret, &certificateList);
    CmFreeParamSet(&paramSet);
    CmFreeFileNames(filePaths, fileCount);
    CM_FREE_BLOB(certificateList);

    CM_LOG_I("leave: ret = %d", ret);
}

static int32_t CmIpcServiceGetUkeyCertListCommon(uint32_t code, const struct CmBlob *paramSetBlob,
    const struct CmContext *context, uint32_t mode)
{
    int32_t ret;
    struct CmContext cmContext = {0};
    uint32_t certPurpose;
    struct CmBlob ukeyParam = { 0, NULL };
    struct CredentialDetailList credentialDetailList = { 0, NULL };
    struct CmParamSet *paramSet = NULL;
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_BUFFER, .blob = &ukeyParam },
        { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = &certPurpose },
    };
    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get input params failed, ret = %d", ret);
            break;
        }
        if (!CmHasCommonPermission()) {
            CM_LOG_E("caller no permission");
            ret = CMR_ERROR_PERMISSION_DENIED;
            break;
        }

        if (mode == LIST_UKEY) {
            ret = CmServiceGetUkeyCertList(&ukeyParam, certPurpose, &credentialDetailList);
        } else {
            ret = CmServiceGetUkeyCert(&ukeyParam, certPurpose, &credentialDetailList);
        }
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get ukey cert fail, ret = %d", ret);
            break;
        }
    } while (0);
    void *data = &credentialDetailList;
    CmReport(__func__, &cmContext, NULL, ret);
    CmSendResponseParcel(code, context, ret, data);
    CmFreeUkeyCertList(&credentialDetailList);
    CmFreeParamSet(&paramSet);
    CM_LOG_I("leave: ret = %d", ret);
    return ret;
}

void CmIpcServiceGetUkeyCertList(uint32_t code, const struct CmBlob *paramSetBlob, const struct CmContext *context)
{
    int32_t ret = CmIpcServiceGetUkeyCertListCommon(code, paramSetBlob, context, LIST_UKEY);
    CM_LOG_I("leave CmIpcServiceGetUkeyCertList: ret = %d", ret);
}

void CmIpcServiceGetUkeyCert(uint32_t code, const struct CmBlob *paramSetBlob, const struct CmContext *context)
{
    int32_t ret = CmIpcServiceGetUkeyCertListCommon(code, paramSetBlob, context, SINGLE_UKEY);
    CM_LOG_I("leave CmIpcServiceGetUkeyCert: ret = %d", ret);
}

void CmIpcServiceGetCallingAppCertList(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    int32_t ret;
    (void)outData;
    uint32_t store;
    uint32_t fileCount = 0;
    struct CmContext cmContext = {0};
    struct CmBlob certificateList = { 0, NULL };
    struct CmBlob filePaths[MAX_COUNT_CERTIFICATE];
    uint32_t len = MAX_COUNT_CERTIFICATE * sizeof(struct CmBlob);
    (void)memset_s(filePaths, len, 0, len);
    struct CmParamSet *paramSets = NULL;
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = &store },
    };

    do {
        ret = GetInputParams(paramSetBlob, &paramSets, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmIpcServiceGetCallingAppCertList get input params failed, ret = %d", ret);
            break;
        }

        ret = CmServiceGetCallingAppCertListCheck(&cmContext, store);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmServiceGetCallingAppCertListCheck fail, ret = %d", ret);
            break;
        }

        ret = CmServiceGetCallingAppCertList(&cmContext, store, filePaths, MAX_COUNT_CERTIFICATE, &fileCount);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Get calling App cert list fail, ret = %d", ret);
            break;
        }

        ret = CmServiceGetAppCertListPack(&certificateList, filePaths, fileCount);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmServiceGetAppCertListPack pack fail, ret = %d", ret);
        }
    } while (0);

    CmReport(__func__, &cmContext, NULL, ret);
    CmSendResponse(context, ret, &certificateList);
    CmFreeParamSet(&paramSets);
    CmFreeFileNames(filePaths, fileCount);
    CM_FREE_BLOB(certificateList);

    CM_LOG_I("leave: ret = %d", ret);
}

static int32_t CopyCertificateInfoToBuffer(const struct CmBlob *certBlob,
    const struct CmBlob *certificateInfo, uint32_t *offset)
{
    if (certBlob->size < (sizeof(struct AppCert) - MAX_LEN_CERTIFICATE_CHAIN)) {
        CM_LOG_E("certInfo size[%u] invalid", certBlob->size);
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    struct AppCert *appCert = (struct AppCert *)certBlob->data;
    if ((certBlob->size - (sizeof(struct AppCert) - MAX_LEN_CERTIFICATE_CHAIN)) < appCert->certSize) {
        CM_LOG_E("certInfo data size[%u] invalid, certSize[%u]", certBlob->size, appCert->certSize);
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    int32_t ret = CopyUint32ToBuffer(appCert->certCount, certificateInfo, offset);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("copy appcert->certCount failed");
        return ret;
    }

    ret = CopyUint32ToBuffer(appCert->keyCount, certificateInfo, offset);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("get appcert->keyCount failed");
        return ret;
    }

    struct CmBlob appCertBlob = { appCert->certSize, appCert->appCertdata };
    ret = CopyBlobToBuffer(&appCertBlob, certificateInfo, offset);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Copy appCertBlob failed");
    }

    return ret;
}

static int32_t CopyCertSize(const struct CmBlob *certBlob, const struct CmBlob *certificateInfo,
    uint32_t *offset)
{
    uint32_t certCount = (((certBlob->size > 0) && (certBlob->data != NULL)) ? 1 : 0);

    int32_t ret = CopyUint32ToBuffer(certCount, certificateInfo, offset);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("copy certificateList->size failed");
        return ret;
    }
    if (certCount == 0) {
        CM_LOG_E("app cert not exist");
        return CMR_ERROR_NOT_EXIST;
    }
    return ret;
}

static int32_t CmAppCertificateInfoPack(struct CmBlob *certificateInfo,
    const struct CmBlob *certBlob, const struct CmBlob *keyUri)
{
    /* buff struct: certCount + certType + certAlias + certUri + certNum + keyNum + credData */
    uint32_t buffSize = sizeof(uint32_t) + sizeof(uint32_t) + MAX_LEN_SUBJECT_NAME +
        sizeof(uint32_t) + MAX_LEN_CERT_ALIAS + sizeof(uint32_t) + MAX_LEN_URI +
        sizeof(uint32_t) + sizeof(uint32_t) + sizeof(uint32_t) + MAX_LEN_CERTIFICATE_CHAIN;
    certificateInfo->data = (uint8_t *)CmMalloc(buffSize);
    if (certificateInfo->data == NULL) {
        return CMR_ERROR_MALLOC_FAIL;
    }
    certificateInfo->size = buffSize;
    (void)memset_s(certificateInfo->data, buffSize, 0, buffSize);

    uint32_t offset = 0;
    if (CopyCertSize(certBlob, certificateInfo, &offset) != CM_SUCCESS) {
        return CMR_ERROR_NOT_EXIST;
    }

    uint8_t typeBuf[MAX_LEN_SUBJECT_NAME] = {0};
    uint8_t certUriBuf[MAX_LEN_URI] = {0};
    uint8_t aliasBuf[MAX_LEN_CERT_ALIAS] = {0};
    struct CmBlob certType = { sizeof(typeBuf), typeBuf };
    struct CmBlob certUri = { sizeof(certUriBuf), certUriBuf };
    struct CmBlob cerAlias = { sizeof(aliasBuf), aliasBuf };
    int32_t ret = GetAppCertInfo(keyUri, &certType, &certUri, &cerAlias);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("GetAppCertInfo failed");
        return ret;
    }

    if (CopyBlobToBuffer(&certType, certificateInfo, &offset) != CM_SUCCESS) {
        CM_LOG_E("Copy certType failed");
        return CMR_ERROR;
    }

    if (CopyBlobToBuffer(&certUri, certificateInfo, &offset) != CM_SUCCESS) {
        CM_LOG_E("Copy certUri failed");
        return CMR_ERROR;
    }

    if (CopyBlobToBuffer(&cerAlias, certificateInfo, &offset) != CM_SUCCESS) {
        CM_LOG_E("Copy cerAlias failed");
        return CMR_ERROR;
    }

    ret = CopyCertificateInfoToBuffer(certBlob, certificateInfo, &offset);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Copy CertificateInfo failed");
        return ret;
    }

    certificateInfo->size = offset;
    return ret;
}

void CmIpcServiceGetAppCert(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    int32_t ret;
    (void)outData;
    uint32_t store;
    struct CmBlob keyUri = { 0, NULL };
    struct CmBlob certificateInfo = { 0, NULL };
    struct CmBlob certBlob = { 0, NULL };
    struct CmContext cmContext = {0};
    struct CmContext oriContext = {0};
    struct CmParamSet *paramSet = NULL;
    struct CmParamOut params[] = {
        {
            .tag = CM_TAG_PARAM0_BUFFER,
            .blob = &keyUri
        },
        {
            .tag = CM_TAG_PARAM0_UINT32,
            .uint32Param = &store
        },
    };
    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmIpcServiceGetAppCert get input params failed, ret = %d", ret);
            break;
        }
        oriContext.userId = cmContext.userId;
        oriContext.uid = cmContext.uid;

        ret = CmServiceGetAppCertCheck(&cmContext, store, &keyUri);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("GCmServiceGetAppCertCheck fail, ret = %d", ret);
            break;
        }

        ret = CmServiceGetAppCert(&cmContext, store, &keyUri, &certBlob);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Get App cert list fail, ret = %d", ret);
            break;
        }

        ret = CmAppCertificateInfoPack(&certificateInfo, &certBlob, &keyUri);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmAppCertificateInfoPack fail, ret = %d", ret);
        }
    } while (0);

    CmReport(__func__, &oriContext, &keyUri, ret);
    CmSendResponse(context, ret, &certificateInfo);
    CmFreeParamSet(&paramSet);
    CM_FREE_BLOB(certBlob);
    CM_FREE_BLOB(certificateInfo);

    CM_LOG_I("leave: ret = %d", ret);
}

static int32_t GetAuthedList(const struct CmContext *context, const struct CmBlob *keyUri, struct CmBlob *outData)
{
    if (outData->size < sizeof(uint32_t)) { /* appUidCount size */
        CM_LOG_E("invalid outData size[%u]", outData->size);
        return CMR_ERROR_BUFFER_TOO_SMALL;
    }

    uint32_t count = (outData->size - sizeof(uint32_t)) / sizeof(uint32_t);
    struct CmAppUidList appUidList = { count, NULL };
    if (count != 0) {
        appUidList.appUid = (uint32_t *)(outData->data + sizeof(uint32_t));
    }

    int32_t ret = CmServiceGetAuthorizedAppList(context, keyUri, &appUidList);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("service get authed list failed, ret = %d", ret);
        return ret;
    }

    /* refresh outData:  1.refresh appUidCount; 2.appUidCount is no bigger than count */
    (void)memcpy_s(outData->data, sizeof(uint32_t), &appUidList.appUidCount, sizeof(uint32_t));
    outData->size = sizeof(uint32_t) + sizeof(uint32_t) * appUidList.appUidCount;

    return CM_SUCCESS;
}

void CmIpcServiceGrantAppCertificate(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    struct CmContext cmContext = { 0, 0, {0} };
    struct CmParamSet *paramSet = NULL;
    struct CmBlob keyUri = { 0, NULL };
    uint32_t grantUid = INIT_INVALID_VALUE;
    int32_t ret;
    do {
        struct CmParamOut params[] = {
            { .tag = CM_TAG_PARAM0_BUFFER, .blob = &keyUri },
            { .tag = CM_TAG_PARAM1_UINT32, .uint32Param = &grantUid },
        };
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get input params failed, ret = %d", ret);
            break;
        }

        ret = CmServiceGrantAppCertificate(&cmContext, &keyUri, grantUid, outData);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("service grant app failed, ret = %d", ret);
            break;
        }
    } while (0);

    CmReport(__func__, &cmContext, &keyUri, ret);

    CmSendResponse(context, ret, outData);
    CmReportSGGrantAppCert(&keyUri, grantUid, false, ret);
    CmFreeParamSet(&paramSet);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceGetAuthorizedAppList(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    struct CmContext cmContext = { 0, 0, {0} };
    struct CmParamSet *paramSet = NULL;
    struct CmBlob keyUri = { 0, NULL };

    int32_t ret;
    do {
        struct CmParamOut params[] = {
            { .tag = CM_TAG_PARAM0_BUFFER, .blob = &keyUri },
        };
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get input params failed, ret = %d", ret);
            break;
        }

        ret = GetAuthedList(&cmContext, &keyUri, outData);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get authed app list failed, ret = %d", ret);
            break;
        }
    } while (0);
    CmReport(__func__, &cmContext, &keyUri, ret);
    CmSendResponse(context, ret, outData);
    CmFreeParamSet(&paramSet);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceIsAuthorizedApp(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    (void)outData;
    struct CmContext cmContext = { 0, 0, {0} };
    struct CmParamSet *paramSet = NULL;
    struct CmBlob authUri = { 0, NULL };

    int32_t ret;
    do {
        struct CmParamOut params[] = {
            { .tag = CM_TAG_PARAM0_BUFFER, .blob = &authUri },
        };
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get input params failed, ret = %d", ret);
            break;
        }

        ret = CmServiceIsAuthorizedApp(&cmContext, &authUri);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("service check is authed app failed, ret = %d", ret);
            break;
        }
    } while (0);

    CmReport(__func__, &cmContext, &authUri, ret);
    CmSendResponse(context, ret, NULL);
    CmFreeParamSet(&paramSet);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceRemoveGrantedApp(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    struct CmContext cmContext = { 0, 0, {0} };
    struct CmParamSet *paramSet = NULL;
    (void)outData;
    struct CmBlob keyUri = { 0, NULL };
    uint32_t appUid = INIT_INVALID_VALUE;
    int32_t ret;
    do {
        struct CmParamOut params[] = {
            { .tag = CM_TAG_PARAM0_BUFFER, .blob = &keyUri },
            { .tag = CM_TAG_PARAM1_UINT32, .uint32Param = &appUid },
        };
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get input params failed, ret = %d", ret);
            break;
        }

        ret = CmServiceRemoveGrantedApp(&cmContext, &keyUri, appUid);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("service remove grant app failed, ret = %d", ret);
            break;
        }
    } while (0);
    CmReport(__func__, &cmContext, &keyUri, ret);

    CmSendResponse(context, ret, NULL);
    CmReportSGGrantAppCert(&keyUri, appUid, true, ret);
    CmFreeParamSet(&paramSet);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceInit(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    struct CmContext cmContext = { 0, 0, {0} };
    struct CmParamSet *paramSet = NULL;
    struct CmBlob authUri = { 0, NULL };

    int32_t ret;
    do {
        struct CmBlob specBlob = { 0, NULL };
        struct CmParamOut params[] = {
            { .tag = CM_TAG_PARAM0_BUFFER, .blob = &authUri },
            { .tag = CM_TAG_PARAM1_BUFFER, .blob = &specBlob },
        };
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get input params failed, ret = %d", ret);
            break;
        }

        struct CmSignatureSpec spec = { 0 };
        if (specBlob.size < sizeof(struct CmSignatureSpec)) {
            CM_LOG_E("invalid input spec size");
            ret = CMR_ERROR_INVALID_ARGUMENT_SIGN_SPEC;
            break;
        }
        (void)memcpy_s(&spec, sizeof(struct CmSignatureSpec), specBlob.data, sizeof(struct CmSignatureSpec));

        ret = CmServiceInit(&cmContext, &authUri, &spec, outData);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("service init failed, ret = %d", ret);
            break;
        }
    } while (0);

    CmReport(__func__, &cmContext, &authUri, ret);
    CmSendResponse(context, ret, outData);
    CmFreeParamSet(&paramSet);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceUpdate(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    (void)outData;
    struct CmContext cmContext = { 0, 0, {0} };
    struct CmParamSet *paramSet = NULL;

    int32_t ret;
    do {
        struct CmBlob handleUpdate = { 0, NULL };
        struct CmBlob inDataUpdate = { 0, NULL };
        struct CmParamOut params[] = {
            { .tag = CM_TAG_PARAM0_BUFFER, .blob = &handleUpdate },
            { .tag = CM_TAG_PARAM1_BUFFER, .blob = &inDataUpdate },
        };
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get input params failed, ret = %d", ret);
            break;
        }

        ret = CmServiceUpdate(&cmContext, &handleUpdate, &inDataUpdate);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("service update failed, ret = %d", ret);
            break;
        }
    } while (0);

    CmReport(__func__, &cmContext, NULL, ret);
    CmSendResponse(context, ret, NULL);
    CmFreeParamSet(&paramSet);
    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceFinish(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    struct CmContext cmContext = { 0, 0, {0} };
    struct CmParamSet *paramSet = NULL;

    int32_t ret;
    do {
        struct CmBlob handleFinish = { 0, NULL };
        struct CmBlob inDataFinish = { 0, NULL };
        struct CmParamOut params[] = {
            { .tag = CM_TAG_PARAM0_BUFFER, .blob = &handleFinish },
            { .tag = CM_TAG_PARAM1_BUFFER, .blob = &inDataFinish },
        };
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get input params failed, ret = %d", ret);
            break;
        }

        ret = CmServiceFinish(&cmContext, &handleFinish, &inDataFinish, outData);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("service finish failed, ret = %d", ret);
            break;
        }
    } while (0);

    CmReport(__func__, &cmContext, NULL, ret);
    CmSendResponse(context, ret, outData);
    CmFreeParamSet(&paramSet);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceAbort(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    (void)outData;
    struct CmContext cmContext = { 0, 0, {0} };
    struct CmParamSet *paramSet = NULL;

    int32_t ret;
    do {
        struct CmBlob handle = { 0, NULL };
        struct CmParamOut params[] = {
            { .tag = CM_TAG_PARAM0_BUFFER, .blob = &handle },
        };
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get input params failed, ret = %d", ret);
            break;
        }

        ret = CmServiceAbort(&cmContext, &handle);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("service abort failed, ret = %d", ret);
            break;
        }
    } while (0);

    CmReport(__func__, &cmContext, NULL, ret);
    CmSendResponse(context, ret, NULL);
    CmFreeParamSet(&paramSet);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceGetUserCertList(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    int32_t ret = CM_SUCCESS;
    uint32_t store;
    uint32_t userId;
    enum CmCertScope scope;
    struct CmContext cmContext = {0};
    struct CmParamSet *paramSet = NULL;
    struct CmMutableBlob certFileList = { 0, NULL };
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = &store },
        { .tag = CM_TAG_PARAM1_UINT32, .uint32Param = &userId },
        { .tag = CM_TAG_PARAM2_UINT32, .uint32Param = &scope },
    };

    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("GetUserCertList get input params failed, ret = %d", ret);
            break;
        }

        if ((ret = CmHasGetCAPermission(store)) != CM_SUCCESS) {
            CM_LOG_E("check permission failed, ret = %d", ret);
            break;
        }

        struct UserCAProperty prop = { userId, scope };
        ret = CmServiceGetCertList(&cmContext, &prop, store, &certFileList);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("GetCertList failed, ret = %d", ret);
            break;
        }

        ret = CmServiceGetCertListPack(&cmContext, store, &certFileList, outData);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmServiceGetCertListPack pack fail, ret = %d", ret);
            break;
        }

        CmSendResponse(context, ret, outData);
    } while (0);

    struct CmBlob tempBlob = { 0, NULL };
    CmReport(__func__, &cmContext, &tempBlob, ret);

    if (ret != CM_SUCCESS) {
        CmSendResponse(context, ret, NULL);
    }

    if (certFileList.data != NULL) {
        CmFreeCertFiles((struct CertFileInfo *)certFileList.data, certFileList.size);
    }
    CmFreeParamSet(&paramSet);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceGetUserCertInfo(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    int32_t ret = CM_SUCCESS;
    uint32_t store;
    uint32_t status = 0;
    struct CmBlob certUri = { 0, NULL };
    struct CmBlob certificateData = { 0, NULL };
    struct CmContext cmContext = {0};
    struct CmContext oriContext = {0};
    struct CmParamSet *paramSet = NULL;
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_BUFFER, .blob = &certUri},
        { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = &store},
    };

    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("GetUserCertInfo get input params failed, ret = %d", ret);
            break;
        }
        oriContext.userId = cmContext.userId;
        oriContext.uid = cmContext.uid;

        if (!CmHasCommonPermission()) {
            CM_LOG_E("caller no permission");
            ret = CMR_ERROR_PERMISSION_DENIED;
            break;
        }

        ret = CmServiceGetCertInfo(&cmContext, &certUri, store, &certificateData, &status);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("GetCertInfo failed, ret = %d", ret);
            break;
        }

        ret = CmServiceGetCertInfoPack(store, &certificateData, status, &certUri, outData);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmServiceGetCertInfoPack pack failed, ret = %d", ret);
            break;
        }
        CmSendResponse(context, ret, outData);
    } while (0);
    CmReport(__func__, &oriContext, &certUri, ret);
    if (ret != CM_SUCCESS) {
        CmSendResponse(context, ret, NULL);
    }
    CM_FREE_BLOB(certificateData);
    CmFreeParamSet(&paramSet);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceSetUserCertStatus(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    int32_t ret = CM_SUCCESS;
    uint32_t store = CM_USER_TRUSTED_STORE;
    uint32_t status = INIT_INVALID_VALUE;
    struct CmContext oriContext = {0};
    struct CmBlob certUri = { 0, NULL };
    struct CmContext cmContext = {0};
    struct CmParamSet *paramSet = NULL;
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_BUFFER, .blob = &certUri },
        { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = &store },
        { .tag = CM_TAG_PARAM1_UINT32, .uint32Param = &status },
    };

    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("SetUserCertStatus get input params failed, ret = %d", ret);
            break;
        }
        oriContext.userId = cmContext.userId;
        oriContext.uid = cmContext.uid;

        ret = CmServiceSetUserCertStatusCheck(&cmContext, &certUri);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmServiceSetUserCertStatusCheck fail, ret = %d", ret);
            break;
        }

        ret = CmSetStatusBackupCert(&cmContext, &certUri, store, status);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmSetStatusBackupCert failed, ret = %d", ret);
            break;
        }
    } while (0);

    CmReport(__func__, &oriContext, &certUri, ret);
    CmSendResponse(context, ret, NULL);
    CmReportSGSetCertStatus(&certUri, store, status, ret);
    CmFreeParamSet(&paramSet);

    CM_LOG_I("leave: ret = %d", ret);
}

static int32_t CmInstallUserCertExecute(const struct InstallUserCertParams *installCertParams,
    const enum CmCertFileFormat certFormat)
{
    if (installCertParams == NULL || CmCheckBlob(installCertParams->outData) != CM_SUCCESS) {
        CM_LOG_E("check out data invalid");
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    int32_t ret = CM_SUCCESS;
    if (certFormat == PEM_DER) {
        ret = CmInstallUserCert(installCertParams->cmContext, installCertParams->userCert,
            installCertParams->certAlias, installCertParams->status, installCertParams->outData);
    } else if (certFormat == P7B) {
        ret = CmInstallMultiUserCert(installCertParams->cmContext, installCertParams->userCert,
            installCertParams->certAlias, installCertParams->status, installCertParams->outData);
    } else {
        ret = CMR_ERROR_NOT_SUPPORTED;
    }
    if (ret != CM_SUCCESS) {
        CM_LOG_E("install user cert failed, certFormat = %u, ret = %d", certFormat, ret);
    }
    return ret;
}

void CmIpcServiceInstallUserCert(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    int32_t ret = CM_SUCCESS;
    struct CmBlob userCert = { 0, NULL };
    struct CmBlob certAlias = { 0, NULL };
    uint32_t userId = 0;
    uint32_t status = CERT_STATUS_ENANLED;
    uint32_t certFormat = PEM_DER;
    struct CmContext cmContext = {0};
    struct CmContext oriContext = {0};
    struct CmParamSet *paramSet = NULL;
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_BUFFER, .blob = &userCert },
        { .tag = CM_TAG_PARAM1_BUFFER, .blob = &certAlias },
        { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = &userId },
        { .tag = CM_TAG_PARAM1_UINT32, .uint32Param = &status },
        { .tag = CM_TAG_PARAM2_UINT32, .uint32Param = &certFormat },
    };

    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("InstallUserCert get input params failed, ret = %d", ret);
            break;
        }
        oriContext.userId = cmContext.userId;
        oriContext.uid = cmContext.uid;

        ret = CmServiceInstallUserCertCheck(&cmContext, &userCert, &certAlias, userId, certFormat);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmServiceInstallUserCertCheck fail, ret = %d", ret);
            break;
        }

        struct InstallUserCertParams installUserCertParams = { &cmContext, &userCert, &certAlias, outData, status };
        ret = CmInstallUserCertExecute(&installUserCertParams, certFormat);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CertManagerInstallUserCert fail, ret = %d", ret);
            break;
        }

        CmSendResponse(context, ret, outData);
    } while (0);

    struct CmBlob tempBlob = { 0, NULL };
    CmReport(__func__, &oriContext, &tempBlob, ret);

    if (ret != CM_SUCCESS) {
        CmSendResponse(context, ret, NULL);
    }
    CmReportSGInstallUserCert(&certAlias, outData, ret);
    CmFreeParamSet(&paramSet);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceUninstallUserCert(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    (void)outData;
    int32_t ret = CM_SUCCESS;
    struct CmBlob certUri = { 0, NULL };
    struct CmContext cmContext = {0};
    struct CmContext oriContext = {0};
    struct CmParamSet *paramSet = NULL;
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_BUFFER, .blob = &certUri },
    };

    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("UninstallUserCert get input params failed, ret = %d", ret);
            break;
        }
        oriContext.userId = cmContext.userId;
        oriContext.uid = cmContext.uid;

        ret = CmServiceUninstallUserCertCheck(&cmContext, &certUri);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmServiceUninstallUserCertCheck fail, ret = %d", ret);
            break;
        }

        ret = CmUninstallUserCert(&cmContext, &certUri);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CertManagerUninstallUserCert fail, ret = %d", ret);
            break;
        }
    } while (0);

    CmReport(__func__, &oriContext, &certUri, ret);
    CmSendResponse(context, ret, NULL);
    CmReportSGUninstallUserCert(&certUri, false, ret);
    CmFreeParamSet(&paramSet);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceUninstallAllUserCert(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    (void)outData;
    int32_t ret = CM_SUCCESS;
    struct CmContext cmContext = {0};

    do {
        ret = CmGetProcessInfoForIPC(&cmContext);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmGetProcessInfoForIPC fail, ret = %d", ret);
            break;
        }

        if (!CmHasCommonPermission() || !CmHasUserTrustedPermission()) {
            CM_LOG_E("caller no permission");
            ret = CMR_ERROR_PERMISSION_DENIED;
            break;
        }
        if (!CmIsSystemApp()) {
            CM_LOG_E("uninstall all user cert: caller is not system app");
            ret = CMR_ERROR_NOT_SYSTEMP_APP;
            break;
        }
        ret = CmUninstallAllUserCert(&cmContext);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CertManagerUninstallAllUserCert fail, ret = %d", ret);
            break;
        }
    } while (0);
    CmReport(__func__, &cmContext, NULL, ret);
    CmSendResponse(context, ret, NULL);
    CmReportSGUninstallUserCert(NULL, true, ret);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceCheckAppPermission(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    int32_t ret;
    struct CmContext cmContext = {0};
    uint32_t appUid;
    struct CmBlob keyUri = { 0, NULL };
    uint32_t hasPermission = 0;
    struct CmBlob huksAlias = { 0, NULL };
    struct CmParamSet *paramSet = NULL;
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_BUFFER, .blob = &keyUri },
        { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = &appUid },
    };
    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmIpcServiceCheckAppPermission get input params failed, ret = %d", ret);
            break;
        }
        cmContext.uid = appUid;
        if (!CmHasCommonPermission()) {
            CM_LOG_E("caller no permission");
            ret = CMR_ERROR_PERMISSION_DENIED;
            break;
        }
        huksAlias.data = (uint8_t *)CmMalloc(MAX_LEN_CERT_ALIAS);
        if (huksAlias.data == NULL) {
            ret = CMR_ERROR_MALLOC_FAIL;
            break;
        }
        huksAlias.size = MAX_LEN_CERT_ALIAS;
        ret = CmServiceCheckAppPermission(&cmContext, &keyUri, &hasPermission, &huksAlias);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("check app perimission failed, ret = %d", ret);
            break;
        }
        ret = CmServiceCheckAppPermissionPack(outData, &hasPermission, &huksAlias);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmIpcServiceCheckAppPermission pack failed, ret = %d", ret);
        }
    } while (0);

    CmReport(__func__, &cmContext, NULL, ret);
    CmSendResponse(context, ret, outData);
    CmFreeParamSet(&paramSet);
    CM_FREE_BLOB(huksAlias);

    CM_LOG_I("leave: ret = %d", ret);
}

void CmIpcServiceImportUkeyCert(uint32_t code, const struct CmBlob *paramSetBlob, const struct CmContext *context)
{
    int32_t ret;
    struct CmContext cmContext = {0};
    uint32_t certPurpose = 0;
    struct CmBlob keyUri = { 0, NULL };
    struct CmBlob cert = { 0, NULL };
    struct CmParamSet *paramSet = NULL;
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_BUFFER, .blob = &keyUri },
        { .tag = CM_TAG_PARAM1_BUFFER, .blob = &cert },
        { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = &certPurpose },
    };
    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get input params failed, ret = %d", ret);
            break;
        }
        if (cert.size > MAX_LEN_UKEY_CERT_IMPORT) {
            CM_LOG_E("cert data exceeds limit length.");
            ret = CMR_ERROR_INVALID_ARGUMENT_LENGTH_TOO_LARGE;
            break;
        }
        if (!CmHasCommonPermission()) {
            CM_LOG_E("caller no permission");
            ret = CMR_ERROR_PERMISSION_DENIED;
            break;
        }

        ret = CmServiceImportUkeyCert(&keyUri, &cert, certPurpose);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("import ukey cert fail, ret = %d", ret);
            break;
        }
    } while (0);
    void *data = NULL;
    CmReport(__func__, &cmContext, NULL, ret);
    CmSendResponseParcel(code, context, ret, data);
    CmFreeParamSet(&paramSet);
    CM_LOG_I("leave CmIpcServiceImportUkeyCert: ret = %d", ret);
}

static int32_t CopyConfigItemsFromBlob(const uint8_t *data, uint32_t dataSize,
    uint32_t count, struct CmConfigItem *items)
{
    uint32_t offset = 0;
    for (uint32_t i = 0; i < count; i++) {
        if (offset + MAX_LEN_CONFIG_KEY + MAX_LEN_CONFIG_VALUE > dataSize) {
            CM_LOG_E("config blob size not enough for item %u", i);
            return CMR_ERROR_INVALID_ARGUMENT;
        }
        if (memcpy_s(items[i].key, MAX_LEN_CONFIG_KEY, data + offset, MAX_LEN_CONFIG_KEY) != EOK) {
            return CMR_ERROR_MEM_OPERATION_COPY;
        }
        items[i].key[MAX_LEN_CONFIG_KEY - 1] = '\0';
        offset += MAX_LEN_CONFIG_KEY;
        if (memcpy_s(items[i].value, MAX_LEN_CONFIG_VALUE, data + offset, MAX_LEN_CONFIG_VALUE) != EOK) {
            return CMR_ERROR_MEM_OPERATION_COPY;
        }
        items[i].value[MAX_LEN_CONFIG_VALUE - 1] = '\0';
        offset += MAX_LEN_CONFIG_VALUE;
    }
    return CM_SUCCESS;
}

static int32_t UnpackConfigFromBlob(const struct CmBlob *configBlob, struct CertManagerConfig *config)
{
    if (configBlob == NULL || config == NULL) {
        return CMR_ERROR_NULL_POINTER;
    }
    if (CmCheckBlob(configBlob) != CM_SUCCESS) {
        CM_LOG_E("invalid config blob");
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    uint32_t offset = 0;
    if (configBlob->size < sizeof(uint32_t)) {
        CM_LOG_E("config blob too small");
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    config->count = *(uint32_t *)(configBlob->data + offset);
    offset += sizeof(uint32_t);

    if (config->count == 0 || config->count > MAX_COUNT_CONFIG_ITEM) {
        CM_LOG_E("invalid config count:%u", config->count);
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    /* Validate blob has enough data before allocating memory */
    uint32_t neededSize = sizeof(uint32_t) + (uint64_t)config->count *
        (MAX_LEN_CONFIG_KEY + MAX_LEN_CONFIG_VALUE);
    if (configBlob->size < neededSize) {
        CM_LOG_E("config blob size %u not enough for count %u", configBlob->size, config->count);
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    uint32_t allocSize = sizeof(struct CmConfigItem) * config->count;
    config->configItems = (struct CmConfigItem *)CmMalloc(allocSize);
    if (config->configItems == NULL) {
        CM_LOG_E("malloc failed");
        return CMR_ERROR_MALLOC_FAIL;
    }
    (void)memset_s(config->configItems, allocSize, 0, allocSize);

    int32_t ret = CopyConfigItemsFromBlob(configBlob->data + offset,
        configBlob->size - offset, config->count, config->configItems);
    if (ret != CM_SUCCESS) {
        CM_FREE_PTR(config->configItems);
    }
    return ret;
}

static int32_t PackConfigToBuffer(const struct CertManagerConfig *config, struct CmBlob *outData)
{
    if (outData == NULL) {
        return CMR_ERROR_NULL_POINTER;
    }
    uint32_t outOffset = 0;
    int32_t ret = CopyUint32ToBuffer(config->count, outData, &outOffset);
    if (ret != CM_SUCCESS) {
        return ret;
    }
    for (uint32_t i = 0; i < config->count; i++) {
        struct CmBlob keyBlob = { strlen(config->configItems[i].key) + 1,
            (uint8_t *)config->configItems[i].key };
        struct CmBlob valueBlob = { strlen(config->configItems[i].value) + 1,
            (uint8_t *)config->configItems[i].value };
        ret = CopyBlobToBuffer(&keyBlob, outData, &outOffset);
        if (ret != CM_SUCCESS) {
            return ret;
        }
        ret = CopyBlobToBuffer(&valueBlob, outData, &outOffset);
        if (ret != CM_SUCCESS) {
            return ret;
        }
    }
    outData->size = outOffset;
    return CM_SUCCESS;
}

void CmIpcServiceSetCertManagerConfig(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    (void)outData;
    int32_t ret = CM_SUCCESS;
    struct CmBlob configBlob = { 0, NULL };
    struct CmContext cmContext = {0};
    struct CmParamSet *paramSet = NULL;
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_BUFFER, .blob = &configBlob },
    };

    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("SetCertManagerConfig get input params failed, ret = %d", ret);
            break;
        }

        struct CertManagerConfig config = { 0, NULL };
        ret = UnpackConfigFromBlob(&configBlob, &config);
        if (ret != CM_SUCCESS) {
            break;
        }

        ret = CmServiceSetCertManagerConfig(&config);
        CM_FREE_PTR(config.configItems);
    } while (0);

    CmSendResponse(context, ret, NULL);
    CmFreeParamSet(&paramSet);
    CM_LOG_I("leave CmIpcServiceSetCertManagerConfig: ret = %d", ret);
}

void CmIpcServiceGetCertManagerConfig(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    int32_t ret = CM_SUCCESS;
    struct CmBlob keysBlob = { 0, NULL };
    struct CmContext cmContext = {0};
    struct CmParamSet *paramSet = NULL;
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_BUFFER, .blob = &keysBlob },
    };

    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("GetCertManagerConfig get input params failed, ret = %d", ret);
            break;
        }

        struct CertManagerConfig config = { 0, NULL };
        if (keysBlob.size == 0) {
            ret = CmServiceGetCertManagerConfig(NULL, &config);
        } else {
            ret = CmServiceGetCertManagerConfig(&keysBlob, &config);
        }
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmServiceGetCertManagerConfig fail, ret = %d", ret);
            break;
        }

        ret = PackConfigToBuffer(&config, outData);
        CM_FREE_PTR(config.configItems);
    } while (0);

    if (ret != CM_SUCCESS) {
        CmSendResponse(context, ret, NULL);
    } else {
        CmSendResponse(context, ret, outData);
    }
    CmFreeParamSet(&paramSet);
    CM_LOG_I("leave CmIpcServiceGetCertManagerConfig: ret = %d", ret);
}

void CmIpcServiceSaveRevocationCache(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    (void)outData;
    int32_t ret;
    uint32_t type = 0;
    struct CmContext cmContext = { 0 };
    struct CmBlob key = { 0, NULL };
    struct CmBlob data = { 0, NULL };
    struct CmBlob expire8 = { 0, NULL };
    struct CmParamSet *paramSet = NULL;
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_BUFFER, .blob = &key },
        { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = &type },
        { .tag = CM_TAG_PARAM1_BUFFER, .blob = &data },
        { .tag = CM_TAG_PARAM2_BUFFER, .blob = &expire8 },
    };

    do {
        ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
        if (ret != CM_SUCCESS) {
            CM_LOG_E("SaveRevocationCache get input params failed, ret = %d", ret);
            break;
        }
        if (expire8.size != sizeof(int64_t)) {
            ret = CMR_ERROR_INVALID_ARGUMENT_EXPIRE_TIME;
            break;
        }
        /* The shared revocation cache accepts writes from any HAP/native caller by design;
         * record the caller for auditing even though no permission gate is applied here. */
        CM_LOG_I("SaveRevocationCache from uid=%u userId=%u", cmContext.uid, cmContext.userId);
        int64_t expireIn = CmRevocationCacheDecodeInt64Be(&expire8);
        int64_t expire = 0;
        ret = CmRevocationCacheValidateSaveParams(&key, type, &data, expireIn, &expire);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("SaveRevocationCache validate failed, ret = %d", ret);
            break;
        }
        ret = CmRunSaveRevocationCacheAsync(&key, type, &data, expire);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("SaveRevocationCache start async failed, ret = %d", ret);
            break;
        }
        CmSendResponse(context, CM_SUCCESS, NULL);
    } while (0);

    if (ret != CM_SUCCESS) {
        CmSendResponse(context, ret, NULL);
    }
    CmFreeParamSet(&paramSet);
    CM_LOG_I("leave CmIpcServiceSaveRevocationCache: ret = %d", ret);
}

static int32_t UnpackFindCertCertTypes(const struct CmBlob *requestBlob, uint32_t *offset,
    struct FindCertRequest *request)
{
    if (*offset + sizeof(uint32_t) > requestBlob->size) {
        CM_LOG_E("request blob too small for certTypesCount");
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    request->certTypesCount = *(uint32_t *)(requestBlob->data + *offset);
    *offset += sizeof(uint32_t);

    if (request->certTypesCount > MAX_COUNT_FIND_CERT_TYPE) {
        CM_LOG_E("certTypesCount %u exceeds max", request->certTypesCount);
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    if (request->certTypesCount == 0) {
        request->certTypes = NULL;
        return CM_SUCCESS;
    }

    uint32_t typesSize = sizeof(enum CmFindCertType) * request->certTypesCount;
    if (*offset + typesSize > requestBlob->size) {
        CM_LOG_E("request blob too small for certTypes");
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    enum CmFindCertType *certTypes = (enum CmFindCertType *)CmMalloc(typesSize);
    if (certTypes == NULL) {
        CM_LOG_E("malloc certTypes failed");
        return CMR_ERROR_MALLOC_FAIL;
    }
    (void)memcpy_s(certTypes, typesSize, requestBlob->data + *offset, typesSize);
    *offset += typesSize;
    request->certTypes = certTypes;
    return CM_SUCCESS;
}

static int32_t UnpackFindCertName(const struct CmBlob *requestBlob, uint32_t *offset,
    struct FindCertRequest *request)
{
    if (*offset + sizeof(uint32_t) > requestBlob->size) {
        CM_LOG_E("request blob too small for name size");
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    uint32_t nameSize = *(uint32_t *)(requestBlob->data + *offset);
    *offset += sizeof(uint32_t);

    if (nameSize == 0 || nameSize > MAX_LEN_FIND_CERT_NAME) {
        return CM_SUCCESS;
    }
    if (*offset + nameSize > requestBlob->size) {
        CM_LOG_E("request blob too small for name data");
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    if (memcpy_s(request->name, MAX_LEN_FIND_CERT_NAME,
        requestBlob->data + *offset, nameSize) != EOK) {
        return CMR_ERROR_MEM_OPERATION_COPY;
    }
    *offset += nameSize;
    return CM_SUCCESS;
}

static int32_t UnpackFindCertId(const struct CmBlob *requestBlob, uint32_t *offset,
    struct FindCertRequest *request)
{
    if (*offset + sizeof(uint32_t) > requestBlob->size) {
        CM_LOG_E("request blob too small for certId size");
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    uint32_t certIdSize = *(uint32_t *)(requestBlob->data + *offset);
    *offset += sizeof(uint32_t);

    if (certIdSize == 0 || certIdSize > MAX_LEN_FIND_CERT_ID) {
        return CM_SUCCESS;
    }
    if (*offset + certIdSize > requestBlob->size) {
        CM_LOG_E("request blob too small for certId data");
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    if (memcpy_s(request->certId, MAX_LEN_FIND_CERT_ID,
        requestBlob->data + *offset, certIdSize) != EOK) {
        return CMR_ERROR_MEM_OPERATION_COPY;
    }
    *offset += certIdSize;
    return CM_SUCCESS;
}

static int32_t UnpackFindCertRequest(const struct CmBlob *requestBlob, struct FindCertRequest *request)
{
    if (requestBlob == NULL || request == NULL) {
        return CMR_ERROR_NULL_POINTER;
    }
    (void)memset_s(request, sizeof(*request), 0, sizeof(*request));

    uint32_t offset = 0;
    int32_t ret = UnpackFindCertCertTypes(requestBlob, &offset, request);
    if (ret != CM_SUCCESS) {
        return ret;
    }

    /* unpack scope */
    if (offset + sizeof(uint32_t) > requestBlob->size) {
        CM_LOG_E("request blob too small for scope");
        CM_FREE_PTR(request->certTypes);
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    request->scope = *(enum CmFindCertScope *)(requestBlob->data + offset);
    offset += sizeof(uint32_t);

    ret = UnpackFindCertName(requestBlob, &offset, request);
    if (ret != CM_SUCCESS) {
        CM_FREE_PTR(request->certTypes);
        return ret;
    }

    /* unpack countLimit */
    if (offset + sizeof(uint32_t) > requestBlob->size) {
        CM_LOG_E("request blob too small for countLimit");
        CM_FREE_PTR(request->certTypes);
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    request->countLimit = *(uint32_t *)(requestBlob->data + offset);
    offset += sizeof(uint32_t);

    ret = UnpackFindCertId(requestBlob, &offset, request);
    if (ret != CM_SUCCESS) {
        CM_FREE_PTR(request->certTypes);
        return ret;
    }
    return CM_SUCCESS;
}

/* max packed size of the FindCertResult response: the reply parcel capacity
 * minus the result code and length fields CmSendResponse writes first, so the
 * header plus body always fits the parcel */
#define MAX_FIND_CERT_RESPONSE_SIZE (CM_IPC_REPLY_MAX_CAPACITY - CM_IPC_REPLY_HEADER_SIZE)

/* compute the exact packed size PackFindCertResult will produce for result:
 * count + per entry (uriBlob + type + aliasBlob + state + subjectBlob + scope + certDataBlob) */
static int32_t CalcFindCertResultPackSize(const struct FindCertResult *result, uint32_t *packSize)
{
    if (result == NULL || packSize == NULL) {
        return CMR_ERROR_NULL_POINTER;
    }
    uint64_t total = sizeof(uint32_t); /* count */
    for (uint32_t i = 0; i < result->count; i++) {
        const struct FindCertInfo *info = &result->certInfos[i];
        total += sizeof(uint32_t) + (uint64_t)ALIGN_SIZE((uint32_t)strlen(info->uri) + 1);
        total += sizeof(uint32_t);
        total += sizeof(uint32_t) + (uint64_t)ALIGN_SIZE((uint32_t)strlen(info->alias) + 1);
        total += sizeof(uint32_t);
        total += sizeof(uint32_t) + (uint64_t)ALIGN_SIZE((uint32_t)strlen(info->subjectName) + 1);
        total += sizeof(uint32_t);
        total += sizeof(uint32_t) + (uint64_t)ALIGN_SIZE(info->certData.size);
    }
    if (total > MAX_FIND_CERT_RESPONSE_SIZE) {
        CM_LOG_E("find cert result too large: %llu, count: %u", (unsigned long long)total, result->count);
        return CMR_ERROR_BUFFER_TOO_SMALL;
    }
    *packSize = (uint32_t)total;
    return CM_SUCCESS;
}

static int32_t PackFindCertResult(const struct FindCertResult *result, struct CmBlob *outData)
{
    if (outData == NULL) {
        return CMR_ERROR_NULL_POINTER;
    }
    uint32_t outOffset = 0;
    int32_t ret = CopyUint32ToBuffer(result->count, outData, &outOffset);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("copy count to buffer failed");
        return ret;
    }
    for (uint32_t i = 0; i < result->count; i++) {
        struct CmBlob uriBlob = { strlen(result->certInfos[i].uri) + 1,
            (uint8_t *)result->certInfos[i].uri };
        ret = CopyBlobToBuffer(&uriBlob, outData, &outOffset);
        if (ret != CM_SUCCESS) {
            return ret;
        }
        ret = CopyUint32ToBuffer(result->certInfos[i].type, outData, &outOffset);
        if (ret != CM_SUCCESS) {
            return ret;
        }
        struct CmBlob aliasBlob = { strlen(result->certInfos[i].alias) + 1,
            (uint8_t *)result->certInfos[i].alias };
        ret = CopyBlobToBuffer(&aliasBlob, outData, &outOffset);
        if (ret != CM_SUCCESS) {
            return ret;
        }
        ret = CopyUint32ToBuffer(result->certInfos[i].state, outData, &outOffset);
        if (ret != CM_SUCCESS) {
            return ret;
        }
        struct CmBlob subjectBlob = { strlen(result->certInfos[i].subjectName) + 1,
            (uint8_t *)result->certInfos[i].subjectName };
        ret = CopyBlobToBuffer(&subjectBlob, outData, &outOffset);
        if (ret != CM_SUCCESS) {
            return ret;
        }
        ret = CopyUint32ToBuffer(result->certInfos[i].scope, outData, &outOffset);
        if (ret != CM_SUCCESS) {
            return ret;
        }
        ret = CopyBlobToBuffer(&result->certInfos[i].certData, outData, &outOffset);
        if (ret != CM_SUCCESS) {
            return ret;
        }
    }
    return CM_SUCCESS;
}

/* call the engine and pack the result into a buffer sized to the actual result */
static int32_t BuildFindCertResponse(const struct CmContext *cmContext, const struct FindCertRequest *request,
    struct CmBlob *response)
{
    struct FindCertResult result;
    (void)memset_s(&result, sizeof(result), 0, sizeof(result));

    int32_t ret = CmServiceFindCertificate(cmContext, request, &result);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("CmServiceFindCertificate fail, ret = %d", ret);
        return ret;
    }

    uint32_t packSize = 0;
    ret = CalcFindCertResultPackSize(&result, &packSize);
    if (ret != CM_SUCCESS) {
        CmFreeFindCertResultInner(&result);
        return ret;
    }
    response->data = (uint8_t *)CmMalloc(packSize);
    if (response->data == NULL) {
        CM_LOG_E("malloc response failed, size: %u", packSize);
        CmFreeFindCertResultInner(&result);
        return CMR_ERROR_MALLOC_FAIL;
    }
    response->size = packSize;
    ret = PackFindCertResult(&result, response);
    CmFreeFindCertResultInner(&result);
    return ret;
}

static int32_t HandleFindCertificate(const struct CmBlob *paramSetBlob, struct CmBlob *response)
{
    struct CmBlob requestBlob = { 0, NULL };
    struct CmContext cmContext = {0};
    struct CmParamSet *paramSet = NULL;
    struct CmParamOut params[] = {
        { .tag = CM_TAG_PARAM0_BUFFER, .blob = &requestBlob },
    };

    int32_t ret = GetInputParams(paramSetBlob, &paramSet, &cmContext, params, CM_ARRAY_SIZE(params));
    if (ret != CM_SUCCESS) {
        CM_LOG_E("FindCertificate get input params failed, ret = %d", ret);
        CmFreeParamSet(&paramSet);
        return ret;
    }

    struct FindCertRequest request;
    ret = UnpackFindCertRequest(&requestBlob, &request);
    if (ret == CM_SUCCESS) {
        ret = BuildFindCertResponse(&cmContext, &request, response);
        CM_FREE_PTR(request.certTypes);
    }
    CmFreeParamSet(&paramSet);
    return ret;
}

void CmIpcServiceFindCertificate(const struct CmBlob *paramSetBlob, struct CmBlob *outData,
    const struct CmContext *context)
{
    (void)outData; /* result count is unbounded: reply is packed into a self-sized buffer */
    struct CmBlob response = { 0, NULL };
    int32_t ret = HandleFindCertificate(paramSetBlob, &response);
    if (ret != CM_SUCCESS) {
        CM_FREE_BLOB(response);
    }
    CmSendResponse(context, ret, (ret == CM_SUCCESS) ? &response : NULL);
    CM_FREE_BLOB(response);
    CM_LOG_I("leave CmIpcServiceFindCertificate: ret = %d", ret);
}
