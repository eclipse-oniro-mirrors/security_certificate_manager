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

#include "cert_manager_service.h"

#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/safestack.h>

#include <pthread.h>

#include "securec.h"

#include "cert_manager.h"
#include "cert_manager_app_cert_process.h"
#include "cert_manager_auth_mgr.h"
#include "cert_manager_crypto_operation.h"
#include "cert_manager_check.h"
#include "cert_manager_key_operation.h"
#include "cert_manager_mem.h"
#include "cert_manager_permission_check.h"
#include "cert_manager_query.h"
#include "cert_manager_status.h"
#include "cert_manager_storage.h"
#include "cert_manager_uri.h"
#include "cm_event_process.h"
#include "cm_cert_property_rdb.h"
#include "cm_config_rdb.h"
#include "cm_root_ca_store_rdb.h"
#include "cm_log.h"
#include "cm_type.h"
#include "cm_x509.h"
#include "cm_util.h"

#include "cert_manager_file_operator.h"
#include "cert_manager_updateflag.h"
#define MAX_PATH_LEN 256
#define PERMISSION_GRANTED 1

/* Serializes multi-step user-cert state transitions: the install
 * transaction in CmInstallUserCert (duplicate check -> count check ->
 * file write -> rdb/backup update), the batched install in
 * CmInstallMultiUserCert (count decision -> per cert installs), the
 * uninstall transactions in CmUninstallUserCert/CmUninstallAllUserCert
 * (rdb row -> cert file -> backup/config), the backup status transition
 * in CmSetStatusBackupCert (read cert -> write backup/config, or
 * remove backup/config) and the user-ca bulk destruction in the user
 * removed branch of CmDeleteProcessInfo. IPC workers run concurrently,
 * and without this lock two installs of the same subject can both pass
 * FindDuplicateUserCert and CmCheckCertCount before either has written,
 * producing duplicate entries and breaching the count limit; likewise an
 * uninstall or the event subscriber thread can interleave an in-flight
 * install or backup transition and leave orphan rdb rows/backup configs
 * behind for a removed user. It is a leaf lock: never taken while g_lock
 * or g_authMgrLock is held, and the regions it guards take no other cm
 * engine lock. */
static pthread_mutex_t g_userCertStoreLock = PTHREAD_MUTEX_INITIALIZER;

void CmAcquireUserCertStoreLock(void)
{
    pthread_mutex_lock(&g_userCertStoreLock);
}

void CmReleaseUserCertStoreLock(void)
{
    pthread_mutex_unlock(&g_userCertStoreLock);
}

/* Serializes multi-step app-credential state transitions: the install
 * transaction behind CmServicInstallAppCert (huks import -> cert file ->
 * rdb row), the uninstall transactions behind CmServiceRemoveAppCert and
 * CmServiceRemoveAllAppCert (auth list -> huks key -> cert file -> rdb
 * row) and the credential destruction in CmDeleteProcessInfo. Without
 * it the event subscriber thread interleaves an in-flight install and
 * leaves orphan rdb rows for a removed user, or an install lands
 * mid-destruction and re-creates a credential file and huks key the
 * event just deleted. The guarded regions call huks and may take
 * g_authMgrLock (one-way nesting); the user-cert store lock and this
 * lock are never held together. */
static pthread_mutex_t g_appCertStoreLock = PTHREAD_MUTEX_INITIALIZER;

void CmAcquireAppCertStoreLock(void)
{
    pthread_mutex_lock(&g_appCertStoreLock);
}

void CmReleaseAppCertStoreLock(void)
{
    pthread_mutex_unlock(&g_appCertStoreLock);
}

static int32_t CheckPermission(bool needPriPermission, bool needCommonPermission)
{
    if (needPriPermission) {
        if (!CmHasPrivilegedPermission()) {
            CM_LOG_E("caller lacks pri permission");
            return CMR_ERROR_PERMISSION_DENIED;
        }
        if (!CmIsSystemApp()) {
            CM_LOG_E("caller is not system app");
            return CMR_ERROR_NOT_SYSTEMP_APP;
        }
    }

    if (needCommonPermission) {
        if (!CmHasCommonPermission()) {
            CM_LOG_E("caller lacks common permission");
            return CMR_ERROR_PERMISSION_DENIED;
        }
    }

    return CM_SUCCESS;
}

int32_t CmServicInstallAppCert(struct CmContext *context, const struct CmAppCertParam *certParam, struct CmBlob *keyUri)
{
    int32_t ret = CmServiceInstallAppCertCheck(certParam, context);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("service intall app cert check params failed, ret = %d", ret);
        return ret;
    }

    /* The huks import, cert file write and rdb row insert must be one
     * atomic step per caller: hold the app-cert store lock across the
     * whole transaction so the event cleanup cannot interleave. */
    CmAcquireAppCertStoreLock();
    ret = CmInstallAppCertPro(context, certParam, keyUri);
    CmReleaseAppCertStoreLock();
    if (ret != CM_SUCCESS) {
        CM_LOG_E("CmInstallAppCert fail, ret = %d", ret);
        return ret;
    }
    return ret;
}

int32_t CmServiceRemoveAppCert(const struct CmContext *context, const struct CmBlob *keyUri, uint32_t store)
{
    /* The auth list cleanup, huks key deletion, cert file removal and
     * rdb row deletion must be one atomic step per caller: hold the
     * app-cert store lock across the whole transaction so a concurrent
     * install or event cleanup cannot interleave. */
    CmAcquireAppCertStoreLock();
    int32_t ret = CmRemoveAppCert(context, keyUri, store);
    CmReleaseAppCertStoreLock();
    if (ret != CM_SUCCESS) {
        CM_LOG_E("CmRemoveAppCert fail, ret = %d", ret);
    }
    return ret;
}

int32_t CmServiceRemoveAllAppCert(const struct CmContext *context)
{
    /* Same transaction shape as CmServiceRemoveAppCert, for every
     * credential of the caller at once. */
    CmAcquireAppCertStoreLock();
    int32_t ret = CmRemoveAllAppCert(context);
    CmReleaseAppCertStoreLock();
    if (ret != CM_SUCCESS) {
        CM_LOG_E("CmRemoveAllAppCert fail, ret = %d", ret);
    }
    return ret;
}

static int32_t GetPublicAppCert(const struct CmContext *context, uint32_t store,
    struct CmBlob *keyUri, struct CmBlob *certBlob)
{
    struct CmBlob commonUri = { 0, NULL };
    int32_t ret = CmCheckAndGetCommonUri(context, store, keyUri, &commonUri);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("check and get common uri when get app cert failed, ret = %d", ret);
        return ret;
    }

    do {
        ret = CmStorageGetAppCert(context, store, &commonUri, certBlob);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get app cert from storage failed, ret = %d", ret);
            break;
        }

        /* remove authinfo from uri */
        if (keyUri->size < commonUri.size) {
            CM_LOG_E("keyUri size[%u] smaller than commonUri size[%u]", keyUri->size, commonUri.size);
            ret = CMR_ERROR_BUFFER_TOO_SMALL;
            break;
        }
        if (memcpy_s(keyUri->data, keyUri->size, commonUri.data, commonUri.size) != EOK) {
            CM_LOG_E("copy keyUri failed");
            ret = CMR_ERROR_MEM_OPERATION_COPY;
            break;
        }
        keyUri->size = commonUri.size;
    } while (0);

    CM_FREE_PTR(commonUri.data);
    return ret;
}

static int32_t GetPrivateAppCert(const struct CmContext *context, uint32_t store,
    const struct CmBlob *keyUri, struct CmBlob *certBlob)
{
    int32_t ret = CmCheckCallerIsProducer(context, keyUri);
    if (ret != CM_SUCCESS) {
        /* caller is not producer, check wether has ACCESS_CERT_MANAGER_INTERNAL permission */
        ret = CheckPermission(true, false);
        if (ret != CM_SUCCESS) {
            return ret;
        }
    }

    ret = CmStorageGetAppCert(context, store, keyUri, certBlob);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("get app cert from storage failed, ret = %d", ret);
    }

    return ret;
}

int32_t CmServiceGetAppCert(const struct CmContext *context, uint32_t store,
    struct CmBlob *keyUri, struct CmBlob *certBlob)
{
    if (CheckUri(keyUri) != CM_SUCCESS) {
        CM_LOG_E("invalid input arguments");
        return CMR_ERROR_INVALID_ARGUMENT_URI;
    }

    if (store == CM_CREDENTIAL_STORE) {
        return GetPublicAppCert(context, store, keyUri, certBlob);
    } else if (store == CM_PRI_CREDENTIAL_STORE) {
        return GetPrivateAppCert(context, store, keyUri, certBlob);
    } else if (store == CM_SYS_CREDENTIAL_STORE) {
        return CmStorageGetAppCert(context, store, keyUri, certBlob);
    }
    return CMR_ERROR_INVALID_ARGUMENT;
}

int32_t CmServiceGrantAppCertificate(const struct CmContext *context, const struct CmBlob *keyUri,
    uint32_t appUid, struct CmBlob *authUri)
{
    if (CheckUri(keyUri) != CM_SUCCESS || CmCheckBlob(authUri) != CM_SUCCESS || context == NULL) {
        CM_LOG_E("invalid input arguments");
        return CMR_ERROR_INVALID_ARGUMENT_URI;
    }

    int32_t ret = CheckPermission(true, true);
    if (ret != CM_SUCCESS) {
        return ret;
    }

    return CmAuthGrantAppCertificate(context, keyUri, appUid, authUri);
}

int32_t CmServiceGetAuthorizedAppList(const struct CmContext *context, const struct CmBlob *keyUri,
    struct CmAppUidList *appUidList)
{
    if (CheckUri(keyUri) != CM_SUCCESS) {
        CM_LOG_E("invalid input arguments");
        return CMR_ERROR_INVALID_ARGUMENT_URI;
    }

    int32_t ret = CheckPermission(true, true);
    if (ret != CM_SUCCESS) {
        return ret;
    }

    return CmAuthGetAuthorizedAppList(context, keyUri, appUidList);
}

int32_t CmServiceIsAuthorizedApp(const struct CmContext *context, const struct CmBlob *authUri)
{
    if (CheckUri(authUri) != CM_SUCCESS) {
        CM_LOG_E("invalid input arguments");
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    int32_t ret = CheckPermission(false, true);
    if (ret != CM_SUCCESS) {
        return ret;
    }

    return CmAuthIsAuthorizedApp(context, authUri);
}

int32_t CmServiceRemoveGrantedApp(const struct CmContext *context, const struct CmBlob *keyUri, uint32_t appUid)
{
    if (CheckUri(keyUri) != CM_SUCCESS) {
        CM_LOG_E("invalid input arguments");
        return CMR_ERROR_INVALID_ARGUMENT_URI;
    }

    int32_t ret = CheckPermission(true, true);
    if (ret != CM_SUCCESS) {
        return ret;
    }

    return CmAuthRemoveGrantedApp(context, keyUri, appUid);
}

static int32_t CheckAndGetStore(const struct CmContext *context, const struct CmBlob *authUri, uint32_t *store)
{
    struct CMUri uriObj;
    int32_t ret = CertManagerUriDecode(&uriObj, (char *)authUri->data);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("uri decode failed, ret = %d", ret);
        return ret;
    }

    if ((uriObj.object == NULL) || (uriObj.user == NULL) || (uriObj.app == NULL)) {
        CM_LOG_E("uri format invalid");
        (void)CertManagerFreeUri(&uriObj);
        return CMR_ERROR_INVALID_ARGUMENT_URI;
    }

    uint32_t type = uriObj.type;
    uint32_t userId = 0;
    if (CmIsNumeric(uriObj.user, strlen(uriObj.user) + 1, &userId) != CM_SUCCESS) {
        CM_LOG_E("parse string to uint32 failed.");
        (void)CertManagerFreeUri(&uriObj);
        return CMR_ERROR_INVALID_ARGUMENT_URI;
    }

    (void)CertManagerFreeUri(&uriObj);
    if (type == CM_URI_TYPE_SYS_KEY) {
        if (!CmHasSystemAppPermission()) {
            CM_LOG_E("caller lacks system app cert permission");
            return CMR_ERROR_PERMISSION_DENIED;
        }

        if (context->userId != 0 && context->userId != userId) {
            CM_LOG_E("uri check userId failed");
            return CMR_ERROR_INVALID_ARGUMENT_USER_ID;
        }

        *store = CM_SYS_CREDENTIAL_STORE;
    }

    return CM_SUCCESS;
}

int32_t CmServiceInit(const struct CmContext *context, const struct CmBlob *authUri,
    const struct CmSignatureSpec *spec, struct CmBlob *handle)
{
    if (CheckUri(authUri) != CM_SUCCESS) {
        CM_LOG_E("invalid input arguments uri");
        return CMR_ERROR_INVALID_ARGUMENT_URI;
    }

    if (CmCheckBlob(handle) != CM_SUCCESS) {
        CM_LOG_E("invalid input arguments handle");
        return CMR_ERROR_INVALID_ARGUMENT_HANDLE;
    }

    int32_t ret = CheckPermission(false, true);
    if (ret != CM_SUCCESS) {
        return ret;
    }

    uint32_t store = CM_CREDENTIAL_STORE;
    ret = CheckAndGetStore(context, authUri, &store);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("check and get store error");
        return ret;
    }

    struct CmBlob commonUri = { 0, NULL };
    ret = CmCheckAndGetCommonUri(context, store, authUri, &commonUri);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("check and get common uri failed, ret = %d", ret);
        return ret;
    }

    enum CmAuthStorageLevel level;
    ret = GetRdbAuthStorageLevel(&commonUri, &level);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("get rdb auth storage level failed, ret = %d", ret);
        CM_FREE_PTR(commonUri.data);
        return ret;
    }
    if (level == ERROR_LEVEL) {
        level = CM_AUTH_STORAGE_LEVEL_EL1;
        CM_LOG_I("Init level is ERROR_LEVEL, change to default level el1");
    }

    ret = CmKeyOpInit(context, &commonUri, spec, level, handle);
    CM_FREE_PTR(commonUri.data);
    return ret;
}

int32_t CmServiceUpdate(const struct CmContext *context, const struct CmBlob *handle,
    const struct CmBlob *inData)
{
    if (CmCheckBlob(handle) != CM_SUCCESS) {
        CM_LOG_E("invalid input arguments");
        return CMR_ERROR_INVALID_ARGUMENT_HANDLE;
    }

    if (CmCheckBlob(inData) != CM_SUCCESS) {
        CM_LOG_E("invalid input arguments");
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    int32_t ret = CheckPermission(false, true);
    if (ret != CM_SUCCESS) {
        return ret;
    }

    return CmKeyOpProcess(SIGN_VERIFY_CMD_UPDATE, context, handle, inData, NULL);
}

int32_t CmServiceFinish(const struct CmContext *context, const struct CmBlob *handle,
    const struct CmBlob *inData, struct CmBlob *outData)
{
    if (CmCheckBlob(handle) != CM_SUCCESS) { /* inData.data and outData.data can be null */
        CM_LOG_E("invalid input arguments");
        return CMR_ERROR_INVALID_ARGUMENT_HANDLE;
    }

    int32_t ret = CheckPermission(false, true);
    if (ret != CM_SUCCESS) {
        return ret;
    }

    return CmKeyOpProcess(SIGN_VERIFY_CMD_FINISH, context, handle, inData, outData);
}

int32_t CmServiceAbort(const struct CmContext *context, const struct CmBlob *handle)
{
    if (CmCheckBlob(handle) != CM_SUCCESS) {
        CM_LOG_E("invalid input arguments");
        return CMR_ERROR_INVALID_ARGUMENT_HANDLE;
    }

    int32_t ret = CheckPermission(false, true);
    if (ret != CM_SUCCESS) {
        return ret;
    }

    return CmKeyOpProcess(SIGN_VERIFY_CMD_ABORT, context, handle, NULL, NULL);
}

static int32_t DeepCopyPath(const uint8_t *srcData, uint32_t srcLen, struct CmMutableBlob *dest)
{
    if (srcData == NULL) {
        CM_LOG_E("srcData is NULL");
        return CMR_ERROR_NULL_POINTER;
    }
    uint8_t *data = (uint8_t *)CMMalloc(srcLen);
    if (data == NULL) {
        CM_LOG_E("malloc failed");
        return CMR_ERROR_MALLOC_FAIL;
    }
    if (memcpy_s(data, srcLen, srcData, srcLen) != EOK) {
        CM_LOG_E("memcpy_s failed");
        CM_FREE_PTR(data);
        return CMR_ERROR_MEM_OPERATION_COPY;
    }

    dest->data = data;
    dest->size = srcLen;
    return CM_SUCCESS;
}

static int32_t MergeUserPathList(const struct CmMutableBlob *callerPathList,
    const struct CmMutableBlob *targetPathList, struct CmMutableBlob *pathList)
{
    uint32_t uidCount = callerPathList->size + targetPathList->size;
    if (uidCount == 0) {
        return CM_SUCCESS;
    }

    if (uidCount > MAX_COUNT_CERTIFICATE_ALL) {
        CM_LOG_E("uid count beyond MAX");
        return CMR_ERROR_MAX_CERT_COUNT_REACHED;
    }

    uint32_t memSize = sizeof(struct CmMutableBlob) * uidCount;
    struct CmMutableBlob *uidList = (struct CmMutableBlob *)CMMalloc(memSize);
    if (uidList == NULL) {
        CM_LOG_E("malloc uidList failed");
        return CMR_ERROR_MALLOC_FAIL;
    }
    (void)memset_s(uidList, memSize, 0, memSize);

    int32_t ret = CM_SUCCESS;
    struct CmMutableBlob *callerPath = (struct CmMutableBlob *)callerPathList->data;
    struct CmMutableBlob *sysServicePath = (struct CmMutableBlob *)targetPathList->data;
    for (uint32_t i = 0; i < callerPathList->size; i++) {
        ret = DeepCopyPath(callerPath[i].data, callerPath[i].size, &uidList[i]);
        if (ret != CM_SUCCESS) {
            CmFreePathList(uidList, uidCount);
            return ret;
        }
    }
    for (uint32_t i = 0; i < targetPathList->size; i++) {
        ret = DeepCopyPath(sysServicePath[i].data, sysServicePath[i].size, &uidList[i + callerPathList->size]);
        if (ret != CM_SUCCESS) {
            CmFreePathList(uidList, uidCount);
            return ret;
        }
    }

    pathList->data = (uint8_t *)uidList;
    pathList->size = uidCount;
    return CM_SUCCESS;
}

static int32_t CmGetUserCertPathList(const struct CmContext *context, const struct UserCAProperty *prop,
    uint32_t store, struct CmMutableBlob *pathList)
{
    int32_t ret = CM_SUCCESS;
    struct CmMutableBlob callerPathList = { 0, NULL };
    struct CmMutableBlob targetPathList = { 0, NULL };

    do {
        /* user: caller */
        ret = CmGetCertPathList(context, store, &callerPathList);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get caller certPathList fail, ret = %d", ret);
            break;
        }

        /* avoid obtain duplicate data when both the target userid and the caller's userid are same */
        if (context->userId != prop->userId) {
            /* The caller takes the specified userid for sa, otherwise 0 */
            uint32_t targetUserId = context->userId == 0 ? prop->userId : 0;
            struct CmContext targetContext = { targetUserId, context->uid, {0} };
            ret = CmGetCertPathList(&targetContext, store, &targetPathList);
            if (ret != CM_SUCCESS) {
                CM_LOG_E("get system service certPathList fail, ret = %d", ret);
                break;
            }
        }

        /* merge callerPathList and targetPathList */
        ret = MergeUserPathList(&callerPathList, &targetPathList, pathList);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("merge cert path list failed");
            break;
        }
    } while (0);

    if (callerPathList.data != NULL) {
        CmFreePathList((struct CmMutableBlob *)callerPathList.data, callerPathList.size);
    }
    if (targetPathList.data != NULL) {
        CmFreePathList((struct CmMutableBlob *)targetPathList.data, targetPathList.size);
    }
    return ret;
}

static int32_t CmGetSaUserCertList(const struct CmContext *context, const struct UserCAProperty *prop,
    struct CmMutableBlob *pathList)
{
    int32_t ret = CM_SUCCESS;
    struct CmContext cmContext = *context;

    if (prop->userId == INIT_INVALID_VALUE) {
        /* if target userid is invalid, obtain the certificate in the userid=0 directory */
        ret = CmGetCertPathList(&cmContext, CM_USER_TRUSTED_STORE, pathList);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get target invalid cert path list failed");
        }
        return ret;
    }

    if (prop->scope == CM_ALL_USER) {
        ret = CmGetUserCertPathList(&cmContext, prop, CM_USER_TRUSTED_STORE, pathList);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get all user cert path list failed");
            return ret;
        }
    } else {
        if (prop->scope == CM_CURRENT_USER) { /* update target userid */
            cmContext.userId = prop->userId;
        }
        ret = CmGetCertPathList(&cmContext, CM_USER_TRUSTED_STORE, pathList);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get current or global user cert path list failed");
            return ret;
        }
    }
    return ret;
}

static int32_t CmGetHapUserCertList(const struct CmContext *context, const struct UserCAProperty *prop,
    struct CmMutableBlob *pathList)
{
    int32_t ret = CM_SUCCESS;
    struct CmContext cmContext = *context;

    if (prop->scope == CM_ALL_USER) {
        ret = CmGetUserCertPathList(&cmContext, prop, CM_USER_TRUSTED_STORE, pathList);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get all user cert path list failed");
            return ret;
        }
    } else {
        if (prop->scope == CM_GLOBAL_USER) { /* Obtain only the certificate in the userid=0 directory  */
            cmContext.userId = 0;
        }
        ret = CmGetCertPathList(&cmContext, CM_USER_TRUSTED_STORE, pathList);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get current or global cert path list failed");
            return ret;
        }
    }
    return ret;
}

static int32_t CmServiceGetUserCACertList(const struct CmContext *context, const struct UserCAProperty *prop,
    struct CmMutableBlob *pathList)
{
    int32_t ret = CM_SUCCESS;

    if (context->userId == 0) { /* caller is sa */
        ret = CmGetSaUserCertList(context, prop, pathList);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get sa user cert list failed");
            return ret;
        }
    } else { /* caller is hap */
        ret = CmGetHapUserCertList(context, prop, pathList);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get gap user cert list failed");
            return ret;
        }
    }
    return ret;
}
 
int32_t CmServiceGetCertList(const struct CmContext *context, const struct UserCAProperty *prop,
    uint32_t store, struct CmMutableBlob *certFileList)
{
    uint32_t scope = prop->scope;
    if (scope != CM_ALL_USER && scope != CM_CURRENT_USER && scope != CM_GLOBAL_USER) {
        CM_LOG_E("The scope is incorrect");
        return CMR_ERROR_INVALID_ARGUMENT_SCOPE;
    }

    int32_t ret = CM_SUCCESS;
    struct CmMutableBlob pathList = { 0, NULL };

    do {
        if (store == CM_USER_TRUSTED_STORE) {
            if (context->userId != 0 && prop->userId != INIT_INVALID_VALUE) {
                /* if caller is hap, the target userid must be invalid */
                CM_LOG_E("The target userid is incorrect");
                ret = CMR_ERROR_INVALID_ARGUMENT_USER_ID;
                break;
            }
            /* get all uid path for caller and system service */
            ret = CmServiceGetUserCACertList(context, prop, &pathList);
            if (ret != CM_SUCCESS) {
                CM_LOG_E("CmServiceGetUserCACertList fail, ret = %d", ret);
                break;
            }
        } else if (store == CM_SYSTEM_TRUSTED_STORE) {
            ret = CmGetSysCertPathList(context, &pathList);
            if (ret != CM_SUCCESS) {
                CM_LOG_E("GetCertPathList fail, ret = %d", ret);
                break;
            }
        } else {
            ret = CMR_ERROR_INVALID_ARGUMENT_STORE_TYPE;
            CM_LOG_E("Invalid store");
            break;
        }

        /* create certFilelist(path + name) from every uid */
        ret = CreateCertFileList(&pathList, certFileList);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CreateCertFileList fail, ret = %d", ret);
            break;
        }
    } while (0);

    if (pathList.data != NULL) {
        CmFreePathList((struct CmMutableBlob *)pathList.data, pathList.size);
    }
    return ret;
}

static int32_t CmServiceGetSysCertInfo(const struct CmContext *context, const struct CmBlob *certUri,
    uint32_t store, struct CmBlob *certificateData, uint32_t *status)
{
    int32_t ret = CM_SUCCESS;
    struct CmMutableBlob certFileList = { 0, NULL };
    do {
        const struct UserCAProperty prop = { INIT_INVALID_VALUE, CM_ALL_USER };
        ret = CmServiceGetCertList(context, &prop, store, &certFileList);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("GetCertList failed, ret = %d", ret);
            break;
        }

        uint32_t matchIndex = CmGetMatchedCertIndex(&certFileList, certUri);
        if ((matchIndex == MAX_COUNT_CERTIFICATE) || (matchIndex == certFileList.size)) {
            CM_LOG_D("certFile of certUri don't matched");
            ret = CMR_ERROR_NOT_EXIST;
            break;
        }

        struct CertFileInfo *cFileList = (struct CertFileInfo *)certFileList.data;
        /* report the manual state from root_ca_cert_store; a uri without a
         * row there counts as enabled */
        uint32_t enable = 1;
        ret = QueryRootCaEnable((char *)cFileList[matchIndex].fileName.data,
            cFileList[matchIndex].fileName.size, &enable);
        if (ret != CM_SUCCESS) {
            /* fail open on the read path: detail queries keep working when
             * root_ca_cert_store is broken — the cert reports as enabled
             * (the set path stays hard-fail so state never silently changes) */
            CM_LOG_E("Failed to get root ca enable, ret = %d", ret);
            ret = CM_SUCCESS;
        }
        *status = (enable == 1) ? CERT_STATUS_ENABLED : CERT_STATUS_DISABLED;

        ret = CmStorageGetBuf((char *)cFileList[matchIndex].path.data,
        (char *)cFileList[matchIndex].fileName.data, certificateData); /* cert data */
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Failed to get cert data");
            break;
        }
    } while (0);

    if (certFileList.data != NULL) {
        CmFreeCertFiles((struct CertFileInfo *)certFileList.data, certFileList.size);
    }
    return ret;
}

static int32_t CmServiceGetUserCertInfo(struct CmContext *context, const struct CmBlob *certUri,
    uint32_t store, struct CmBlob *certificateData, uint32_t *status)
{
    int32_t ret = CM_SUCCESS;
    char uidPath[MAX_PATH_LEN] = { 0 };
    ret = CmServiceGetUserCertInfoCheck(context, certUri, CM_URI_TYPE_CERTIFICATE, false);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Failed to check caller and uri");
        return ret;
    }

    ret = ConstructUidPath(context, store, uidPath, MAX_PATH_LEN);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Failed to construct uidpath");
        return ret;
    }
    struct CmBlob path = {MAX_PATH_LEN, (uint8_t *)uidPath};
    struct CertFileInfo cFile = {*certUri, path};
    ret = CmStorageGetBuf(uidPath, (char *)cFile.fileName.data, certificateData); /* cert data */
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Failed to get cert data");
        return ret;
    }

    if (store == CM_SYS_CREDENTIAL_STORE) {
        *status = CERT_STATUS_ENABLED;
        return ret;
    }
    ret = CmGetCertConfigStatus((char *)cFile.fileName.data, status);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Failed to get cert status, ret = %d", ret);
        CM_FREE_PTR(certificateData->data);
        certificateData->size = 0;
        return CMR_ERROR_GET_CERT_STATUS;
    }
    return ret;
}

int32_t CmServiceGetCertInfo(struct CmContext *context, const struct CmBlob *certUri,
    uint32_t store, struct CmBlob *certificateData, uint32_t *status)
{
    if (CmCheckBlob(certUri) != CM_SUCCESS || CheckUri(certUri) != CM_SUCCESS) {
        CM_LOG_E("input params invalid");
        return CMR_ERROR_INVALID_ARGUMENT_URI;
    }

    int32_t ret = CM_SUCCESS;
    if (store == CM_SYSTEM_TRUSTED_STORE) {
        ret = CmServiceGetSysCertInfo(context, certUri, store, certificateData, status);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Failed to get system cert info");
            return ret;
        }
    } else if (store == CM_USER_TRUSTED_STORE) {
        ret = CmServiceGetUserCertInfo(context, certUri, store, certificateData, status);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Failed to get user cert info");
            return ret;
        }
    } else {
        CM_LOG_E("Invalid store");
        ret = CMR_ERROR_INVALID_ARGUMENT_STORE_TYPE;
    }
    return ret;
}

int32_t CmX509ToPEM(const X509 *x509, struct CmBlob *userCertPem)
{
    if (x509 == NULL || userCertPem == NULL) {
        CM_LOG_E("check params failed");
        return CMR_ERROR_OPENSSL_FAIL;
    }
    int32_t ret = CM_SUCCESS;
    char *pemCert = NULL;

    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) {
        CM_LOG_E("BIO_new failed!");
        return CMR_ERROR_OPENSSL_FAIL;
    }

    do {
        if (PEM_write_bio_X509(bio, (X509 *)x509) == 0) {
            CM_LOG_E("Error writing PEM");
            ret = CMR_ERROR_OPENSSL_FAIL;
            break;
        }

        long pemCertLen = BIO_get_mem_data(bio, &pemCert);
        if (pemCertLen <= 0) {
            perror("Error getting PEM data");
            ret = CMR_ERROR_OPENSSL_FAIL;
            break;
        }

        userCertPem->data = (uint8_t *)CMMalloc(pemCertLen);
        if (userCertPem->data == NULL) {
            CM_LOG_E("CMMalloc buffer failed!");
            ret = CMR_ERROR_MALLOC_FAIL;
            break;
        }
        userCertPem->size = (uint32_t)pemCertLen;
        (void)memcpy_s(userCertPem->data, userCertPem->size, pemCert, pemCertLen);
    } while (0);

    BIO_free(bio);
    return ret;
}

static int32_t TryBackupUserCert(const struct CmContext *context, const struct CmBlob *userCert,
    struct CmBlob *certUri, struct CmMutableBlob *pathBlob)
{
    uint32_t uid = 0;
    int32_t ret = CertManagerGetUidFromUri(certUri, &uid);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Get uid from uri fail");
        return ret;
    }
    struct CmContext userContext = {
        .userId = context->userId,
        .uid = uid
    };
    ret = CmBackupUserCert(&userContext, certUri, userCert);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("CmBackupUserCert fail");
        if (CmRemoveUserCert(pathBlob, certUri) != CM_SUCCESS) {
            CM_LOG_E("CmBackupUserCert fail and CmRemoveUserCert fail");
        }
        return ret;
    }
    return ret;
}

static int32_t GetUserCertNameAndPath(const struct CmContext *context, const struct CmBlob *certData,
    const struct CmBlob *certAlias, struct CertName *certName, struct CmMutableBlob *pathBlob)
{
    int32_t ret = CM_SUCCESS;
    do {
        X509 *userCertX509 = InitCertContext(certData->data, certData->size);
        if (userCertX509 == NULL) {
            CM_LOG_E("Parse X509 cert fail");
            ret = CMR_ERROR_INVALID_CERT_FORMAT;
            break;
        }

        ret = GetSubjectNameAndAlias(userCertX509, certAlias, certName->subjectName, certName->displayName);
        FreeCertContext(userCertX509);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Failed to get alias from subject name");
            break;
        }

        ret = GetObjNameFromCertData(certData, certAlias, certName->objectName, DEFAULT_FORMAT);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Failed to get object name from subject name");
            break;
        }

        ret = CmGetCertFilePath(context, CM_USER_TRUSTED_STORE, pathBlob);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Failed obtain path for store:%u", CM_USER_TRUSTED_STORE);
            break;
        }
    } while (0);
    return ret;
}

static int32_t GetCertFileHash(const struct CmBlob *certFileData, struct CmBlob *certFileHash)
{
    uint8_t certAliasData[] = "";
    struct CmBlob certAlias = { sizeof(certAliasData), certAliasData };
    // get cert file hash
    int ret = GetObjNameFromCertData(certFileData, &certAlias, certFileHash, DEFAULT_FORMAT);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("get objName from certData failed, ret = %d", ret);
    }
    return ret;
}

static int32_t CopyCertFileInfo(const struct CertFileInfo *certFile, struct CertFileInfo *dstCertFile)
{
    if (certFile == NULL || dstCertFile == NULL) {
        CM_LOG_E("params null pointer");
        return CMR_ERROR_NULL_POINTER;
    }
    dstCertFile->fileName.data = (uint8_t *)CMMalloc(certFile->fileName.size);
    if (dstCertFile->fileName.data == NULL) {
        CM_LOG_E("malloc buffer failed!");
        return CMR_ERROR_MALLOC_FAIL;
    }
    dstCertFile->fileName.size = certFile->fileName.size;

    dstCertFile->path.data = (uint8_t *)CMMalloc(certFile->path.size);
    if (dstCertFile->path.data == NULL) {
        CM_LOG_E("malloc buffer failed!");
        return CMR_ERROR_MALLOC_FAIL;
    }
    dstCertFile->path.size = certFile->path.size;

    if (memcpy_s(dstCertFile->fileName.data, certFile->fileName.size, certFile->fileName.data,
        certFile->fileName.size) != EOK) {
        CM_LOG_E("copy fileName failed!");
        return CMR_ERROR_MEM_OPERATION_COPY;
    }

    if (memcpy_s(dstCertFile->path.data, certFile->path.size, certFile->path.data, certFile->path.size) != EOK) {
        CM_LOG_E("copy path failed!");
        return CMR_ERROR_MEM_OPERATION_COPY;
    }
    return CM_SUCCESS;
}

static void FreeCertFileInfo(struct CertFileInfo *dstCertFile)
{
    if (dstCertFile == NULL) {
        CM_LOG_E("params null pointer");
        return;
    }
    if (dstCertFile->fileName.data != NULL) {
        CM_FREE_BLOB(dstCertFile->fileName);
    }
    if (dstCertFile->path.data != NULL) {
        CM_FREE_BLOB(dstCertFile->path);
    }
}

// Find duplicate user cert, ouput cert file info if found.
static int32_t FindDuplicateUserCert(const struct CmContext *context, const char *objectName,
    struct CertFileInfo *certFileInfo)
{
    if (context == NULL || objectName == NULL || certFileInfo == NULL) {
        CM_LOG_E("params null pointer");
        return CMR_ERROR_NULL_POINTER;
    }
    struct CmMutableBlob certFileList = { 0, NULL };
    const struct UserCAProperty prop = { INIT_INVALID_VALUE, CM_CURRENT_USER };
    int32_t ret = CmServiceGetCertList(context, &prop, CM_USER_TRUSTED_STORE, &certFileList);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("get cert file list failed");
        return ret;
    }
    struct CertFileInfo *cFileList = (struct CertFileInfo *)certFileList.data;
    ret = CMR_ERROR_NOT_EXIST;
    for (uint32_t i = 0; i < certFileList.size; i++) {
        struct CmBlob certData = { 0, NULL };
        ret = CmStorageGetBuf((char *)cFileList[i].path.data, (char *)cFileList[i].fileName.data, &certData);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get cert data failed");
            break;
        }
        uint8_t certFileHashData[MAX_LEN_CERT_ALIAS] = { 0 };
        struct CmBlob certFileHash = { sizeof(certFileHashData), certFileHashData };
        ret = GetCertFileHash(&certData, &certFileHash);
        CM_FREE_BLOB(certData);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get certFileHash failed");
            break;
        }
        if (strcmp((char *)certFileHashData, objectName) != 0) {
            ret = CMR_ERROR_NOT_EXIST;
            continue;
        }
        ret = CopyCertFileInfo(&cFileList[i], certFileInfo);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Copy cert file info failed");
            break;
        }
        ret = CM_SUCCESS;
        break;
    }
    if (certFileList.data != NULL) {
        CmFreeCertFiles((struct CertFileInfo *)certFileList.data, certFileList.size);
    }
    return ret;
}

// Update rdb table and backup user cert config file.
static int32_t AfterInstallUserCert(const struct AfterInstallCertProperty *afterPersistProp)
{
    int32_t ret = RdbInsertCertProperty(afterPersistProp->propertyOri);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Failed to RdbInsertCertProperty");
        return ret;
    }

    ret = TryBackupUserCert(afterPersistProp->context, afterPersistProp->userCert,
        afterPersistProp->certUri, afterPersistProp->pathBlob);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("BackupUserCert fail");
        return ret;
    }
    return ret;
}

// Storage user cert file. After that, save to rdb table and backup user cert config file.
static int32_t PersistUserCert(const struct PersistProperty *persistProp, const struct CertPropertyOri *propertyOri)
{
    int ret = CmWriteUserCert(persistProp->context, persistProp->pathBlob, persistProp->userCert,
        persistProp->objectName, persistProp->certUri);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("CertManagerWriteUserCert fail");
        return ret;
    }

    struct AfterInstallCertProperty afterInstallCertProp = {
        .propertyOri = propertyOri,
        .context = persistProp->context,
        .userCert = persistProp->userCert,
        .certUri = persistProp->certUri,
        .pathBlob = persistProp->pathBlob
    };
    ret = AfterInstallUserCert(&afterInstallCertProp);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Update rdb table and backup user cert config fail");
        return ret;
    }
    return ret;
}

// Just update user cert when there are duplicate cert.
static int32_t UpdateUserCert(const struct UpdateUserCertProperty *updateProp,
    const struct CertPropertyOri *propertyOri)
{
    // copy uri from certFileInfo
    if (memcpy_s(updateProp->certUri->data, updateProp->certUri->size, updateProp->certFileInfo->fileName.data,
        updateProp->certFileInfo->fileName.size) != EOK) {
        CM_LOG_E("Copy cert uri failed");
        return CMR_ERROR_MEM_OPERATION_COPY;
    }
    updateProp->certUri->size = updateProp->certFileInfo->fileName.size;
    // set path from certFileInfo
    struct CmMutableBlob pathBlob = {
        updateProp->certFileInfo->path.size,
        updateProp->certFileInfo->path.data,
    };
    struct CmContext certFileContext = { 0 };
    const struct CmContext *rdbContext = propertyOri->context;
    int32_t ret = CmConstructContextFromUri((const char *)updateProp->certUri->data, &certFileContext);
    if (ret == CM_SUCCESS) {
        rdbContext = &certFileContext;
    } else {
        CM_LOG_W("ConstructContextFromUri failed, ret: %d, fall back to caller context", ret);
    }
    struct CertPropertyOri updatePropertyOri = {
        .context = rdbContext,
        .uri = propertyOri->uri,
        .alias = propertyOri->alias,
        .subjectName = propertyOri->subjectName,
        .store = propertyOri->store,
        .level = propertyOri->level,
    };
    struct AfterInstallCertProperty afterPersistProp = {
        .propertyOri = &updatePropertyOri,
        .context = updateProp->context,
        .userCert = updateProp->userCert,
        .certUri = updateProp->certUri,
        .pathBlob = &pathBlob
    };
    ret = AfterInstallUserCert(&afterPersistProp);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Update rdb table and backup user cert config fail");
        return ret;
    }
    return ret;
}

static int32_t CmInstallUserCertUnlocked(const struct CmContext *context, const struct CmBlob *userCert,
    const struct CmBlob *certAlias, const uint32_t status, struct CmBlob *certUri)
{
    int32_t ret = CM_SUCCESS;
    uint8_t pathBuf[CERT_MAX_PATH_LEN] = { 0 };
    struct CmMutableBlob pathBlob = { sizeof(pathBuf), pathBuf };
    uint8_t subjectBuf[MAX_LEN_SUBJECT_NAME] = { 0 };
    struct CmBlob subjectName = { sizeof(subjectBuf), subjectBuf };
    uint8_t objectBuf[MAX_LEN_CERT_ALIAS] = { 0 };
    struct CmBlob objectName = { sizeof(objectBuf), objectBuf };
    uint8_t displayBuf[MAX_LEN_CERT_ALIAS] = { 0 };
    struct CmBlob displayName = { sizeof(displayBuf), displayBuf };
    struct CertName certName = { &displayName, &objectName, &subjectName };
    (void)status;

    ret = GetUserCertNameAndPath(context, userCert, certAlias, &certName, &pathBlob);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("GetUserCertNameAndPath fail");
        return ret;
    }
    struct CertPropertyOri propertyOri = { context, certUri, &displayName, &subjectName,
        CM_USER_TRUSTED_STORE, CM_AUTH_STORAGE_LEVEL_EL1 };

    struct CertFileInfo certFileInfo = { 0 };
    ret = FindDuplicateUserCert(context, (char *)objectBuf, &certFileInfo);
    if (ret != CM_SUCCESS) {
        CM_LOG_W("No duplicate files found");   // Should continue install user cert.
    }
    // If alias is not specified and there are duplicate user cert.
    if (strcmp("", (char *)certAlias->data) == 0 && ret == CM_SUCCESS) {
        struct UpdateUserCertProperty property = { context, userCert, certUri, &certFileInfo};
        ret = UpdateUserCert(&property, &propertyOri);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Update user cert failed, ret: %d", ret);
        }
    } else {  // If alias is specified or there are no duplicate user cert.
        struct PersistProperty property = { context, &pathBlob, userCert, &objectName, certUri};
        ret = PersistUserCert(&property, &propertyOri);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Persist user cert failed, ret: %d", ret);
        }
    }
    // Must free certFileInfo at last.
    FreeCertFileInfo(&certFileInfo);
    return ret;
}

int32_t CmInstallUserCert(const struct CmContext *context, const struct CmBlob *userCert,
    const struct CmBlob *certAlias, const uint32_t status, struct CmBlob *certUri)
{
    int32_t ret = CM_SUCCESS;

    /* The duplicate check and the write below must be one atomic step per
     * caller: hold the install lock across the whole transaction. */
    CmAcquireUserCertStoreLock();
    ret = CmInstallUserCertUnlocked(context, userCert, certAlias, status, certUri);
    CmReleaseUserCertStoreLock();
    return ret;
}

/* Parse the p7b bundle into a cert stack and check that the caller's uri
 * buffer can hold one uri per cert of the stack. */
static int32_t CmInitMultiCertStack(const struct CmBlob *userCert, const struct CmBlob *certUri,
    STACK_OF(X509) **certStack, int32_t *uriListSize)
{
    STACK_OF(X509) *stack = InitCertStackContext(userCert->data, userCert->size);
    if (stack == NULL) {
        CM_LOG_E("init certStack failed");
        return CMR_ERROR_INVALID_CERT_FORMAT;
    }
    int32_t stackSize = sk_X509_num(stack);
    // check buffer size
    uint32_t capacity = (certUri->size - sizeof(uint32_t)) / MAX_LEN_URI;
    if (stackSize < 0 || (uint32_t)stackSize > capacity) {
        CM_LOG_E("too many certs, uriListSize = %d, capacity = %u", stackSize, capacity);
        sk_X509_pop_free(stack, X509_free);
        return CMR_ERROR_MAX_CERT_COUNT_REACHED;
    }
    *certStack = stack;
    *uriListSize = stackSize;
    return CM_SUCCESS;
}

/* Install every cert of the stack in one batch. The caller must hold the
 * user cert store lock across its count decision and this whole loop; the
 * per-cert body itself runs unlocked by design (see
 * CmInstallUserCertUnlocked). */
static int32_t CmInstallCertStackUnlocked(const struct CmContext *context, STACK_OF(X509) *certStack,
    int32_t uriListSize, const struct CmBlob *certAlias, const uint32_t status, uint8_t *outData)
{
    // set uriListSize
    *((uint32_t *)outData) = (uint32_t)uriListSize;
    outData += sizeof(uint32_t);

    int32_t ret = CM_SUCCESS;
    for (uint32_t i = 0; i < (uint32_t)uriListSize; ++i) {
        struct CmBlob certPemData = { 0, NULL };
        X509 *cert = sk_X509_value(certStack, i);
        ret = CmX509ToPEM(cert, &certPemData);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmX509ToPem failed, ret = %d", ret);
            break;
        }

        // install an user cert
        struct CmBlob outUri = { MAX_LEN_URI, outData };
        ret = CmInstallUserCertUnlocked(context, &certPemData, certAlias, status, &outUri);
        if (ret != CM_SUCCESS) {
            CM_FREE_BLOB(certPemData);
            CM_LOG_E("CmInstallUserCert failed, ret = %d", ret);
            break;
        }
        CM_FREE_BLOB(certPemData);
        outData += MAX_LEN_URI;
    }
    return ret;
}

int32_t CmInstallMultiUserCert(const struct CmContext *context, const struct CmBlob *userCert,
    const struct CmBlob *certAlias, const uint32_t status, struct CmBlob *certUri)
{
    if (context == NULL || userCert == NULL || certAlias == NULL || certUri->data == NULL ||
        certUri->size < sizeof(uint32_t)) {
        CM_LOG_E("invalid argument");
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    STACK_OF(X509) *certStack = NULL;
    int32_t uriListSize = 0;
    int32_t ret = CmInitMultiCertStack(userCert, certUri, &certStack, &uriListSize);
    if (ret != CM_SUCCESS) {
        return ret;
    }

    /* The count decision and the batched installs below must be one atomic
     * step: a count check running without the lock races a concurrent
     * install and lets two batches land past the limit. The loop calls the
     * unlocked install body, the batch already holds the lock. */
    CmAcquireUserCertStoreLock();
    ret = CheckInstallMultiCertCount(context, (uint32_t)uriListSize);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("check install certs too many, ret = %d", ret);
        sk_X509_pop_free(certStack, X509_free);
        CmReleaseUserCertStoreLock();
        return ret;
    }

    ret = CmInstallCertStackUnlocked(context, certStack, uriListSize, certAlias, status,
        certUri->data);
    sk_X509_pop_free(certStack, X509_free);
    CmReleaseUserCertStoreLock();
    return ret;
}

static int32_t CmComparisonCallerIdWithUri(const struct CmContext *context,
    const struct CmBlob *certUri)
{
    struct CMUri uriObj;
    (void)memset_s(&uriObj, sizeof(uriObj), 0, sizeof(uriObj));
    if (CheckUri(certUri) != CM_SUCCESS) {
        CM_LOG_E("cert uri no end");
        return CMR_ERROR_INVALID_ARGUMENT_URI;
    }

    int32_t ret = CertManagerUriDecode(&uriObj, (char *)certUri->data);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("uri decode failed, ret = %d", ret);
        return ret;
    }

    ret = CMR_ERROR_INVALID_ARGUMENT_URI;
    do {
        if (uriObj.user == NULL) {
            CM_LOG_E("uri user invalid");
            break;
        }
        uint32_t userId = 0;
        if (CmIsNumeric(uriObj.user, strlen(uriObj.user) + 1, &userId) != CM_SUCCESS) {
            CM_LOG_E("parse string to uint32 failed.");
            break;
        }

        if (uriObj.app == NULL) {
            CM_LOG_E("uri app invalid");
            break;
        }
        uint32_t uid = 0;
        if (CmIsNumeric(uriObj.app, strlen(uriObj.app) + 1, &uid) != CM_SUCCESS) {
            CM_LOG_E("parse string to uint32 failed.");
            break;
        }

        if ((context->userId == userId) && (context->uid == uid)) {
            ret = CM_SUCCESS;
            break;
        }

        CM_LOG_E("userid(%u)/uid(%u) mismatch, uri: userid(%u)/uid(%u)", context->userId, context->uid, userId, uid);
    } while (0);

    (void)CertManagerFreeUri(&uriObj);
    return ret;
}

int32_t CmRmUserCert(const char *usrCertConfigFilepath)
{
    int32_t ret = CM_SUCCESS;
    uint8_t usrCertBackupFilePath[CERT_MAX_PATH_LEN + 1] = { 0 };
    uint32_t size = 0;

    ret = CmIsFileExist(NULL, usrCertConfigFilepath);
    if (ret != CMR_OK) {
        return CM_SUCCESS;
    }
    size = CmFileRead(NULL, usrCertConfigFilepath, 0, usrCertBackupFilePath, CERT_MAX_PATH_LEN);
    if (size == 0) {
        CM_LOG_E("CmFileRead read size 0 invalid ,fail");
        return CMR_ERROR_READ_FILE_ERROR;
    }

    ret = CmFileRemove(NULL, (const char *)usrCertBackupFilePath);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Remove cert backup file fail");
    }
    return ret;
}

int32_t CmRmSaConf(const char *usrCertConfigFilepath)
{
    int32_t ret = CM_SUCCESS;

    ret = CmFileRemove(NULL, usrCertConfigFilepath);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("CmFileRemove fail");
        return ret;
    }
    return ret;
}

int32_t CmUninstallUserCert(const struct CmContext *context, const struct CmBlob *certUri)
{
    if (CmCheckBlob(certUri) != CM_SUCCESS || CheckUri(certUri) != CM_SUCCESS) {
        CM_LOG_E("input params invalid");
        return CMR_ERROR_INVALID_ARGUMENT_URI;
    }

    int32_t ret = CM_SUCCESS;
    ASSERT_ARGS(context && certUri && certUri->data && certUri->size);
    uint8_t pathBuf[CERT_MAX_PATH_LEN] = {0};
    struct CmMutableBlob pathBlob = { sizeof(pathBuf), pathBuf };
    uint32_t store = CM_USER_TRUSTED_STORE;

    /* The rdb row, cert file and backup/config removals must be one
     * atomic step per caller: hold the user-cert store lock across the
     * whole transaction so a concurrent install, another uninstall or the
     * event cleanup cannot interleave. */
    CmAcquireUserCertStoreLock();
    do {
        ret = CmComparisonCallerIdWithUri(context, certUri);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CallerId don't match uri, ret = %d", ret);
            break;
        }

        ret = DeleteCertProperty((char *)certUri->data);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Failed delete cert: %s rdbData", (char *)certUri->data);
            break;
        }

        ret = CmGetCertFilePath(context, store, &pathBlob);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("Failed obtain path for store %d", store);
            break;
        }

        ret = CmRemoveUserCert(&pathBlob, certUri);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("RemoveUserCertFile fail, ret = %d", ret);
            break;
        }

        ret = CmRemoveBackupUserCert(context, certUri, NULL);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("CmRemoveBackupUserCert fail");
            break;
        }
    } while (0);
    CmReleaseUserCertStoreLock();
    return ret;
}

int32_t CmUninstallAllUserCert(const struct CmContext *context)
{
    uint32_t store = CM_USER_TRUSTED_STORE;
    struct CmMutableBlob pathList = { 0, NULL };
    int32_t ret = CM_SUCCESS;

    /* The directory snapshot and the per-file row/file/backup removals
     * below must be one atomic step per caller: hold the user-cert store
     * lock across the whole transaction, or an install landing mid-way
     * writes a file and rdb row the snapshot never saw and no later
     * directory traversal visits again. */
    CmAcquireUserCertStoreLock();
    do {
        ret = CmGetCertPathList(context, store, &pathList);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("GetCertPathList fail, ret = %d", ret);
            break;
        }

        if (pathList.size == 0) {
            CM_LOG_D("the user dir is empty");
            break;
        }

        ret = CmRemoveAllUserCert(context, store, &pathList);
        CmFreePathList((struct CmMutableBlob *)pathList.data, pathList.size);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("RemoveAllUserCert fail, ret = %d", ret);
            break;
        }
    } while (0);
    CmReleaseUserCertStoreLock();

    return ret;
}

int32_t CmSetStatusBackupCert(
    const struct CmContext *context, const struct CmBlob *certUri, uint32_t store, uint32_t status)
{
    int32_t ret = CM_SUCCESS;

    /* The transition writes or removes the backup and config files of a
     * user certificate: hold the user-cert store lock like the install,
     * uninstall and user-removal transactions do, or the read-cert ->
     * write-backup window interleaves a removal and leaves an orphan
     * backup and config pair for a certificate that is already gone. */
    CmAcquireUserCertStoreLock();
    do {
        if (status == CERT_STATUS_ENANLED) {
            bool needUpdate = false;
            ret = IsCertNeedBackup(context->userId, context->uid, certUri, &needUpdate);
            if (ret != CM_SUCCESS) {
                CM_LOG_E("Check cert is need update failed, ret = %d", ret);
                break;
            }
            if (needUpdate == false) {
                /* No need to update */
                break;
            }

            struct CmBlob certificateData = { 0, NULL };
            ret = CmReadCertData(store, context, certUri, &certificateData);
            if (ret != CM_SUCCESS) {
                CM_LOG_E("CmReadCertData failed, ret = %d", ret);
                ret = CM_FAILURE;
                break;
            }

            ret = CmBackupUserCert(context, certUri, &certificateData);
            if (ret != CM_SUCCESS) {
                CM_LOG_E("CmBackupUserCert failed, ret = %d", ret);
                ret = CM_FAILURE;
            }
            CM_FREE_BLOB(certificateData);
        } else if (status == CERT_STATUS_DISABLED) {
            ret = CmRemoveBackupUserCert(context, certUri, NULL);
            if (ret != CM_SUCCESS) {
                CM_LOG_E("CmRemoveBackupUserCert fail, ret = %d", ret);
            }
        }
    } while (0);
    CmReleaseUserCertStoreLock();

    return ret;
}

static int32_t GetHksAlias(const struct CmBlob *alias, struct CmBlob *huksAlias)
{
    if (alias == NULL || alias->data == NULL || huksAlias == NULL ||
        alias->size > MAX_LEN_CERT_ALIAS || huksAlias->data == NULL) {
        CM_LOG_E("input params invalid");
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    int32_t ret = CM_SUCCESS;
    uint8_t encodeBuf[MAX_LEN_BASE64URL_SHA256] = { 0 };
    struct CmBlob encodeTarget = { MAX_LEN_BASE64URL_SHA256, encodeBuf };
    if (alias->size > MAX_LEN_MAC_KEY) {
        ret = GetNameEncode(alias, &encodeTarget);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("base64urlsha256 failed");
            return ret;
        }
        if (memcpy_s(huksAlias->data, huksAlias->size, encodeTarget.data, encodeTarget.size) != EOK) {
            CM_LOG_E("memcpy_s huksAlias data failed");
            return CMR_ERROR_MEM_OPERATION_COPY;
        }
        huksAlias->size = encodeTarget.size;
    } else {
        if (memcpy_s(huksAlias->data, huksAlias->size, alias->data, alias->size) != EOK) {
            CM_LOG_E("memcpy_s huksAlias data failed");
            return CMR_ERROR_MEM_OPERATION_COPY;
        }
        huksAlias->size = alias->size;
    }
    return ret;
}

int32_t CmServiceCheckAppPermission(const struct CmContext *context, const struct CmBlob *keyUri,
    uint32_t *hasPermission, struct CmBlob *huksAlias)
{
    if (CheckUri(keyUri) != CM_SUCCESS) {
        CM_LOG_E("invalid input arguments uri");
        return CMR_ERROR_INVALID_ARGUMENT_URI;
    }
    if (CmCheckBlob(huksAlias) != CM_SUCCESS) {
        CM_LOG_E("invalid input arguments huksAlias");
        return CMR_ERROR_INVALID_ARGUMENT_HANDLE;
    }
    if (context == NULL) {
        CM_LOG_E("context is NULL");
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    uint32_t store = CM_CREDENTIAL_STORE;
    int32_t ret = CheckAndGetStore(context, keyUri, &store);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("check and get store error");
        return ret;
    }
    struct CmBlob commonUri = { 0, NULL };
    do {
        ret = CmCheckAndGetCommonUri(context, store, keyUri, &commonUri);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("check and get common uri failed, ret = %d", ret);
            break;
        }
        *hasPermission = PERMISSION_GRANTED;
        ret = GetHksAlias(&commonUri, huksAlias);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("get huksAlias failed, ret = %d", ret);
            break;
        }
    } while (0);
    
    CM_FREE_PTR(commonUri.data);
    return ret;
}

int32_t CmServiceSetCertManagerConfig(const struct CertManagerConfig *config)
{
    CM_LOG_I("enter CmServiceSetCertManagerConfig");
    if (config == NULL || config->configItems == NULL) {
        CM_LOG_E("invalid argument");
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    int32_t ret = CmServiceSetCertManagerConfigCheck(config);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("CmServiceSetCertManagerConfigCheck fail, ret = %d", ret);
        return ret;
    }

    for (uint32_t i = 0; i < config->count; i++) {
        ret = InsertOrUpdateConfig(config->configItems[i].key, config->configItems[i].value);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("InsertOrUpdateConfig fail for key:%s, ret = %d", config->configItems[i].key, ret);
            return ret;
        }
    }
    CM_LOG_I("leave CmServiceSetCertManagerConfig, result = %d", ret);
    return CM_SUCCESS;
}

static int32_t QuerySpecificConfigKeys(const struct CmBlob *keysBlob, struct CertManagerConfig *config)
{
    if (keysBlob == NULL || keysBlob->data == NULL || keysBlob->size == 0) {
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    if (keysBlob->data[keysBlob->size - 1] != '\0') {
        CM_LOG_E("query config: keysBlob not null-terminated");
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    uint32_t keyCount = 0;
    uint32_t allocSize = sizeof(struct CmConfigItem) * MAX_COUNT_CONFIG_ITEM;
    struct CmConfigItem *items = (struct CmConfigItem *)CMMalloc(allocSize);
    if (items == NULL) {
        CM_LOG_E("malloc failed");
        return CMR_ERROR_MALLOC_FAIL;
    }
    (void)memset_s(items, allocSize, 0, allocSize);

    uint32_t offset = 0;
    int32_t ret = CM_SUCCESS;
    while (offset < keysBlob->size && keyCount < MAX_COUNT_CONFIG_ITEM) {
        const char *key = (const char *)(keysBlob->data + offset);
        uint32_t keyLen = strnlen(key, keysBlob->size - offset);
        if (keyLen == 0 || keyLen >= MAX_LEN_CONFIG_KEY) {
            break;
        }
        ret = QueryConfigByKey(key, items[keyCount].value, MAX_LEN_CONFIG_VALUE);
        if (ret == CM_SUCCESS) {
            if (memcpy_s(items[keyCount].key, MAX_LEN_CONFIG_KEY, key, keyLen + 1) != EOK) {
                CM_LOG_E("memcpy_s key failed");
                CM_FREE_PTR(items);
                return CMR_ERROR_MEM_OPERATION_COPY;
            }
            keyCount++;
        } else if (ret == CMR_ERROR_NOT_FOUND) {
            /* key not found in db, skip */
            CM_LOG_D("config key not found, skip");
        } else {
            CM_LOG_E("QueryConfigByKey fail, ret = %d", ret);
            CM_FREE_PTR(items);
            return ret;
        }
        offset += keyLen + 1;
    }

    if (keyCount == 0) {
        CM_FREE_PTR(items);
    }
    config->count = keyCount;
    config->configItems = items;
    return CM_SUCCESS;
}

int32_t CmServiceGetCertManagerConfig(const struct CmBlob *keysBlob, struct CertManagerConfig *config)
{
    CM_LOG_I("enter CmServiceGetCertManagerConfig");
    if (config == NULL) {
        CM_LOG_E("invalid argument");
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    int32_t ret = CmServiceGetCertManagerConfigCheck(keysBlob);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("CmServiceGetCertManagerConfigCheck fail, ret = %d", ret);
        return ret;
    }

    /* if keysBlob is null or empty, query all config items */
    if (keysBlob == NULL || keysBlob->data == NULL || keysBlob->size == 0) {
        ret = QueryAllConfig(config);
        if (ret != CM_SUCCESS) {
            CM_LOG_E("QueryAllConfig fail, ret = %d", ret);
        }
        CM_LOG_I("leave CmServiceGetCertManagerConfig, result = %d", ret);
        return ret;
    }

    /* keys not empty, validate each key */
    ret = CmServiceGetCertManagerConfigCheckKeys(keysBlob);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("CmServiceGetCertManagerConfigCheckKeys fail, ret = %d", ret);
        return ret;
    }

    /* query specific keys */
    ret = QuerySpecificConfigKeys(keysBlob, config);
    CM_LOG_I("leave CmServiceGetCertManagerConfig, count = %u", config->count);
    return ret;
}

static int32_t GetFindCertScopeFromUserId(int32_t userId, enum CmFindCertScope *scope)
{
    if (userId == 0) {
        *scope = CM_FIND_CERT_SCOPE_GLOBAL;
    } else {
        *scope = CM_FIND_CERT_SCOPE_CURRENT_USER;
    }
    return CM_SUCCESS;
}

static int32_t GetCertDataAndStatus(const struct CertProperty *prop,
    struct FindCertInfo *info)
{
    /* construct file path: USER_CA_STORE/userId/uid/uri */
    char uidPath[CERT_MAX_PATH_LEN] = { 0 };
    if (snprintf_s(uidPath, CERT_MAX_PATH_LEN, CERT_MAX_PATH_LEN - 1,
        "%s%d/%d", USER_CA_STORE, prop->userId, prop->uid) < 0) {
        CM_LOG_E("construct uid path failed");
        return CMR_ERROR_MEM_OPERATION_PRINT;
    }

    /* read cert file data */
    struct CmBlob certData = { 0, NULL };
    int32_t ret = CmStorageGetBuf(uidPath, prop->uri, &certData);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Failed to get cert data for uri:%s", prop->uri);
        return ret;
    }

    info->certData.data = certData.data;
    info->certData.size = certData.size;

    /* get cert status */
    uint32_t status = CERT_STATUS_ENABLED;
    ret = CmGetCertConfigStatus(prop->uri, &status);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Failed to get cert status for uri:%s", prop->uri);
        CM_FREE_BLOB(certData);
        return ret;
    }
    info->state = status;

    return CM_SUCCESS;
}

static void BuildFindCertUserIds(const struct CmContext *context,
    const struct FindCertRequest *request, int32_t userIds[2], uint32_t *userIdCount)
{
    if (request->scope == CM_FIND_CERT_SCOPE_CURRENT_USER) {
        userIds[0] = (int32_t)context->userId;
        *userIdCount = 1;
    } else if (request->scope == CM_FIND_CERT_SCOPE_GLOBAL) {
        userIds[0] = 0; /* userId=0 means global */
        *userIdCount = 1;
    } else {
        /* CM_FIND_CERT_SCOPE_CURRENT_AND_GLOBAL */
        userIds[0] = (int32_t)context->userId;
        userIds[1] = 0;
        *userIdCount = 2;
    }
}

static void BuildFindCertCondition(const struct CmContext *context,
    const struct FindCertRequest *request, struct CmFindCertCondition *condition,
    int32_t userIds[2])
{
    (void)memset_s(condition, sizeof(*condition), 0, sizeof(*condition));

    /* certType: only UserCA ("c") is currently supported */
    if (request->certTypesCount > 0) {
        condition->certType = "c";
    }

    /* scope -> userId list */
    uint32_t userIdCount = 0;
    BuildFindCertUserIds(context, request, userIds, &userIdCount);
    condition->userIds = userIds;
    condition->userIdCount = userIdCount;

    /* name filter */
    if (request->name[0] != '\0') {
        condition->name = request->name;
    }

    /* certId filter */
    if (request->certId[0] != '\0') {
        condition->certId = request->certId;
    }
}

static int32_t FillFindCertInfo(const struct CertProperty *prop, struct FindCertInfo *info)
{
    if (memcpy_s(info->uri, MAX_LEN_URI, prop->uri, MAX_LEN_URI) != EOK) {
        CM_LOG_E("memcpy_s uri failed");
        return CMR_ERROR_MEM_OPERATION_COPY;
    }
    if (memcpy_s(info->alias, MAX_LEN_CERT_ALIAS, prop->alias, MAX_LEN_CERT_ALIAS) != EOK) {
        CM_LOG_E("memcpy_s alias failed");
        return CMR_ERROR_MEM_OPERATION_COPY;
    }
    if (memcpy_s(info->subjectName, MAX_LEN_SUBJECT_NAME,
        prop->subjectName, MAX_LEN_SUBJECT_NAME) != EOK) {
        CM_LOG_E("memcpy_s subjectName failed");
        return CMR_ERROR_MEM_OPERATION_COPY;
    }

    /* map certType to type field */
    info->type = CM_FIND_CERT_TYPE_USER_CA;

    /* map userId to scope */
    (void)GetFindCertScopeFromUserId(prop->userId, &info->scope);

    /* get cert data and status */
    int32_t ret = GetCertDataAndStatus(prop, info);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("GetCertDataAndStatus failed for uri:%s, skip", prop->uri);
        return ret;
    }
    return CM_SUCCESS;
}

static int32_t BuildFindCertResults(const struct CertProperty *propResults, uint32_t resultCount,
    struct FindCertInfo **outCertInfos, uint32_t *outValidCount)
{
    uint32_t allocSize = sizeof(struct FindCertInfo) * resultCount;
    struct FindCertInfo *certInfos = (struct FindCertInfo *)CMMalloc(allocSize);
    if (certInfos == NULL) {
        CM_LOG_E("malloc failed");
        return CMR_ERROR_MALLOC_FAIL;
    }
    (void)memset_s(certInfos, allocSize, 0, allocSize);

    uint32_t validCount = 0;
    int32_t ret = CM_SUCCESS;
    for (uint32_t i = 0; i < resultCount; i++) {
        int32_t fillRet = FillFindCertInfo(&propResults[i], &certInfos[validCount]);
        if (fillRet == CMR_ERROR_MEM_OPERATION_COPY) {
            ret = fillRet;
            break;
        }
        if (fillRet != CM_SUCCESS) {
            /* GetCertDataAndStatus failed, skip this entry */
            continue;
        }
        validCount++;
    }

    if (ret != CM_SUCCESS) {
        /* free already-allocated certData on error path */
        for (uint32_t j = 0; j < validCount; j++) {
            CM_FREE_BLOB(certInfos[j].certData);
        }
        CM_FREE_PTR(certInfos);
        return ret;
    }

    if (validCount == 0 && resultCount > 0) {
        CM_FREE_PTR(certInfos);
    }
    *outCertInfos = certInfos;
    *outValidCount = validCount;
    return CM_SUCCESS;
}

int32_t CmServiceFindCertificate(const struct CmContext *context,
    const struct FindCertRequest *request, struct FindCertResult *result)
{
    CM_LOG_I("enter CmServiceFindCertificate");
    if (context == NULL || request == NULL || result == NULL) {
        CM_LOG_E("invalid argument");
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    int32_t ret = CmServiceFindCertCheck(context, request);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("CmServiceFindCertCheck fail, ret = %d", ret);
        return ret;
    }

    /* build query condition */
    struct CmFindCertCondition condition;
    int32_t userIds[2] = {0};
    BuildFindCertCondition(context, request, &condition, userIds);

    /* query RDB */
    struct CertProperty *propResults = NULL;
    uint32_t propCount = 0;
    ret = QueryCertPropertyByCondition(&condition, &propResults, &propCount);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("QueryCertPropertyByCondition fail, ret = %d", ret);
        return ret;
    }

    if (propCount == 0) {
        result->count = 0;
        result->certInfos = NULL;
        CM_LOG_I("leave CmServiceFindCertificate, no results");
        return CM_SUCCESS;
    }

    uint32_t resultCount = propCount;
    if (request->countLimit > 0 && propCount > request->countLimit) {
        resultCount = request->countLimit;
    }

    uint32_t validCount = 0;
    struct FindCertInfo *certInfos = NULL;
    ret = BuildFindCertResults(propResults, resultCount, &certInfos, &validCount);
    free(propResults);
    if (ret != CM_SUCCESS) {
        return ret;
    }

    result->count = validCount;
    result->certInfos = certInfos;
    CM_LOG_I("leave CmServiceFindCertificate, count = %u", validCount);
    return CM_SUCCESS;
}
