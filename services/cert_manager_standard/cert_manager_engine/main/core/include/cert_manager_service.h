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

#ifndef CERT_MANAGER_SERVICE_H
#define CERT_MANAGER_SERVICE_H

#include <openssl/ossl_typ.h>

#include "cm_type.h"

#ifdef __cplusplus
extern "C" {
#endif

struct AfterInstallCertProperty {
    const struct CertPropertyOri *propertyOri;
    const struct CmContext *context;
    const struct CmBlob *userCert;
    struct CmBlob *certUri;
    struct CmMutableBlob *pathBlob;
};

struct PersistProperty {
    const struct CmContext *context;
    struct CmMutableBlob *pathBlob;
    const struct CmBlob *userCert;
    struct CmBlob *objectName;
    struct CmBlob *certUri;
};

struct UpdateUserCertProperty {
    const struct CmContext *context;
    const struct CmBlob *userCert;
    struct CmBlob *certUri;
    struct CertFileInfo *certFileInfo;
};

int32_t CmServicInstallAppCert(
    struct CmContext *context, const struct CmAppCertParam *certParam, struct CmBlob *keyUri);

int32_t CmServiceRemoveAppCert(const struct CmContext *context, const struct CmBlob *keyUri,
    uint32_t store);

int32_t CmServiceRemoveAllAppCert(const struct CmContext *context);

int32_t CmServiceGetAppCert(const struct CmContext *context, uint32_t store,
    struct CmBlob *keyUri, struct CmBlob *certBlob);

int32_t CmServiceGrantAppCertificate(const struct CmContext *context, const struct CmBlob *keyUri,
    uint32_t appUid, struct CmBlob *authUri);

int32_t CmServiceGetAuthorizedAppList(const struct CmContext *context, const struct CmBlob *keyUri,
    struct CmAppUidList *appUidList);

int32_t CmServiceIsAuthorizedApp(const struct CmContext *context, const struct CmBlob *authUri);

int32_t CmServiceRemoveGrantedApp(const struct CmContext *context, const struct CmBlob *keyUri, uint32_t appUid);

int32_t CmServiceInit(const struct CmContext *context, const struct CmBlob *authUri,
    const struct CmSignatureSpec *spec, struct CmBlob *handle);

int32_t CmServiceUpdate(const struct CmContext *context, const struct CmBlob *handle,
    const struct CmBlob *inData);

int32_t CmServiceFinish(const struct CmContext *context, const struct CmBlob *handle,
    const struct CmBlob *inData, struct CmBlob *outData);

int32_t CmServiceAbort(const struct CmContext *context, const struct CmBlob *handle);

int32_t CmServiceGetCertList(const struct CmContext *context, const struct UserCAProperty *prop,
    uint32_t store, struct CmMutableBlob *certFileList);

int32_t CmServiceGetCertInfo(struct CmContext *context, const struct CmBlob *certUri,
    uint32_t store, struct CmBlob *certificateData, uint32_t *status);

int32_t CmX509ToPEM(const X509 *x509, struct CmBlob *userCertPem);

int32_t CmInstallUserCert(const struct CmContext *context, const struct CmBlob *userCert,
    const struct CmBlob *certAlias, const uint32_t status, struct CmBlob *certUri);

int32_t CmInstallMultiUserCert(const struct CmContext *context, const struct CmBlob *userCert,
    const struct CmBlob *certAlias, const uint32_t status, struct CmBlob *certUri);

/*
 * Acquire/release the lock that serializes multi-step user-cert state
 * transitions: the install transaction of CmInstallUserCert (duplicate
 * check -> file write -> rdb row -> backup/config), the uninstall
 * transactions of CmUninstallUserCert/CmUninstallAllUserCert (rdb row ->
 * cert file -> backup/config), the batched install of
 * CmInstallMultiUserCert (count decision -> per cert installs), the
 * backup status transition of CmSetStatusBackupCert (read cert ->
 * write backup/config, or remove backup/config) and the user-ca bulk
 * destruction run by the
 * user removed event handler in CmDeleteProcessInfo. Without it
 * concurrent callers interleave in-flight transactions and tear the
 * state: the cert file is removed while its rdb row is still written
 * afterwards, leaving orphan rows that no later dir traversal visits
 * again. Leaf lock discipline: hold no other cm engine lock (g_lock,
 * g_authMgrLock) when taking it.
 */
void CmAcquireUserCertStoreLock(void);
void CmReleaseUserCertStoreLock(void);

/*
 * Acquire/release the lock that serializes multi-step app-credential
 * state transitions: the install transaction behind CmServicInstallAppCert
 * (huks import -> cert file -> rdb row), the uninstall transactions behind
 * CmServiceRemoveAppCert/CmServiceRemoveAllAppCert (auth list -> huks key
 * -> cert file -> rdb row) and the credential destruction of the
 * user removed / package removed branches of CmDeleteProcessInfo. Without
 * it an event subscriber thread interleaves an in-flight install and
 * leaves orphan rdb rows for a removed user, or an install lands
 * mid-destruction and re-creates a credential file and huks key the event
 * just deleted. The guarded regions call huks and may take g_authMgrLock
 * (one-way nesting); never take this lock while holding the user-cert
 * store lock and vice versa.
 */
void CmAcquireAppCertStoreLock(void);
void CmReleaseAppCertStoreLock(void);

int32_t CmUninstallUserCert(const struct CmContext *context, const struct CmBlob *certUri);

int32_t CmUninstallAllUserCert(const struct CmContext *context);

/*
 * Enables or disables the backup of a user certificate: under ENABLED it
 * reads the certificate and writes the backup and config files, under
 * DISABLED it removes them. The transition takes the user-cert store lock
 * internally, callers must not hold it (or any other cm engine lock).
 */
int32_t CmSetStatusBackupCert(
    const struct CmContext *context, const struct CmBlob *certUri, uint32_t store, uint32_t status);

int32_t CmServiceCheckAppPermission(const struct CmContext *context, const struct CmBlob *keyUri,
    uint32_t *hasPermission, struct CmBlob *huksAlias);

int32_t CmServiceSetCertManagerConfig(const struct CertManagerConfig *config);

int32_t CmServiceGetCertManagerConfig(const struct CmBlob *keysBlob, struct CertManagerConfig *config);

int32_t CmServiceFindCertificate(const struct CmContext *context,
    const struct FindCertRequest *request, struct FindCertResult *result);

#ifdef __cplusplus
}
#endif

#endif /* CERT_MANAGER_SERVICE_H */