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

#include "cm_sa.h"

#include <pthread.h>
#include <unistd.h>

#include "ipc_skeleton.h"
#include "iservice_registry.h"
#include "string_ex.h"
#include "system_ability_definition.h"

#include "cert_manager.h"
#include "cm_cloud_policy_sync.h"
#include "cm_event_observer.h"
#include "cm_event_process.h"
#include "cm_log.h"
#include "cm_mem.h"
#include "cm_ipc_service.h"
#include "cm_ukey_auth_dialog_ipc_service.h"
#include "cm_ukey_auth_dialog_manager.h"
#include "cert_manager_revocation_cache.h"
#include "cert_manager_updateflag.h"
#include "cm_report_wrapper.h"
#include "cm_response.h"

namespace OHOS {
namespace Security {
namespace CertManager {
const bool REGISTER_RESULT = SystemAbility::MakeAndRegisterAbility(&CertManagerService::GetInstance());

const uint32_t MAX_MALLOC_LEN = 1 * 1024 * 1024; /* max malloc size 1 MB */
const uint32_t MAX_DELAY_TIMES = 100;
const uint32_t DELAY_INTERVAL = 200000; /* delay 200ms waiting for system event */

const std::string TASK_ID = "unload";
const uint32_t DELAY_TIME = 60000; /* delay 60000ms to unload SA */
const std::string USER_REMOVED_EVENT = "usual.event.USER_REMOVED";

constexpr int CM_IPC_THREAD_NUM = 32;

using CmIpcHandlerFuncProc = void (*)(const struct CmBlob *msg, const CmContext *context);

using CmIpcAppHandlerFuncProc = void (*)(const struct CmBlob *msg, struct CmBlob *outData,
    const CmContext *context);

using CmIpcParcelHandlerFuncProc = void (*)(uint32_t code, const struct CmBlob *msg, const CmContext *context);

struct CmParcelIpcPoint {
    CertManagerInterfaceCode msgId;
    CmIpcParcelHandlerFuncProc handler;
};

static struct CmParcelIpcPoint g_cmParcelIpcHandler[] = {
    { CM_MSG_GET_UKEY_CERTIFICATE_LIST, CmIpcServiceGetUkeyCertList },
    { CM_MSG_GET_UKEY_CERTIFICATE, CmIpcServiceGetUkeyCert },
    { CM_MSG_IMPORT_UKEY_CERTIFICATE, CmIpcServiceImportUkeyCert },
    { CM_MSG_REPORT_UKEY_AUTH_RESULT, CmIpcServiceReportUkeyAuthResult },
};

struct CmIpcPoint {
    CertManagerInterfaceCode msgId;
    CmIpcAppHandlerFuncProc handler;
};

static struct CmIpcPoint g_cmIpcHandler[] = {
    { CM_MSG_INSTALL_APP_CERTIFICATE, CmIpcServiceInstallAppCert },
    { CM_MSG_UNINSTALL_APP_CERTIFICATE, CmIpcServiceUninstallAppCert },
    { CM_MSG_UNINSTALL_ALL_APP_CERTIFICATE, CmIpcServiceUninstallAllAppCert },
    { CM_MSG_GET_APP_CERTIFICATE_LIST, CmIpcServiceGetAppCertList },
    { CM_MSG_GET_CALLING_APP_CERTIFICATE_LIST, CmIpcServiceGetCallingAppCertList },
    { CM_MSG_GET_APP_CERTIFICATE, CmIpcServiceGetAppCert },
    { CM_MSG_GET_APP_CERTIFICATE_LIST_BY_UID, CmIpcServiceGetAppCertListByUid },

    { CM_MSG_GRANT_APP_CERT, CmIpcServiceGrantAppCertificate },
    { CM_MSG_GET_AUTHED_LIST, CmIpcServiceGetAuthorizedAppList },
    { CM_MSG_CHECK_IS_AUTHED_APP, CmIpcServiceIsAuthorizedApp },
    { CM_MSG_REMOVE_GRANT_APP, CmIpcServiceRemoveGrantedApp },
    { CM_MSG_INIT, CmIpcServiceInit },
    { CM_MSG_UPDATE, CmIpcServiceUpdate },
    { CM_MSG_FINISH, CmIpcServiceFinish },
    { CM_MSG_ABORT, CmIpcServiceAbort },

    { CM_MSG_GET_USER_CERTIFICATE_LIST, CmIpcServiceGetUserCertList },
    { CM_MSG_GET_USER_CERTIFICATE_INFO, CmIpcServiceGetUserCertInfo },
    { CM_MSG_SET_USER_CERTIFICATE_STATUS, CmIpcServiceSetUserCertStatus },
    { CM_MSG_INSTALL_USER_CERTIFICATE, CmIpcServiceInstallUserCert },
    { CM_MSG_UNINSTALL_USER_CERTIFICATE, CmIpcServiceUninstallUserCert },
    { CM_MSG_UNINSTALL_ALL_USER_CERTIFICATE, CmIpcServiceUninstallAllUserCert },

    { CM_MSG_GET_CERTIFICATE_LIST, CmIpcServiceGetCertificateList },
    { CM_MSG_GET_CERTIFICATE_INFO, CmIpcServiceGetCertificateInfo },
    { CM_MSG_SET_CERTIFICATE_STATUS, CmIpcServiceSetCertStatus },
    { CM_MSG_CHECK_APP_PERMISSION, CmIpcServiceCheckAppPermission },

    { CM_MSG_SET_CERT_MANAGER_CONFIG, CmIpcServiceSetCertManagerConfig },
    { CM_MSG_GET_CERT_MANAGER_CONFIG, CmIpcServiceGetCertManagerConfig },
    { CM_MSG_SAVE_REVOCATION_CACHE, CmIpcServiceSaveRevocationCache },
    { CM_MSG_FIND_CERTIFICATE, CmIpcServiceFindCertificate },
};

static void SubscribEvent()
{
    for (uint32_t i = 0; i < MAX_DELAY_TIMES; ++i) {
        if (SystemEventObserver::SubscribeSystemEvent()) {
            CM_LOG_D("subscribe system event success, i = %u", i);
            return;
        } else {
            CM_LOG_E("subscribe system event failed %u times", i);
            usleep(DELAY_INTERVAL);
        }
    }
    CM_LOG_E("subscribe system event failed");
    return;
}

static void *SubscribEventAdapter(void *)
{
    SubscribEvent();
    return nullptr;
}

static void CmSubscribeSystemEvent()
{
    pthread_t subscribeThread;
    int32_t ret = pthread_create(&subscribeThread, nullptr, SubscribEventAdapter, nullptr);
    if (ret != 0) {
        CM_LOG_E("create thread failed, ret = %d", ret);
        return;
    }

    ret = pthread_detach(subscribeThread);
    if (ret != 0) {
        CM_LOG_E("pthread_detach failed, ret = %d", ret);
    }

    CM_LOG_D("create thread success");
}

static inline bool IsInvalidLength(uint32_t length)
{
    return (length == 0) || (length > MAX_MALLOC_LEN);
}

static int32_t ProcessMessage(uint32_t code, uint32_t outSize, const struct CmBlob &srcData, MessageParcel &reply)
{
    uint32_t parcelSize = sizeof(g_cmParcelIpcHandler) / sizeof(g_cmParcelIpcHandler[0]);
    for (uint32_t i = 0; i < parcelSize; ++i) {
        if (code != static_cast<uint32_t>(g_cmParcelIpcHandler[i].msgId)) {
            continue;
        }
        g_cmParcelIpcHandler[i].handler(code, static_cast<const struct CmBlob *>(&srcData),
            reinterpret_cast<const struct CmContext *>(&reply));
        break;
    }
    uint32_t size = sizeof(g_cmIpcHandler) / sizeof(g_cmIpcHandler[0]);
    for (uint32_t i = 0; i < size; ++i) {
        if (code != static_cast<uint32_t>(g_cmIpcHandler[i].msgId)) {
            continue;
        }
        struct CmBlob outData = { 0, nullptr };
        if (outSize != 0) {
            outData.size = outSize;
            if (outData.size > MAX_MALLOC_LEN) {
                CM_LOG_E("outData size is invalid, size:%u", outData.size);
                return CMR_ERROR_IPC_PARAM_SIZE_INVALID;
            }
            outData.data = static_cast<uint8_t *>(CmMalloc(outData.size));
            if (outData.data == nullptr) {
                CM_LOG_E("Malloc outData failed.");
                return CMR_ERROR_MALLOC_FAIL;
            }
            if (memset_s(outData.data, outData.size, 0, outData.size) != EOK) {
                CM_LOG_E("clear outData failed.");
                CM_FREE_BLOB(outData);
                return CMR_ERROR_MEM_OPERATION_COPY;
            }
        }
        g_cmIpcHandler[i].handler(static_cast<const struct CmBlob *>(&srcData), &outData,
            reinterpret_cast<const struct CmContext *>(&reply));
        CM_FREE_BLOB(outData);
        break;
    }

    return CM_SUCCESS;
}

CertManagerService::CertManagerService()
    : SystemAbility(SA_ID_KEYSTORE_SERVICE, true), registerToService_(false), runningState_(STATE_NOT_START)
{
    CM_LOG_D("CertManagerService");
}

CertManagerService::~CertManagerService()
{
    CM_LOG_D("~CertManagerService");
}

int32_t CertManagerService::Init()
{
    CM_LOG_D("CertManagerService::Init Ready to init");

    if (!registerToService_) {
        if (unloadHandler == nullptr) {
            auto runner = AppExecFwk::EventRunner::Create("unload");
            if (runner == nullptr) {
                CM_LOG_E("EventRunner create failed");
                return CMR_ERROR_SA_START_PUBLISH_FAILED;
            }
            unloadHandler = std::make_shared<AppExecFwk::EventHandler>(runner);
        }

        DelayUnload();
        /* During a UKey dialog session (WAITING_REPORT) no IPC arrives, so
         * the idle-unload timer is not reset by OnRemoteRequest; inject a
         * renewal hook so the manager's periodic keep-alive task keeps the
         * SA alive (spec §9.4). The dialog static library must not depend on
         * cm_sa.h, hence the SA side injects it. */
        CmUkeyAuthDialogManager::GetInstance().SetUnloadRenewal(
            []() { CertManagerService::GetInstance().DelayUnload(); });
        /* the cloud revocation policy sync round runs on the pool with no
         * IPC traffic either, so the same renewal injection keeps the SA
         * alive across the round (the sync module must not depend on
         * cm_sa.h, hence the injection here) */
        CmCloudPolicySyncSetUnloadRenewal(
            []() { CertManagerService::GetInstance().DelayUnload(); });
        if (!Publish(this)) {
            CM_LOG_E("CertManagerService::Init Publish Failed");
            return CMR_ERROR_SA_START_PUBLISH_FAILED;
        }
        CM_LOG_D("CertManagerService::Init Publish service success");
        registerToService_ = true;
    }

    CM_LOG_D("CertManagerService::Init success.");
    return CM_SUCCESS;
}

static int32_t GetSrcDataBody(MessageParcel &data, uint32_t size, struct CmBlob *srcData)
{
    srcData->size = size;
    srcData->data = static_cast<uint8_t *>(CmMalloc(srcData->size));
    if (srcData->data == nullptr) {
        CM_LOG_E("Malloc srcData failed.");
        return CMR_ERROR_MALLOC_FAIL;
    }
    const uint8_t *bufferData = data.ReadBuffer(static_cast<size_t>(srcData->size));
    const uint8_t *pdata;
    if (bufferData == nullptr) {
        CM_LOG_E("ReadBuffer failed.");
        pdata = static_cast<const uint8_t *>(data.ReadRawData(static_cast<size_t>(srcData->size)));
    } else {
        pdata = bufferData;
    }
    if (pdata == nullptr) {
        CM_FREE_BLOB(*srcData);
        CM_LOG_E("ReadBuffer and ReadRawData both failed.");
        return CMR_ERROR_NULL_POINTER;
    }
    if (memcpy_s(srcData->data, srcData->size, pdata, srcData->size) != EOK) {
        CM_LOG_E("copy remote data failed!");
        CM_FREE_BLOB(*srcData);
        return CMR_ERROR_MEM_OPERATION_COPY;
    }
    return CM_SUCCESS;
}

static int32_t GetSrcData(MessageParcel &data, struct CmBlob *srcData)
{
    uint32_t size = static_cast<uint32_t>(data.ReadUint32());
    if (IsInvalidLength(size)) {
        CM_LOG_E("srcData size is invalid, size:%u", size);
        return CMR_ERROR_IPC_PARAM_SIZE_INVALID;
    }
    return GetSrcDataBody(data, size, srcData);
}

/* OPEN request layout [uint32 size][remote object][buffer]: the client
 * callback stub sits before the buffer (WriteBuffer pads the tail while
 * ReadBuffer does not skip the pad, so an object must not be written after a
 * non-aligned buffer), hence OPEN parses on its own ahead of the generic
 * GetSrcData; the response is written by the handler via
 * CmSendResponse(context=reply). */
static void HandleOpenUkeyAuthDialogRequest(uint32_t code, MessageParcel &data, MessageParcel &reply)
{
    uint32_t openBlobSize = static_cast<uint32_t>(data.ReadUint32());
    if (IsInvalidLength(openBlobSize)) {
        CM_LOG_E("open dialog srcData size is invalid, size:%u", openBlobSize);
        CmSendResponse(reinterpret_cast<const struct CmContext *>(&reply),
            CMR_ERROR_IPC_PARAM_SIZE_INVALID, nullptr);
        return;
    }
    sptr<IRemoteObject> remoteCallback = data.ReadRemoteObject();
    if (remoteCallback == nullptr) {
        CM_LOG_E("open ukey dialog read remote callback null");
        CmSendResponse(reinterpret_cast<const struct CmContext *>(&reply), CMR_ERROR_NULL_POINTER, nullptr);
        return;
    }
    struct CmBlob openSrcData = { 0, nullptr };
    int32_t openRet = GetSrcDataBody(data, openBlobSize, &openSrcData);
    if (openRet != CM_SUCCESS) {
        CM_LOG_E("open dialog GetSrcDataBody failed!");
        CmSendResponse(reinterpret_cast<const struct CmContext *>(&reply), openRet, nullptr);
        return;
    }
    if (code == static_cast<uint32_t>(CM_MSG_OPEN_UKEY_AUTH_DIALOG_FOR_DRIVER)) {
        CmIpcServiceOpenUkeyAuthDialogForDriver(code, &openSrcData,
            reinterpret_cast<const struct CmContext *>(&reply), remoteCallback);
    } else {
        CmIpcServiceOpenUkeyAuthDialog(code, &openSrcData,
            reinterpret_cast<const struct CmContext *>(&reply), remoteCallback);
    }
    CM_FREE_BLOB(openSrcData);
}

int CertManagerService::OnRemoteRequest(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    struct CmContext context = { 0, 0, {0} };
    (void)CmGetProcessInfoForIPC(&context);
    CM_LOG_I("OnRemoteRequest code: %u, callingUid = %u, userId = %u", code, context.uid, context.userId);
    // this is the temporary version which comments the descriptor check
    std::u16string descriptor = CertManagerService::GetDescriptor();
    std::u16string remoteDescriptor = data.ReadInterfaceToken();
    if (descriptor != remoteDescriptor) {
        CM_LOG_E("descriptor is diff");
        return CM_SYSTEM_ERROR;
    }
    // check the code is valid
    if (code < static_cast<uint32_t>(CM_MSG_BASE) || code >= static_cast<uint32_t>(CM_MSG_MAX)) {
        CM_LOG_E("code[%u] invalid", code);
        return IPCObjectStub::OnRemoteRequest(code, data, reply, option);
    }
    DelayUnload();
    uint32_t outSize = 0;
    if (code != static_cast<uint32_t>(CM_MSG_GET_UKEY_CERTIFICATE_LIST) &&
        code != static_cast<uint32_t>(CM_MSG_GET_UKEY_CERTIFICATE) &&
        code != static_cast<uint32_t>(CM_MSG_OPEN_UKEY_AUTH_DIALOG) &&
        code != static_cast<uint32_t>(CM_MSG_OPEN_UKEY_AUTH_DIALOG_FOR_DRIVER) &&
        code != static_cast<uint32_t>(CM_MSG_REPORT_UKEY_AUTH_RESULT)) {
        outSize = static_cast<uint32_t>(data.ReadUint32());
    }
    if (code == static_cast<uint32_t>(CM_MSG_OPEN_UKEY_AUTH_DIALOG) ||
        code == static_cast<uint32_t>(CM_MSG_OPEN_UKEY_AUTH_DIALOG_FOR_DRIVER)) {
        HandleOpenUkeyAuthDialogRequest(code, data, reply);
        return NO_ERROR;
    }
    struct CmBlob srcData = { 0, nullptr };
    int32_t ret = CM_SUCCESS;
    ret = GetSrcData(data, &srcData);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("GetSrcData failed!");
        return ret;
    }
    ret = ProcessMessage(code, outSize, srcData, reply);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("process message!");
        CM_FREE_BLOB(srcData);
        return ret;
    }
    CM_FREE_BLOB(srcData);
    return NO_ERROR;
}

void CertManagerService::OnStart(const SystemAbilityOnDemandReason& startReason)
{
    CM_LOG_I("CertManagerService OnStart Begin");

    if (runningState_ == STATE_RUNNING) {
        CM_LOG_I("CertManagerService has already Started");
        /* an OnStart re-entry (an on-demand start reason arriving while
         * the SA is alive) still re-kicks the cloud policy sync round,
         * not only the first start. The single-flight gate keeps rounds
         * from stacking: a re-entry arriving while a round is still
         * queued is covered (the round reads the cloud version when it
         * starts), while a re-entry arriving while a round is already
         * running is dropped -- that round has read the cloud version
         * already, and the change the re-entry carries is only picked
         * up by the next trigger (a later re-entry, an SA restart or
         * an HSDR event) */
        CmCloudPolicySyncStart();
        return;
    }

    struct CmContext context = { 0, 0, {0} };
    int32_t ret = CertManagerInitialize();
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Failed to init CertManagerService");
        CmReport(__func__, &context, nullptr, ret);
        return;
    }
    CmSetRevocationEvictReporter(WriteRevocationEvictEvent);

    ret = Init();
    if (ret != CM_SUCCESS) {
        CM_LOG_E("Failed to publish");
        CmReport(__func__, &context, nullptr, ret);
        return;
    }

    CM_LOG_I("certmanager start reason %s", startReason.GetName().c_str());
    if (startReason.GetId() == OnDemandReasonId::COMMON_EVENT &&
        startReason.GetName() == USER_REMOVED_EVENT) {
        struct CmContext context = { 0, INVALID_VALUE, {0} };
        context.userId = static_cast<uint32_t>(startReason.GetExtraData().GetCode());
        CM_LOG_D("user remove event, userId = %u", context.userId);
        CmDeleteProcessInfo(&context);
    }

    IPCSkeleton::SetMaxWorkThreadNum(CM_IPC_THREAD_NUM);
    (void)AddSystemAbilityListener(COMMON_EVENT_SERVICE_ID);

    runningState_ = STATE_RUNNING;
    CM_LOG_I("CertManagerService start success.");

    (void)CmBackupAllSaUserCerts();

    /* cloud revocation policy sync round: fire-and-forget on the pool,
     * never blocks the startup; a post failure only logs */
    CmCloudPolicySyncStart();
}

void CertManagerService::OnAddSystemAbility(int32_t systemAbilityId, const std::string &deviceId)
{
    CM_LOG_D("systemAbilityId is %d!", systemAbilityId);
    CmSubscribeSystemEvent();
}

void CertManagerService::OnRemoveSystemAbility(int32_t systemAbilityId, const std::string& deviceId)
{
    CM_LOG_D("systemAbilityId is %d!", systemAbilityId);
}

void CertManagerService::OnStop()
{
    CM_LOG_D("CertManagerService Service OnStop");
    runningState_ = STATE_NOT_START;
    registerToService_ = false;
}

void CertManagerService::DelayUnload()
{
    auto unloadTask = []() {
        CM_LOG_D("do unload task");
        auto saManager = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
        if (saManager == nullptr) {
            CM_LOG_E("Failed to get saManager");
            return;
        }

        int32_t ret = saManager->UnloadSystemAbility(SA_ID_KEYSTORE_SERVICE);
        if (ret != ERR_OK) {
            CM_LOG_E("Failed to remove system ability");
            return;
        }
    };

    unloadHandler->RemoveTask(TASK_ID);
    unloadHandler->PostTask(unloadTask, TASK_ID, DELAY_TIME);
}

CertManagerService& CertManagerService::GetInstance()
{
    static auto instance = new CertManagerService();
    return *instance;
}
} // namespace CertManager
} // namespace Security
} // namespace OHOS
