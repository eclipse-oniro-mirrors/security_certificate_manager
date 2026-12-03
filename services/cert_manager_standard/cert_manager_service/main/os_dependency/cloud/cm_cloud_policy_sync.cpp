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

#include "cm_cloud_policy_sync.h"

#include <atomic>
#include <cstdint>
#include <string>

#include "cert_manager_thread_pool.h"
#include "cm_cert_status_event.h"
#include "cm_cloud_policy_store.h"
#include "cm_cloud_setting_helper.h"
#include "cm_cloud_zip.h"
#include "cm_hsdr_client.h"
#include "cm_log.h"
#include "cm_mem.h"
#include "cm_type.h"

namespace {
/* the injected idle-unload renewal hook (see the header contract); a
 * null hook turns the renewals into no-ops, which is the module test
 * shape or a SA that has not injected one */
std::function<void()> g_unloadRenewal;

/* single-flight gate over the posted round: the round is triggered
 * from several places now (the SA OnStart and the HSDR_EVENT common
 * event), and the store and zip writers serialize their staging
 * through the fixed tmp dir name, so at most one round may be queued
 * or running at any time; an exchange(true) that observes the gate
 * already held absorbs the trigger, and the holder clears the gate
 * when its round ends or its post is rejected */
std::atomic_bool g_syncRoundInFlight{false};

/* the posted round needs no delay: the pool only takes it off the SA
 * startup path */
constexpr uint32_t SYNC_TASK_POST_DELAY_MS = 0;

void RenewUnloadTimer(void)
{
    if (g_unloadRenewal != nullptr) {
        g_unloadRenewal();
    }
}

/*
 * Stage the round's bundle: a fresh empty staging dir, then the HSDR
 * fetch and the whitelisted extraction into it. The archive blob is
 * freed on every path. CMR codes only.
 */
int32_t FetchAndExtractCloudPolicy(void)
{
    if (CmCloudStorePrepareTmpDir() != CM_SUCCESS) {
        CM_LOG_E("prepare cloud staging directory failed");
        return CMR_ERROR;
    }
    struct CmBlob zipBlob = { 0, nullptr };
    int32_t ret = CmHsdrFetchCloudZip(CLOUD_POLICY_SCENE, zipBlob);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("fetch cloud policy zip failed, ret = %d", ret);
        return ret;
    }
    ret = CmCloudZipExtractWhitelisted(&zipBlob, CLOUD_POLICY_SCENE.zipMember,
        CmCloudStoreTmpDirPath());
    /* the archive bytes are consumed by the extraction; released here on
     * both outcomes so no step after the fetch leaks them */
    CM_FREE_BLOB(zipBlob);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("extract cloud policy zip member failed, ret = %d", ret);
        return ret;
    }
    return CM_SUCCESS;
}

/*
 * Publish the staged member into the forceCheck directory under the
 * scene's published file name and mode, then store the version string
 * only after the file replacement: any failure above leaves the old
 * version in place, so the next SA start re-runs the round against
 * the same cloud version (idempotent convergence). CMR codes only.
 */
int32_t PublishCloudPolicy(const std::string &cloudVersion)
{
    const std::string stagedMember =
        std::string(CmCloudStoreTmpDirPath()) + "/" + CLOUD_POLICY_SCENE.zipMember;
    int32_t ret = CmCloudStorePublishFile(stagedMember, CLOUD_POLICY_SCENE.destFile,
        CLOUD_POLICY_SCENE.destMode);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("publish cloud policy file failed, ret = %d", ret);
        return ret;
    }
    ret = CmCloudStoreWriteVersion(cloudVersion);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("write cloud policy version failed, ret = %d", ret);
    }
    return ret;
}
} // namespace

#ifdef CM_TEST_API_ENABLE
namespace {
/* test seam for the final event publish: cm_module_test links
 * cm_cert_status_event.cpp, which defines the exported
 * CmPublishForceCheckPolicyUpdatedEvent, so a test symbol stub would be
 * a duplicate definition in that binary; the module test installs its
 * recorder through the exported *ForTest setter instead. Production
 * builds do not define the macro and carry none of this. */
int32_t (*g_publishEventForTest)(void) = nullptr;
} // namespace

void CmCloudPolicySyncSetEventPublisherForTest(int32_t (*publisher)(void))
{
    g_publishEventForTest = publisher;
}
#endif /* CM_TEST_API_ENABLE */

void CmCloudPolicySyncSetUnloadRenewal(std::function<void()> renewal)
{
    g_unloadRenewal = std::move(renewal);
}

void CmCloudPolicySyncStart(void)
{
    /* renew once up front so the idle-unload timer cannot fire between
     * the trigger and the pool worker picking the round up */
    RenewUnloadTimer();
    /* single-flight: a trigger arriving while a round is queued or
     * running is absorbed (the running round already reflects the
     * newest cloud state the gate will re-read), then the round goes
     * to the pool fire-and-forget; a post failure only logs, releases
     * the gate and never affects the caller */
    if (g_syncRoundInFlight.exchange(true)) {
        CM_LOG_I("cloud policy sync round already in flight, trigger absorbed");
        return;
    }
    int32_t ret = CmThreadPoolPost(
        []() {
            CmCloudPolicySyncTask();
            g_syncRoundInFlight.store(false);
        },
        SYNC_TASK_POST_DELAY_MS);
    if (ret != CM_SUCCESS) {
        CM_LOG_E("post cloud policy sync task failed, ret = %d", ret);
        g_syncRoundInFlight.store(false);
    }
}

void CmCloudPolicySyncTask(void)
{
    /* renew the timer at entry and at exit: the round runs on a pool
     * worker with no IPC traffic to reset it, so without these renewals
     * the SA could be torn down mid-round */
    RenewUnloadTimer();

    /* every failure below ends the round quietly: no fault reporting,
     * no retry, the next SA start walks the whole round again */

    /* the store seeding -- the forceCheck directory and the preset
     * policy file -- belongs to the init boot jobs of the service cfg;
     * the round prepares only its own version counter, and a failure
     * ends it quietly with nothing published yet */
    if (CmCloudStorePrepareVersionFile() != CM_SUCCESS) {
        CM_LOG_E("prepare cloud version file failed");
        return;
    }

    std::string localVersion = "0";
    /* ReadVersion never fails: a missing, empty or malformed version.cfg
     * reads as "0" and keeps the gate honest, and the hard IO problems
     * surface at write/publish time, so there is no defensive branch */
    (void)CmCloudStoreReadVersion(localVersion);

    std::string cloudVersion = "";
    int32_t ret = CmCloudQuerySettingVersion(cloudVersion);
    if (ret != CM_SUCCESS) {
        /* fail-closed and quiet: no settings row (yet) means no cloud
         * push to apply, not a fault */
        CM_LOG_I("no cloud policy version to sync, ret = %d, local version = %s",
            ret, localVersion.c_str());
        return;
    }

    if (!CmCloudVersionNeedsSync(cloudVersion, localVersion)) {
        /* the steady state or a cloud rollback: the published policy
         * holds the advertised version or orders above it, so the
         * local policy stays */
        CM_LOG_I("cloud policy already up to date, cloud version = %s, local version = %s",
            cloudVersion.c_str(), localVersion.c_str());
        return;
    }

    /* clear whatever a previously interrupted round left staged, then
     * FetchAndExtractCloudPolicy recreates the staging directory empty
     * for this download; on any failure below the staged remains are
     * cleared again so the next round starts clean */
    if (CmCloudStoreCleanupTmpDir() != CM_SUCCESS) {
        CM_LOG_E("clean cloud staging directory failed");
        return;
    }
    if (FetchAndExtractCloudPolicy() != CM_SUCCESS) {
        (void)CmCloudStoreCleanupTmpDir();
        return;
    }
    if (PublishCloudPolicy(cloudVersion) != CM_SUCCESS) {
        (void)CmCloudStoreCleanupTmpDir();
        return;
    }

    (void)CmCloudStoreCleanupTmpDir();

    /* best-effort notification of the force-check readers: the policy is
     * already published and versioned, a dropped event must not roll
     * the round back */
#ifdef CM_TEST_API_ENABLE
    if (g_publishEventForTest != nullptr) {
        (void)g_publishEventForTest();
    } else {
        (void)CmPublishForceCheckPolicyUpdatedEvent();
    }
#else
    (void)CmPublishForceCheckPolicyUpdatedEvent();
#endif

    RenewUnloadTimer();
}
