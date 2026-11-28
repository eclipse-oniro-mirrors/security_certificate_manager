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

#include "ukey_auth_extension_context.h"

#include "ability_manager_client.h"
#include "cm_log.h"
#include "ukey_auth_report_client.h"
#ifdef SUPPORT_SCREEN
#include "window.h"
#endif // SUPPORT_SCREEN

namespace OHOS {
namespace AbilityRuntime {
namespace {

void ReportToCertManager(const std::string &requestId, int32_t resultCode)
{
    if (requestId.empty()) {
        CM_LOG_E("requestId is empty, skip report");
        return;
    }
    int32_t ret = ReportUkeyAuthResultViaIpc(requestId, resultCode);
    CM_LOG_I("ReportUkeyAuthResultViaIpc resultCode=%d, ret=%d", resultCode, ret);
}
} // namespace

void UkeyAuthExtensionContext::SetSessionInfo(const sptr<AAFwk::SessionInfo> &sessionInfo,
    const std::string &requestId)
{
    /* both members identify the same dialog session and are consumed as a pair by
     * TerminateSelf*: swap them in one critical section so a concurrent reader can
     * never observe a mixed (new sessionInfo, old requestId) state */
    std::lock_guard<std::mutex> lock(sessionInfoMutex_);
    sessionInfo_ = sessionInfo;
    requestId_ = requestId;
}

ErrCode UkeyAuthExtensionContext::TerminateSelf()
{
    CM_LOG_D("begin");
    std::string requestId;
    {
        /* snapshot under the lock, then report outside it: this runs on a worker
         * thread and must not hold the lock across IPC, while a concurrent
         * foreground swap on the main runner may retire the shared members */
        std::lock_guard<std::mutex> lock(sessionInfoMutex_);
        requestId = requestId_;
    }
    ReportToCertManager(requestId, 0);
    return UIExtensionContext::TerminateSelf();
}

ErrCode UkeyAuthExtensionContext::TerminateSelfWithResultAndReport(int32_t resultCode, const AAFwk::Want &want)
{
    CM_LOG_D("begin");
    std::string requestId;
    sptr<AAFwk::SessionInfo> sessionInfo;
    {
        /* take the pair in one shot; the local sptr keeps a strong reference, so the
         * session object outlives a concurrent swap on the main runner */
        std::lock_guard<std::mutex> lock(sessionInfoMutex_);
        requestId = requestId_;
        sessionInfo = sessionInfo_;
    }
    ReportToCertManager(requestId, resultCode);
    ErrCode err = AAFwk::AbilityManagerClient::GetInstance()->TransferAbilityResultForExtension(
        GetToken(), resultCode, want);
    if (err != ERR_OK) {
        CM_LOG_E("TransferAbilityResultForExtension failed, err = %d", err);
        // UkeyAuth terminates only when the result is delivered; a failed transfer surfaces the error to the caller.
        return err;
    }
#ifdef SUPPORT_SCREEN
    auto uiWindow = GetWindow();
    if (uiWindow == nullptr) {
        CM_LOG_E("null uiWindow");
        return AAFwk::INVALID_PARAMETERS_ERR;
    }
    auto ret = uiWindow->TransferAbilityResult(resultCode, want);
    if (ret != Rosen::WMError::WM_OK) {
        CM_LOG_E("TransferAbilityResult to window failed, ret = %d", ret);
        return AAFwk::INVALID_PARAMETERS_ERR;
    }
#endif // SUPPORT_SCREEN
    err = AAFwk::AbilityManagerClient::GetInstance()->TerminateUIExtensionAbility(sessionInfo);
    if (err != ERR_OK) {
        CM_LOG_E("TerminateUIExtensionAbility failed, err = %d", err);
    }
    return err;
}
} // namespace AbilityRuntime
} // namespace OHOS
