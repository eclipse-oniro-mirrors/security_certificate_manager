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

#ifndef CM_NAPI_DIALOG_COMMON_H
#define CM_NAPI_DIALOG_COMMON_H

#include <string>

#include "napi/native_api.h"
#include "napi/native_node_api.h"
#include "cm_napi_dialog_callback.h"

#include "cm_napi_open_dialog.h"
#include "cm_mem.h"
#include "cm_type.h"
#include "cm_dialog_api_common.h"

namespace CMNapi {
using namespace OHOS::Security::CertManager::Dialog;

CM_HIDDEN_INLINE const std::string BUSINESS_ERROR_PROPERTY_CODE = "code";
CM_HIDDEN_INLINE const std::string BUSINESS_ERROR_PROPERTY_MESSAGE = "message";
static const int32_t RESULT_NUMBER = 2;

void StartUIExtensionAbility(std::shared_ptr<CmUIExtensionRequestContext> asyncContext,
    OHOS::AAFwk::Want& want, std::shared_ptr<CmUIExtensionCallback> uiExtCallback);
void StartUIAbility(std::shared_ptr<CmUIExtensionRequestContext> asyncContext,
    OHOS::AAFwk::Want& want, std::shared_ptr<CmUIExtensionCallback> uiExtCallback);
bool ParseCmUIAbilityContextReq(
    napi_env env, const napi_value& obj, std::shared_ptr<OHOS::AbilityRuntime::AbilityContext>& abilityContext);
napi_value ParseUint32(napi_env env, napi_value object, uint32_t &store);
napi_value ParseBoolean(napi_env env, napi_value object, bool &status);
int32_t ParseString(napi_env env, napi_value object, CmBlob *&blob);
int32_t ParseStringArray(napi_env env, napi_value object, std::vector<std::string> &stringVector);
napi_value GetUint8ArrayToBase64Str(napi_env env, napi_value object, std::string &certArray);
int32_t ParseListUint8Array(napi_env env, napi_value object, std::vector<std::string> &base64Vector);
napi_value GetCertTypeArray(napi_env env, napi_value object, std::vector<int32_t> &certTypes);

void ThrowError(napi_env env, int32_t errorCode, const std::string errMsg,
    OHOS::Security::CertManager::CmMetricsReport *metricsReport = nullptr);
void ThrowBusinessError(napi_env env, int32_t errorCode,
    OHOS::Security::CertManager::CmMetricsReport *metricsReport = nullptr);
napi_value GenerateBusinessError(napi_env env, int32_t errorCode,
    OHOS::Security::CertManager::CmMetricsReport *metricsReport = nullptr);

void GeneratePromise(napi_env env, napi_deferred deferred, int32_t resultCode,
    napi_value *result, int32_t length);
int32_t GetCallerLabelNameFromContext(
    const std::shared_ptr<CmUIExtensionRequestContext> &asyncContext);

bool IsParamNull(napi_env env, napi_value obj);

int32_t CheckSyscapReturnVoid(napi_env env, napi_value *result);

int32_t CheckSyscapThrowError(napi_env env);

inline napi_value GetInt32(napi_env env, int32_t value)
{
    napi_value result = nullptr;
    NAPI_CALL(env, napi_create_int32(env, value, &result));
    return result;
}
}  // namespace CertManagerNapi

#endif
