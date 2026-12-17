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

#include "ets_ukey_auth_extension_context.h"

#include "ability_manager_client.h"
#include "ani_common_ability_result.h"
#include "ani_common_want.h"
#include "cm_log.h"
#include "ets_context_utils.h"
#include "ets_error_utils.h"
#include "ets_extension_context.h"
#include "session_info.h"
#include "window.h"

namespace OHOS {
namespace AbilityRuntime {
namespace {
constexpr const char *UKEY_AUTH_CONTEXT_CLASS_NAME =
    "@ohos.security.UkeyAuthExtensionContext.UkeyAuthExtensionContext";
constexpr const char *UKEY_AUTH_CONTEXT_CLEANER_CLASS_NAME =
    "@ohos.security.UkeyAuthExtensionContext.Cleaner";
}

EtsUkeyAuthExtensionContext *EtsUkeyAuthExtensionContext::GetEtsUkeyAuthExtensionContext(
    ani_env *env, ani_object obj)
{
    if (env == nullptr) {
        CM_LOG_E("null env");
        return nullptr;
    }
    EtsUkeyAuthExtensionContext *etsContext = nullptr;
    ani_status status = ANI_ERROR;
    ani_long etsContextLong = 0;
    if ((status = env->Object_GetFieldByName_Long(obj, "nativeExtensionContext", &etsContextLong)) != ANI_OK) {
        CM_LOG_E("status: %d", status);
        return nullptr;
    }
    etsContext = reinterpret_cast<EtsUkeyAuthExtensionContext *>(etsContextLong);
    if (etsContext == nullptr) {
        CM_LOG_E("etsContext null");
        return nullptr;
    }
    return etsContext;
}

void EtsUkeyAuthExtensionContext::TerminateSelfSync(ani_env *env, ani_object obj, ani_object callback)
{
    CM_LOG_D("TerminateSelfSync called");
    if (env == nullptr) {
        CM_LOG_E("null env");
        return;
    }
    auto etsContext = GetEtsUkeyAuthExtensionContext(env, obj);
    if (etsContext == nullptr) {
        CM_LOG_E("null etsContext");
        return;
    }
    etsContext->OnTerminateSelf(env, obj, callback);
}

void EtsUkeyAuthExtensionContext::TerminateSelfWithResultSync(
    ani_env *env, ani_object obj, ani_object abilityResult, ani_object callback)
{
    CM_LOG_D("TerminateSelfWithResultSync called");
    if (env == nullptr) {
        CM_LOG_E("null env");
        return;
    }
    auto etsContext = GetEtsUkeyAuthExtensionContext(env, obj);
    if (etsContext == nullptr) {
        CM_LOG_E("null etsContext");
        return;
    }
    etsContext->OnTerminateSelfWithResult(env, obj, abilityResult, callback);
}

void EtsUkeyAuthExtensionContext::OnTerminateSelf(ani_env *env, ani_object obj, ani_object callback)
{
    auto context = context_.lock();
    if (context == nullptr) {
        CM_LOG_E("context is nullptr");
        ani_object errObj = AbilityRuntime::EtsErrorUtil::CreateError(
            env, AbilityErrorCode::ERROR_CODE_INVALID_CONTEXT);
        AppExecFwk::AsyncCallback(env, callback, errObj, nullptr);
        return;
    }
    auto ret = context->TerminateSelf();
    AppExecFwk::AsyncCallback(env, callback,
        AbilityRuntime::EtsErrorUtil::CreateErrorByNativeErr(env, static_cast<int32_t>(ret)), nullptr);
}

void EtsUkeyAuthExtensionContext::OnTerminateSelfWithResult(
    ani_env *env, ani_object obj, ani_object abilityResult, ani_object callback)
{
    auto context = context_.lock();
    if (context == nullptr) {
        CM_LOG_E("context is nullptr");
        ani_object errObj = AbilityRuntime::EtsErrorUtil::CreateError(
            env, AbilityErrorCode::ERROR_CODE_INVALID_CONTEXT);
        AppExecFwk::AsyncCallback(env, callback, errObj, nullptr);
        return;
    }
    OHOS::AAFwk::Want want;
    int resultCode = 0;
    /* abilityResult is cross-boundary input; a parse failure must be checked
     * (aligned with the js version of OnTerminateSelfWithResult): on failure
     * report back with a parameter error; never continue reporting with
     * default values */
    if (!OHOS::AppExecFwk::UnWrapAbilityResult(env, abilityResult, resultCode, want)) {
        CM_LOG_E("parse ability result failed");
        ani_object errObj = AbilityRuntime::EtsErrorUtil::CreateError(
            env, AbilityErrorCode::ERROR_CODE_INVALID_PARAM);
        AppExecFwk::AsyncCallback(env, callback, errObj, nullptr);
        return;
    }
    auto ret = context->TerminateSelfWithResultAndReport(resultCode, want);
    AppExecFwk::AsyncCallback(env, callback,
        AbilityRuntime::EtsErrorUtil::CreateErrorByNativeErr(env, static_cast<int32_t>(ret)), nullptr);
}

bool EtsUkeyAuthExtensionContext::BindNativePtrCleaner(ani_env *env)
{
    if (env == nullptr) {
        CM_LOG_E("nullptr env");
        return false;
    }
    ani_class cleanerCls;
    ani_status status = env->FindClass(UKEY_AUTH_CONTEXT_CLEANER_CLASS_NAME, &cleanerCls);
    if (ANI_OK != status) {
        CM_LOG_E("Not found Cleaner. status:%d.", status);
        return false;
    }
    std::array methods = {
        ani_native_function { "clean", nullptr, reinterpret_cast<void *>(EtsUkeyAuthExtensionContext::Clean) },
    };
    if ((status = env->Class_BindNativeMethods(cleanerCls, methods.data(), methods.size())) != ANI_OK
        && status != ANI_ALREADY_BINDED) {
        CM_LOG_E("status: %d", status);
        return false;
    }
    return true;
}

void EtsUkeyAuthExtensionContext::Clean(ani_env *env, ani_object object)
{
    /* receiver is the Cleaner instance registered by the ETS context constructor;
     * the native pointer lives in the Cleaner's own targetPtr field
     * (@ohos.security.UkeyAuthExtensionContext.ats) */
    ani_long ptr = 0;
    if (ANI_OK != env->Object_GetFieldByName_Long(object, "targetPtr", &ptr)) {
        return;
    }

    if (ptr != 0) {
        delete reinterpret_cast<EtsUkeyAuthExtensionContext *>(ptr);
        ptr = 0;
    }
}

/* Tail assembly: workContext weak-pointer attachment + Cleaner binding + base
 * context construction + global-reference Bind (split out of
 * CreateEtsUkeyAuthExtensionContext to cap function line count) */
static bool AttachEtsContextBaseAndRef(ani_env *env, ani_class &cls, ani_object &contextObj,
    const std::shared_ptr<UkeyAuthExtensionContext> &context)
{
    auto workContext = new (std::nothrow) std::weak_ptr<UkeyAuthExtensionContext>(context);
    if (workContext == nullptr) {
        CM_LOG_E("null workContext");
        return false;
    }
    if (!ContextUtil::SetNativeContextLong(env, contextObj, (ani_long)workContext)) {
        CM_LOG_E("SetNativeContextLong failed");
        delete workContext;
        return false;
    }
    if (!EtsUkeyAuthExtensionContext::BindNativePtrCleaner(env)) {
        CM_LOG_E("BindNativePtrCleaner failed");
        delete workContext;
        return false;
    }
    OHOS::AbilityRuntime::ContextUtil::CreateEtsBaseContext(env, cls, contextObj, context);
    OHOS::AbilityRuntime::CreateEtsExtensionContext(env, cls, contextObj, context, context->GetAbilityInfo());
    ani_ref *contextGlobalRef = new (std::nothrow) ani_ref;
    if (contextGlobalRef == nullptr) {
        CM_LOG_E("new contextGlobalRef failed");
        delete workContext;
        return false;
    }
    if (env->GlobalReference_Create(contextObj, contextGlobalRef) != ANI_OK) {
        CM_LOG_E("GlobalReference_Create failed");
        delete contextGlobalRef;
        delete workContext;
        return false;
    }
    context->Bind(contextGlobalRef);
    return true;
}

ani_object CreateEtsUkeyAuthExtensionContext(ani_env *env,
    std::shared_ptr<UkeyAuthExtensionContext> context)
{
    CM_LOG_D("called");
    ani_class cls = nullptr;
    ani_status status = ANI_ERROR;
    ani_method method = nullptr;
    ani_object contextObj = nullptr;
    if ((status = env->FindClass(UKEY_AUTH_CONTEXT_CLASS_NAME, &cls)) != ANI_OK) {
        CM_LOG_E("status: %d", status);
        return nullptr;
    }
    if ((status = env->Class_FindMethod(cls, "<ctor>", "l:", &method)) != ANI_OK) {
        CM_LOG_E("status: %d", status);
        return nullptr;
    }
    auto etsContext = std::make_unique<EtsUkeyAuthExtensionContext>(context);
    /* if Object_New fails, the ctor never completed and no Cleaner is
     * registered, so the unique_ptr frees the pointer on this path only */
    if ((status = env->Object_New(cls, method, &contextObj,
        reinterpret_cast<ani_long>(etsContext.get()))) != ANI_OK) {
        CM_LOG_E("status: %d", status);
        return nullptr;
    }
    /* ctor stored the pointer and registered the Cleaner: hand over
     * ownership, the Cleaner is the sole deleter (upstream
     * CreateEtsUIExtensionContext pattern) */
    etsContext.release();
    std::array functions = {
        ani_native_function { "terminateSelfSync", nullptr,
            reinterpret_cast<ani_int *>(EtsUkeyAuthExtensionContext::TerminateSelfSync) },
        ani_native_function { "terminateSelfWithResultSync", nullptr,
            reinterpret_cast<ani_int *>(EtsUkeyAuthExtensionContext::TerminateSelfWithResultSync) },
    };
    if ((status = env->Class_BindNativeMethods(cls, functions.data(), functions.size())) != ANI_OK
        && status != ANI_ALREADY_BINDED) {
        CM_LOG_E("BindNativeMethods status: %d", status);
        return nullptr;
    }
    if (!AttachEtsContextBaseAndRef(env, cls, contextObj, context)) {
        return nullptr;
    }
    return contextObj;
}
} // namespace AbilityRuntime
} // namespace OHOS
