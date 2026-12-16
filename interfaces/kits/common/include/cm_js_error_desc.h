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

#ifndef CM_JS_ERROR_DESC_H
#define CM_JS_ERROR_DESC_H

#include <cstdint>

namespace OHOS::Security::CertManager {

/**
 * @brief Fixed fallback for codes documented in neither d.ts table; used
 *        where no thrown message is available (the finish point).
 */
constexpr const char *CM_UNDOCUMENTED_JS_ERROR_DESCRIPTION =
    "no @throws description documented for this code";

/**
 * @brief Resolve the error description for a BusinessError thrown to JS by
 *        the certificate manager NAPI module: the @throws text documented
 *        for the calling interface and code in
 *        @ohos.security.certManager.d.ts, falling back to the code's shared
 *        text and finally to errMsg.
 *
 *        Pure lookup helper: the code and message carried by the thrown
 *        error are never modified here.
 *
 * @param interfaceName Calling interface, or nullptr when unknown (the
 *                      interface-specific lookup is skipped).
 * @param errorCode     JS error code that is about to be thrown.
 * @param errMsg        Message that is actually thrown; the last-resort
 *                      description when the code has no d.ts text.
 * @return Description to log; never nullptr.
 */
const char *GetThrownJsErrorDescription(const char *interfaceName, int32_t errorCode,
    const char *errMsg);

/**
 * @brief Dialog-module twin of GetThrownJsErrorDescription, resolving against
 *        the @throws annotations of @ohos.security.certManagerDialog.d.ts.
 */
const char *GetThrownDialogJsErrorDescription(const char *interfaceName, int32_t errorCode,
    const char *errMsg);

} // namespace OHOS::Security::CertManager

#endif // CM_JS_ERROR_DESC_H
