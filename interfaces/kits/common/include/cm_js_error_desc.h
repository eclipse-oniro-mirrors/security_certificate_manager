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

#include "cm_metrics.h"

namespace OHOS::Security::CertManager {

/**
 * @brief Resolve the error description logged right before a BusinessError is
 *        thrown to JS by the certificate manager NAPI module: the @throws
 *        text documented for the calling interface and code in
 *        @ohos.security.certManager.d.ts, falling back to the code's shared
 *        text and finally to errMsg.
 *
 *        Pure lookup helper: the code and message carried by the thrown
 *        error are never modified here.
 *
 * @param metricsReport Report carrying the JS interface name to attribute the
 *                      log to; may be nullptr on paths without metrics.
 * @param errorCode     JS error code that is about to be thrown.
 * @param errMsg        Message that is actually thrown; the last-resort
 *                      description when the code has no d.ts text.
 * @param interfaceName Out-param: the interface name to log, "unknown" when
 *                      metricsReport is nullptr.
 * @return Description to log; errMsg when nothing better is known.
 */
const char *GetThrownJsErrorDescription(const CmMetricsReport *metricsReport,
    int32_t errorCode, const char *errMsg, const char *&interfaceName);

/**
 * @brief Dialog-module twin of GetThrownJsErrorDescription, resolving against
 *        the @throws annotations of @ohos.security.certManagerDialog.d.ts.
 */
const char *GetThrownDialogJsErrorDescription(const CmMetricsReport *metricsReport,
    int32_t errorCode, const char *errMsg, const char *&interfaceName);

/**
 * @brief Resolve the error description for the unified finish-time error
 *        log: the @throws text documented for the report's interface and
 *        code in the d.ts selected by the report's kind, falling back to
 *        the code's shared text and finally to a fixed placeholder (no thrown
 *        message is available at the finish point).
 * @return Description to log; never nullptr.
 */
const char *GetFinishedJsErrorDescription(const CmMetricsReport &report, int32_t errorCode);

} // namespace OHOS::Security::CertManager

#endif // CM_JS_ERROR_DESC_H
