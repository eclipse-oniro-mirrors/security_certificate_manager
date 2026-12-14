/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#ifndef CERT_MANAGER_URI_LIST_H
#define CERT_MANAGER_URI_LIST_H

#include "cm_type.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Parses the P7B install reply blob (layout: uint32 certCount followed by
 * certCount fixed-size MAX_LEN_URI entries) into a CertUriList. A count
 * that does not fit the buffer is rejected with CMR_ERROR_BUFFER_TOO_SMALL;
 * the bound is evaluated as a division so a hostile count cannot wrap the
 * count * MAX_LEN_URI multiplication and slip past the check.
 */
int32_t UnpackCertUriList(struct CertUriList *certUriList, uint8_t *inData, uint32_t dataSize);

#ifdef __cplusplus
}
#endif

#endif /* CERT_MANAGER_URI_LIST_H */
