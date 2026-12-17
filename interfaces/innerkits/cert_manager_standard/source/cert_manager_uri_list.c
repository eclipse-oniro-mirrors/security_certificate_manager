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

#include "cert_manager_uri_list.h"

#include "cm_log.h"
#include "cm_mem.h"
#include "securec.h"

int32_t UnpackCertUriList(struct CertUriList *certUriList, uint8_t *inData, uint32_t dataSize)
{
    if (certUriList == NULL || inData == NULL || dataSize < sizeof(uint32_t)) {
        CM_LOG_E("invalid argument");
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    uint8_t *data = inData;
    uint32_t certCount = 0;
    /* the reply buffer is byte-aligned IPC data: read the count field with
     * memcpy to avoid unaligned access and type punning on a uint32_t* cast */
    if (memcpy_s(&certCount, sizeof(certCount), data, sizeof(certCount)) != EOK) {
        CM_LOG_E("memory copy failed");
        return CMR_ERROR_MEM_OPERATION_COPY;
    }
    if (certCount > (dataSize - sizeof(uint32_t)) / MAX_LEN_URI) {
        CM_LOG_E("buffer size too small");
        return CMR_ERROR_BUFFER_TOO_SMALL;
    }
    data += sizeof(uint32_t);
    certUriList->certCount = certCount;

    uint32_t uriListSize = (sizeof(struct CmBlob) + MAX_LEN_URI) * certCount;
    struct CmBlob *uriList = (struct CmBlob *)CmMalloc(uriListSize);
    if (uriList == NULL) {
        CM_LOG_E("memory operation failed");
        return CMR_ERROR_MALLOC_FAIL;
    }
    (void)memset_s(uriList, uriListSize, 0, uriListSize);

    uint8_t *uriData = (uint8_t *)uriList + (sizeof(struct CmBlob) * certCount);

    if (memcpy_s(uriData, MAX_LEN_URI * certCount, data, MAX_LEN_URI * certCount) != EOK) {
        CM_LOG_E("memory copy failed");
        CM_FREE_PTR(uriList);
        return CMR_ERROR_MEM_OPERATION_COPY;
    }
    for (uint32_t i = 0; i < certCount; ++i) {
        uriList[i].data = uriData;
        uriList[i].size = MAX_LEN_URI;
        uriData += MAX_LEN_URI;
    }
    certUriList->uriList = uriList;
    return CM_SUCCESS;
}
