/*
 * Copyright (c) 2025-2026 Huawei Device Co., Ltd.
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

#include "cmfreeukeycertificate_fuzzer.h"

#include <cstring>
#include "cert_manager_api.h"
#include "cm_fuzz_test_common.h"
#include "cm_test_common.h"

using namespace CmFuzzTest;
namespace OHOS {
    bool DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
    {
        if (data == nullptr || size < sizeof(uint32_t)) {
            return false;
        }

        uint32_t credentialCount = (*reinterpret_cast<const uint32_t*>(data)) % 10;
        if (credentialCount == 0) {
            credentialCount = 1;
        }

        struct CredentialDetailList credentialDetailList;
        (void)memset_s(&credentialDetailList, sizeof(credentialDetailList), 0, sizeof(credentialDetailList));

        credentialDetailList.credentialCount = credentialCount;
        credentialDetailList.credential = static_cast<struct Credential *>(
            CmMalloc(sizeof(struct Credential) * credentialCount));
        if (credentialDetailList.credential == nullptr) {
            return false;
        }
        (void)memset_s(credentialDetailList.credential, sizeof(struct Credential) * credentialCount,
            0, sizeof(struct Credential) * credentialCount);

        for (uint32_t i = 0; i < credentialCount; i++) {
            credentialDetailList.credential[i].isExist = 1;
            uint32_t dataSize = static_cast<uint32_t>(size / credentialCount);
            if (dataSize > 0) {
                uint8_t *credDataBuf = static_cast<uint8_t *>(CmMalloc(dataSize));
                if (credDataBuf != nullptr) {
                    (void)memcpy_s(credDataBuf, dataSize, data + (i * dataSize), dataSize);
                    credentialDetailList.credential[i].credData.size = dataSize;
                    credentialDetailList.credential[i].credData.data = credDataBuf;
                }
            }
        }

        CmFreeUkeyCertificate(&credentialDetailList);

        return true;
    }
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::DoSomethingInterestingWithMyAPI(data, size);
    return 0;
}
