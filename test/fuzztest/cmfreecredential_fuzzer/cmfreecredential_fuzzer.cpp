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

#include "cmfreecredential_fuzzer.h"

#include <cstring>
#include "cert_manager_api.h"
#include "cm_fuzz_test_common.h"
#include "cm_test_common.h"

using namespace CmFuzzTest;
namespace OHOS {
    bool DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
    {
        if (data == nullptr || size < sizeof(struct Credential)) {
            return false;
        }

        struct Credential credential;
        (void)memset_s(&credential, sizeof(credential), 0, sizeof(credential));

        credential.isExist = 1;
        credential.certNum = 1;
        credential.keyNum = 1;

        uint32_t dataSize = static_cast<uint32_t>(size);
        if (size > MAX_LEN_CERTIFICATE_CHAIN) {
            dataSize = MAX_LEN_CERTIFICATE_CHAIN;
        }
        uint8_t *credDataBuf = static_cast<uint8_t *>(CmMalloc(dataSize));
        if (credDataBuf == nullptr) {
            return false;
        }
        (void)memcpy_s(credDataBuf, dataSize, data, dataSize);
        credential.credData.size = dataSize;
        credential.credData.data = credDataBuf;

        CmFreeCredential(&credential);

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
