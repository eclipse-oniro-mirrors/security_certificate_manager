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

#include "cmgetcertstorepath_fuzzer.h"

#include "cert_manager_api.h"
#include "cm_fuzz_test_common.h"
#include "cm_test_common.h"

using namespace CmFuzzTest;
namespace OHOS {
    static const uint32_t PATH_MAX_LEN = 256;
    static const uint32_t CERT_TYPE_COUNT = 4;

    bool DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
    {
        uint32_t minSize = sizeof(uint32_t) * 2;
        uint8_t *myData = nullptr;
        if (!CopyMyData(data, size, minSize, &myData)) {
            return false;
        }

        uint32_t remainSize = static_cast<uint32_t>(size);
        uint32_t offset = 0;

        uint32_t certType = 0;
        if (!GetUintFromBuffer(myData, &remainSize, &offset, &certType)) {
            CmFree(myData);
            return false;
        }

        uint32_t userId = 0;
        if (!GetUintFromBuffer(myData, &remainSize, &offset, &userId)) {
            CmFree(myData);
            return false;
        }

        char path[PATH_MAX_LEN] = {0};
        uint32_t pathLen = PATH_MAX_LEN;

        CertmanagerTest::MockHapToken mockHap;
        (void)CmGetCertStorePath(static_cast<enum CmCertType>(certType % CERT_TYPE_COUNT), userId, path, pathLen);

        CmFree(myData);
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
