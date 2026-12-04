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

#include "cmgetukeycert_fuzzer.h"

#include "cert_manager_api.h"
#include "cm_fuzz_test_common.h"
#include "cm_test_common.h"

using namespace CmFuzzTest;
namespace OHOS {
    static const uint32_t CERT_PURPOSE_COUNT = 4;
    bool DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
    {
        uint32_t minSize = sizeof(struct CmBlob) + sizeof(struct UkeyInfo);
        uint8_t *myData = nullptr;
        if (!CopyMyData(data, size, minSize, &myData)) {
            return false;
        }

        uint32_t remainSize = static_cast<uint32_t>(size);
        uint32_t offset = 0;

        struct CmBlob keyUri = { 0, nullptr };
        if (!GetCmBlobFromBuffer(myData, &remainSize, &offset, &keyUri)) {
            CmFree(myData);
            return false;
        }

        struct UkeyInfo ukeyInfo;
        ukeyInfo.certPurpose = static_cast<enum CmCertificatePurpose>(
            (remainSize > 0) ? (myData[offset] % CERT_PURPOSE_COUNT) : 0);

        struct CredentialDetailList credentialDetailList = { 0, nullptr };

        CertmanagerTest::MockHapToken mockHap;
        (void)CmGetUkeyCert(&keyUri, &ukeyInfo, &credentialDetailList);

        if (credentialDetailList.credential != nullptr) {
            CmFreeUkeyCertificate(&credentialDetailList);
        }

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
