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

#include "cmgetx509subjectnamelongformat_fuzzer.h"

#include "cm_fuzz_test_common.h"
#include "cm_test_common.h"
#include "cm_x509.h"

using namespace CmFuzzTest;
namespace OHOS {
    static const uint32_t OUT_BUF_MAX_SIZE = 1025;

    bool DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
    {
        if (data == nullptr || size == 0) {
            return false;
        }

        CertmanagerTest::MockHapToken mockHap;
        X509 *x509Cert = InitCertContext(data, static_cast<uint32_t>(size));
        if (x509Cert == nullptr) {
            return false;
        }

        char outBuf[OUT_BUF_MAX_SIZE] = {0};
        (void)GetX509SubjectNameLongFormat(x509Cert, outBuf, OUT_BUF_MAX_SIZE);

        FreeCertContext(x509Cert);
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
