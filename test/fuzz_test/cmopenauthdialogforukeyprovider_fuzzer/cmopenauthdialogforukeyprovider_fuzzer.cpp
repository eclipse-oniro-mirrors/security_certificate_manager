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

#include "cmopenauthdialogforukeyprovider_fuzzer.h"

#include "cert_manager_api.h"
#include "cm_dialog_api.h"
#include "cm_fuzz_test_common.h"
#include "cm_test_common.h"
#include "cm_ukey_dialog_common.h"

namespace {
/* Covers the legal boundary (256 chars + NUL = 257) and the over-long rejection branch (> 257, spec v4.1 D24) */
const uint32_t MAX_ABILITY_NAME_LEN = OHOS::Security::CertManager::CM_UKEY_ABILITY_NAME_MAX_LEN + 2;
const uint32_t MAX_KEY_URI_LEN = 4096;

void DummyCallback(int32_t resultCode, void *userData)
{
    (void)resultCode;
    (void)userData;
}
}

using namespace CmFuzzTest;
namespace OHOS {
    bool DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
    {
        /* fuzz layout: [4B abilityType][4B timeout][abilityName][keyUri][customData bytes] */
        uint32_t abilityType = 0;
        uint32_t timeout = 0;
        const uint8_t *payload = data;
        size_t payloadSize = size;
        if (size >= 8) {
            if (memcpy_s(&abilityType, sizeof(abilityType), data, sizeof(abilityType)) != EOK) {
                return false;
            }
            if (memcpy_s(&timeout, sizeof(timeout), data + 4, sizeof(timeout)) != EOK) {
                return false;
            }
            payload = data + 8;
            payloadSize = size - 8;
        }

        uint32_t abilityNameSize = (payloadSize > MAX_ABILITY_NAME_LEN) ? MAX_ABILITY_NAME_LEN :
            static_cast<uint32_t>(payloadSize);
        size_t restSize = payloadSize - abilityNameSize;
        uint32_t keyUriSize = (restSize > MAX_KEY_URI_LEN) ? MAX_KEY_URI_LEN :
            static_cast<uint32_t>(restSize);
        /* customData takes the remaining bytes (beyond <=2048 the client rejects it, an expected path, spec D19) */
        uint32_t customDataSize = static_cast<uint32_t>(restSize - keyUriSize);

        struct UkeyAuthDialogInfo dialogInfo = {
            .abilityName = { abilityNameSize, const_cast<uint8_t *>(payload) },
            .abilityType = abilityType,
        };
        struct UkeyAuthRequest ukeyAuthRequest = {
            .keyUri = { keyUriSize, const_cast<uint8_t *>(payload + abilityNameSize) },
            .timeoutDuration = timeout,
            .customData = { customDataSize,
                const_cast<uint8_t *>(payload + abilityNameSize + keyUriSize) },
        };

        CertmanagerTest::MockHapToken mockHap;
        (void)CmOpenUkeyAuthDialogForDriver(&dialogInfo, &ukeyAuthRequest, DummyCallback, nullptr);

        /* Native wrapper layer on the same input surface (interface_sdk_c PR
         * #7093): exercises the 401/29700006 pre-validation and the
         * dialog-code folding of the sync return; the callback trampoline
         * itself needs a live SA to deliver a result */
        OH_CertManager_UkeyAuthDialogInfo ndkDialogInfo = {
            .abilityName = { abilityNameSize, const_cast<uint8_t *>(payload) },
            .abilityType = static_cast<OH_CertManager_AbilityType>(abilityType),
        };
        OH_CertManager_UkeyAuthRequest ndkRequest = {
            .keyUri = { keyUriSize, const_cast<uint8_t *>(payload + abilityNameSize) },
            .timeoutDuration = timeout,
            .customData = { customDataSize,
                const_cast<uint8_t *>(payload + abilityNameSize + keyUriSize) },
        };
        (void)OH_CertManager_OpenAuthDialogForUkeyProvider(&ndkDialogInfo, &ndkRequest, DummyCallback,
            nullptr);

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
