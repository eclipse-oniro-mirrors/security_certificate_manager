/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "cmappcert_fuzzer.h"

#include "cm_fuzz_test_common.h"
#include "cm_test_common.h"
#include "cm_cert_data_rsa.h"
#include "cm_ipc_client_serialization.h"
#include "cm_ipc_service.h"
#include "cm_param.h"
#include "cert_manager.h"
#include "cert_manager_api.h"
#include "cm_type.h"

using namespace CmFuzzTest;
namespace OHOS {
    /* keep INIT_INVALID_VALUE so the service derives the caller user id itself,
     * exactly like the real CmClientInstallAppCert ipc request does */
    constexpr uint32_t TEST_USERID = INIT_INVALID_VALUE;
    constexpr uint32_t MIN_DATA_USE_TIME = 4;
    static bool InstallAppCert(uint8_t *tmpData, uint32_t *remainSize, uint32_t *offset, uint32_t store,
        struct CmBlob *keyUri)
    {
        uint8_t certAliasBuf[] = "keyA";
        struct CmBlob certAlias = { sizeof(certAliasBuf), certAliasBuf };

        struct CmBlob appCert = { 0, nullptr };
        struct CmBlob appCertPwd = { 0, nullptr };
        if (!GetCmBlobFromBuffer(tmpData, remainSize, offset, &appCert) ||
            !GetCmBlobFromBuffer(tmpData, remainSize, offset, &appCertPwd)) {
            /* fall back to the built-in 2048-bit sample so existing corpus files keep working */
            appCert.size = sizeof(g_rsa2048P12CertInfo);
            appCert.data = const_cast<uint8_t *>(g_rsa2048P12CertInfo);
            appCertPwd.size = sizeof(g_certPwd);
            appCertPwd.data = const_cast<uint8_t *>(g_certPwd);
        }

        if (TenPercentChanceOfBeingTrue(tmpData, remainSize, offset)) {
            if (!GetCmBlobFromBuffer(tmpData, remainSize, offset, keyUri)) {
                return false;
            }
        }
        /* mirror the nine params CmClientInstallAppCert serializes, otherwise
         * the service side param parsing rejects the request before the engine runs */
        struct CmBlob appCertPrivKey = { 0, nullptr };
        struct CmParam params01[] = {
            { .tag = CM_TAG_PARAM0_BUFFER, .blob = appCert },
            { .tag = CM_TAG_PARAM1_BUFFER, .blob = appCertPwd },
            { .tag = CM_TAG_PARAM2_BUFFER, .blob = certAlias },
            { .tag = CM_TAG_PARAM3_BUFFER, .blob = appCertPrivKey },
            { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = store },
            { .tag = CM_TAG_PARAM1_UINT32, .uint32Param = TEST_USERID },
            { .tag = CM_TAG_PARAM2_UINT32, .uint32Param = CM_AUTH_STORAGE_LEVEL_EL2 },
            { .tag = CM_TAG_PARAM3_UINT32, .uint32Param = FILE_P12 },
            { .tag = CM_TAG_PARAM4_UINT32, .uint32Param = DEFAULT_FORMAT },
        };
        struct CmParamSet *paramSet01 = NULL;
        int32_t ret = CmParamsToParamSet(params01, CM_ARRAY_SIZE(params01), &paramSet01);
        if (ret != CM_SUCCESS) {
            return false;
        }
        struct CmBlob paramSetBlob = { paramSet01->paramSetSize, reinterpret_cast<uint8_t *>(paramSet01) };

        (void)CmIpcServiceInstallAppCert(&paramSetBlob, keyUri, nullptr);
        CmFreeParamSet(&paramSet01);
        return true;
    }

    static bool GetAllAppCert(uint8_t *tmpData, uint32_t *remainSize, uint32_t *offset, uint32_t store)
    {
        struct CmParam params02[] = { { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = store } };
        struct CmParamSet *paramSet02 = NULL;
        int32_t ret = CmParamsToParamSet(params02, CM_ARRAY_SIZE(params02), &paramSet02);
        if (ret != CM_SUCCESS) {
            return false;
        }
        struct CmBlob paramSetBlob = { paramSet02->paramSetSize, reinterpret_cast<uint8_t *>(paramSet02) };

        (void)CmIpcServiceGetAppCertList(&paramSetBlob, nullptr, nullptr);
        CmFreeParamSet(&paramSet02);
        return true;
    }

    static bool GetAppCert(uint8_t *tmpData, uint32_t *remainSize, uint32_t *offset, uint32_t store,
        struct CmBlob *keyUri)
    {
        if (TenPercentChanceOfBeingTrue(tmpData, remainSize, offset)) {
            if (!GetCmBlobFromBuffer(tmpData, remainSize, offset, keyUri)) {
                return false;
            }
        }

        struct CmParam params03[] = {
            { .tag = CM_TAG_PARAM0_BUFFER, .blob = *keyUri },
            { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = store },
        };
        struct CmParamSet *paramSet03 = NULL;
        int32_t ret = CmParamsToParamSet(params03, CM_ARRAY_SIZE(params03), &paramSet03);
        if (ret != CM_SUCCESS) {
            return false;
        }
        struct CmBlob paramSetBlob = { paramSet03->paramSetSize, reinterpret_cast<uint8_t *>(paramSet03) };

        (void)CmIpcServiceGetAppCert(&paramSetBlob, nullptr, nullptr);
        CmFreeParamSet(&paramSet03);
        return true;
    }

    static bool UnInstallAppCert(uint8_t *tmpData, uint32_t *remainSize, uint32_t *offset, uint32_t store,
        struct CmBlob *keyUri)
    {
        if (TenPercentChanceOfBeingTrue(tmpData, remainSize, offset)) {
            if (!GetCmBlobFromBuffer(tmpData, remainSize, offset, keyUri)) {
                return false;
            }
        }

        struct CmParam params04[] = {
            { .tag = CM_TAG_PARAM0_BUFFER, .blob = *keyUri },
            { .tag = CM_TAG_PARAM0_UINT32, .uint32Param = store },
        };
        struct CmParamSet *paramSet04 = NULL;
        int32_t ret = CmParamsToParamSet(params04, CM_ARRAY_SIZE(params04), &paramSet04);
        if (ret != CM_SUCCESS) {
            return false;
        }
        struct CmBlob paramSetBlob = { paramSet04->paramSetSize, reinterpret_cast<uint8_t *>(paramSet04) };

        (void)CmIpcServiceUninstallAppCert(&paramSetBlob, nullptr, nullptr);
        CmFreeParamSet(&paramSet04);
        return true;
    }

    bool DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
    {
        uint8_t *tmpData = nullptr;
        if (!CopyMyData(data, size, sizeof(uint32_t) * MIN_DATA_USE_TIME, &tmpData)) {
            return false;
        }

        uint32_t remainSize = static_cast<uint32_t>(size);
        uint32_t offset = 0;
        CertmanagerTest::MockHapToken mockHap;

        /* the fuzzer drives the service stubs in-process, so bring up the same
         * engine state (huks, cert dirs, rdb tables) the sa process starts with,
         * otherwise the install path stops at the rdb layer before any key
         * material gets parsed; run once per process since re-creating the rdb
         * handles for every input slows the fuzzing loop down */
        static bool engineInitialized = false;
        if (!engineInitialized) {
            if (CertManagerInitialize() != CM_SUCCESS) {
                CmFree(tmpData);
                return false;
            }
            engineInitialized = true;
        }

        uint32_t store;
        if (!GetUintFromBuffer(tmpData, &remainSize, &offset, &store)) {
            CmFree(tmpData);
            return false;
        }
        store %= CM_SYS_CREDENTIAL_STORE + 1;
        bool ret = false;
        uint8_t uriBuf[MAX_LEN_URI] = {0};
        struct CmBlob keyUri = { sizeof(uriBuf), uriBuf };

        do {
            if (!InstallAppCert(tmpData, &remainSize, &offset, store, &keyUri)) {
                break;
            }

            if (!GetAllAppCert(tmpData, &remainSize, &offset, store)) {
                break;
            }

            if (!GetAppCert(tmpData, &remainSize, &offset, store, &keyUri)) {
                break;
            }

            if (!UnInstallAppCert(tmpData, &remainSize, &offset, store, &keyUri)) {
                break;
            }
            ret = true;
        } while (0);
        (void)CmIpcServiceUninstallAllAppCert(nullptr, nullptr, nullptr);
        CmFree(tmpData);
        return ret;
    }
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::DoSomethingInterestingWithMyAPI(data, size);
    return 0;
}

