/*
 * Copyright (c) 2025-2025 Huawei Device Co., Ltd.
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

#ifndef CM_UPDATE_IMPL_H
#define CM_UPDATE_IMPL_H

#include "cm_ani_impl.h"
#include "cm_log.h"

namespace OHOS::Security::CertManager::Ani {
/* unit-test seam, compiled only when the build target defines
 * CM_TEST_API_ENABLE (the thread-pool / dialog *ForTest precedent):
 * production artifacts carry none of it. The fixture of
 * cm_ani_onfinish_test.cpp injects/inspects the OnFinish state. */
#ifdef CM_TEST_API_ENABLE
class CmAniOnFinishTest;
#endif

class CmUpdateImpl : public CertManagerAniImpl {
public:
    CmUpdateImpl(ani_env *env, ani_arraybuffer aniHandle, ani_arraybuffer aniData);
    ~CmUpdateImpl() {};

    int32_t Init() override;
    int32_t GetParamsFromEnv() override;
    int32_t InvokeInnerApi() override;
    int32_t UnpackResult() override;
    void OnFinish() override;

private:
    /* ani params */
    ani_arraybuffer aniHandle = nullptr;
    ani_arraybuffer aniData = nullptr;
    /* parsed params */
    CmBlob handle = { 0 };
    CmBlob data = { 0 };

#ifdef CM_TEST_API_ENABLE
    friend class CmAniOnFinishTest;
#endif
};
}
#endif // CM_UPDATE_IMPL_H