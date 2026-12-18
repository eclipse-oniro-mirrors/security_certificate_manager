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

#include <chrono>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "securec.h"
#include "cm_mem.h"
#include "cm_type.h"

#include "cm_update_impl.h"
#include "cm_finish_impl.h"

using namespace testing::ext;
using namespace OHOS::Security::CertManager::Ani;

namespace OHOS::Security::CertManager::Ani {
/* Friend fixture of CmUpdateImpl (see cm_update_impl.h): the HWTEST_F bodies
 * live in classes DERIVED from this fixture and C++ friendship is not
 * inherited, so every private access goes through these static helpers. */
class CmAniOnFinishTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}

    static void TearDownTestCase(void) {}

    void SetUp() {}

    void TearDown() {}

    static void InjectUpdateBlobs(CmUpdateImpl &impl, const CmBlob &handle, const CmBlob &data)
    {
        impl.handle = handle;
        impl.data = data;
    }

    static const CmBlob &GetUpdateHandle(const CmUpdateImpl &impl)
    {
        return impl.handle;
    }

    static const CmBlob &GetUpdateData(const CmUpdateImpl &impl)
    {
        return impl.data;
    }
};
} // namespace OHOS::Security::CertManager::Ani

namespace {
static CmBlob MakeTestBlob(uint32_t size)
{
    CmBlob blob = { 0, nullptr };
    blob.data = static_cast<uint8_t *>(CmMalloc(size));
    if (blob.data != nullptr) {
        (void)memset_s(blob.data, size, 0xAB, size);
        blob.size = size;
    }
    return blob;
}
}

/**
 * @tc.name: CmAniOnFinishTest001
 * @tc.desc: Test CmUpdateImpl::OnFinish releases both handle and data blob
 * @tc.type: FUNC
 */
HWTEST_F(CmAniOnFinishTest, CmAniOnFinishTest001, TestSize.Level1)
{
    CmUpdateImpl impl(nullptr, nullptr, nullptr);
    InjectUpdateBlobs(impl, MakeTestBlob(16), MakeTestBlob(32));
    ASSERT_NE(GetUpdateHandle(impl).data, nullptr);
    ASSERT_NE(GetUpdateData(impl).data, nullptr);

    impl.OnFinish();

    EXPECT_EQ(GetUpdateHandle(impl).data, nullptr);
    EXPECT_EQ(GetUpdateHandle(impl).size, 0u);
    EXPECT_EQ(GetUpdateData(impl).data, nullptr);
    EXPECT_EQ(GetUpdateData(impl).size, 0u);
}

/**
 * @tc.name: CmAniOnFinishTest002
 * @tc.desc: Test CmUpdateImpl::OnFinish is safe on never parsed blobs
 * @tc.type: FUNC
 */
HWTEST_F(CmAniOnFinishTest, CmAniOnFinishTest002, TestSize.Level1)
{
    CmUpdateImpl impl(nullptr, nullptr, nullptr);

    impl.OnFinish();

    EXPECT_EQ(GetUpdateHandle(impl).data, nullptr);
    EXPECT_EQ(GetUpdateHandle(impl).size, 0u);
    EXPECT_EQ(GetUpdateData(impl).data, nullptr);
    EXPECT_EQ(GetUpdateData(impl).size, 0u);
}

/**
 * @tc.name: CmAniOnFinishTest003
 * @tc.desc: Test CmSignatureFinishImpl::OnFinish releases handle and signature
 * @tc.type: FUNC
 */
HWTEST_F(CmAniOnFinishTest, CmAniOnFinishTest003, TestSize.Level1)
{
    CmSignatureFinishImpl impl(nullptr, nullptr);
    impl.handle = MakeTestBlob(24);
    ASSERT_NE(impl.handle.data, nullptr);

    impl.OnFinish();

    EXPECT_EQ(impl.handle.data, nullptr);
    EXPECT_EQ(impl.handle.size, 0u);
    EXPECT_EQ(impl.signature.data, nullptr);
    EXPECT_EQ(impl.signature.size, 0u);
}
