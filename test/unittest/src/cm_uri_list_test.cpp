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

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <gtest/gtest.h>

#include "securec.h"
#include "cm_mem.h"
#include "cm_type.h"
#include "cert_manager_uri_list.h"

using namespace testing::ext;

namespace {
constexpr uint32_t TEST_URI_SLOTS = 3;
constexpr uint32_t TEST_URI_LEN = MAX_LEN_URI;
/* 2^24 makes MAX_LEN_URI * count wrap around uint32, the exact shape of
 * input the old dataSize < sizeof(uint32_t) + count * MAX_LEN_URI guard
 * could not detect */
constexpr uint32_t TEST_URI_COUNT_OVERFLOW = 0x01000000;
constexpr uint8_t TEST_URI_FILL_BASE = 0xA0;

class CmUriListTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}

    static void TearDownTestCase(void) {}

    void SetUp() {}

    void TearDown() {}
};

static uint8_t *BuildUriReplyBuffer(uint32_t certCount, uint32_t uriSlots, uint8_t fillBase)
{
    uint32_t bufSize = sizeof(uint32_t) + uriSlots * TEST_URI_LEN;
    uint8_t *buf = static_cast<uint8_t *>(CmMalloc(bufSize));
    if (buf == nullptr) {
        return nullptr;
    }
    if (memset_s(buf, bufSize, 0, bufSize) != EOK) {
        CM_FREE_PTR(buf);
        return nullptr;
    }
    if (memcpy_s(buf, bufSize, &certCount, sizeof(certCount)) != EOK) {
        CM_FREE_PTR(buf);
        return nullptr;
    }
    for (uint32_t i = 0; i < uriSlots; ++i) {
        (void)memset_s(buf + sizeof(uint32_t) + i * TEST_URI_LEN, TEST_URI_LEN,
            fillBase + static_cast<uint8_t>(i), TEST_URI_LEN);
    }
    return buf;
}
} // namespace

/**
 * @tc.name: CmUriListTest.UnpackCertUriListInvalidArgs
 * @tc.desc: test UnpackCertUriList with invalid arguments
 * @tc.type: FUNC
 */
HWTEST_F(CmUriListTest, UnpackCertUriListInvalidArgs, TestSize.Level1)
{
    uint8_t *buf = BuildUriReplyBuffer(1, 1, TEST_URI_FILL_BASE);
    ASSERT_NE(buf, nullptr);
    struct CertUriList list = { 0, nullptr };

    EXPECT_EQ(UnpackCertUriList(nullptr, buf, sizeof(uint32_t) + TEST_URI_LEN), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(UnpackCertUriList(&list, nullptr, sizeof(uint32_t) + TEST_URI_LEN), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(UnpackCertUriList(&list, buf, sizeof(uint32_t) - 1), CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(list.certCount, 0u);
    EXPECT_EQ(list.uriList, nullptr);

    CM_FREE_PTR(buf);
}

/**
 * @tc.name: CmUriListTest.UnpackCertUriListSuccessBoundary
 * @tc.desc: test UnpackCertUriList with a well-formed reply at the exact capacity boundary
 * @tc.type: FUNC
 */
HWTEST_F(CmUriListTest, UnpackCertUriListSuccessBoundary, TestSize.Level0)
{
    uint8_t *buf = BuildUriReplyBuffer(TEST_URI_SLOTS, TEST_URI_SLOTS, TEST_URI_FILL_BASE);
    ASSERT_NE(buf, nullptr);
    struct CertUriList list = { 0, nullptr };

    EXPECT_EQ(UnpackCertUriList(&list, buf, sizeof(uint32_t) + TEST_URI_SLOTS * TEST_URI_LEN), CM_SUCCESS);
    ASSERT_EQ(list.certCount, TEST_URI_SLOTS);
    ASSERT_NE(list.uriList, nullptr);
    for (uint32_t i = 0; i < list.certCount; ++i) {
        EXPECT_EQ(list.uriList[i].size, TEST_URI_LEN);
        ASSERT_NE(list.uriList[i].data, nullptr);
        EXPECT_EQ(memcmp(list.uriList[i].data, buf + sizeof(uint32_t) + i * TEST_URI_LEN, TEST_URI_LEN), 0);
    }
    /* the parser hands out contiguous fixed-size views of one region */
    for (uint32_t i = 1; i < list.certCount; ++i) {
        ptrdiff_t stride = list.uriList[i].data - list.uriList[i - 1].data;
        EXPECT_EQ(stride, static_cast<ptrdiff_t>(TEST_URI_LEN));
    }

    CM_FREE_PTR(list.uriList);
    CM_FREE_PTR(buf);
}

/**
 * @tc.name: CmUriListTest.UnpackCertUriListCountExceedsCapacity
 * @tc.desc: test UnpackCertUriList rejects a count larger than the buffer capacity
 * @tc.type: FUNC
 */
HWTEST_F(CmUriListTest, UnpackCertUriListCountExceedsCapacity, TestSize.Level1)
{
    uint8_t *buf = BuildUriReplyBuffer(TEST_URI_SLOTS + 1, TEST_URI_SLOTS, TEST_URI_FILL_BASE);
    ASSERT_NE(buf, nullptr);
    struct CertUriList list = { 0, nullptr };

    EXPECT_EQ(UnpackCertUriList(&list, buf, sizeof(uint32_t) + TEST_URI_SLOTS * TEST_URI_LEN),
        CMR_ERROR_BUFFER_TOO_SMALL);
    EXPECT_EQ(list.certCount, 0u);
    EXPECT_EQ(list.uriList, nullptr);

    CM_FREE_PTR(buf);
}

/**
 * @tc.name: CmUriListTest.UnpackCertUriListCountOverflowRejected
 * @tc.desc: test UnpackCertUriList rejects a count that wraps count * MAX_LEN_URI in uint32
 * @tc.type: FUNC
 */
HWTEST_F(CmUriListTest, UnpackCertUriListCountOverflowRejected, TestSize.Level1)
{
    /* count = 2^24 wraps MAX_LEN_URI * count to 0 in uint32; the old
     * dataSize < sizeof(uint32_t) + count * MAX_LEN_URI form let it pass
     * the guard and the copy loop then walked the heap. The division form
     * must reject it outright */
    uint8_t *buf = BuildUriReplyBuffer(TEST_URI_COUNT_OVERFLOW, 1, TEST_URI_FILL_BASE);
    ASSERT_NE(buf, nullptr);
    struct CertUriList list = { 0, nullptr };

    EXPECT_EQ(UnpackCertUriList(&list, buf, sizeof(uint32_t) + TEST_URI_LEN), CMR_ERROR_BUFFER_TOO_SMALL);
    EXPECT_EQ(list.certCount, 0u);
    EXPECT_EQ(list.uriList, nullptr);

    CM_FREE_PTR(buf);
}
