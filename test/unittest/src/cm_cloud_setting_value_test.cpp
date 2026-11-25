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

#include <gtest/gtest.h>

#include <cstdint>
#include <string>

#include "cm_cloud_setting_helper.h"
#include "cm_cloud_setting_value.h"

namespace {
/* preloaded into versionOut before every parse call: the fail cases
 * assert the parser leaves it untouched, so a partially written
 * version cannot slip through; it deliberately differs from any
 * realistic version so the assertion is not vacuous */
const std::string VERSION_SENTINEL = "SENTINEL";
} // namespace

/* the settings VALUE is attacker-controllable cloud input: these cases
 * pin the strict shape "<version>,<download date>" the parser accepts.
 * The version is an opaque string -- a date+sequence identifier whose
 * length may change between pushes -- so the accepted field is bounded
 * printable non-whitespace ASCII, not a numeric range */
TEST(CmCloudSettingValueTest, ParseSettingValueSuccess)
{
    std::string version = VERSION_SENTINEL;
    int32_t ret = CmCloudParseSettingValue("5,2026-11-18", version);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_EQ(version, std::string("5"));
}

TEST(CmCloudSettingValueTest, ParseSettingValueAcceptsDateSeqVersion)
{
    /* the date+sequence form: a legal evolution keeps the sequence
     * width, so the exact bytes are the sync identity */
    std::string version = VERSION_SENTINEL;
    int32_t ret = CmCloudParseSettingValue("2026112710,2026-11-27", version);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_EQ(version, std::string("2026112710"));
}

/* the one version-string contract shared by the settings parse, the
 * store read and the store write: a single implementation holds every
 * layer to the same shape, so the contract cannot drift between them */
TEST(CmCloudSettingValueTest, VersionStringContract)
{
    /* the good shapes: a date+sequence version, the pristine "0" */
    EXPECT_TRUE(CmCloudVersionStringIsValid("202611279"));
    EXPECT_TRUE(CmCloudVersionStringIsValid("0"));

    /* the bad shapes: empty, oversized, whitespace, control byte,
     * non-ASCII */
    EXPECT_FALSE(CmCloudVersionStringIsValid(""));
    EXPECT_FALSE(CmCloudVersionStringIsValid(std::string(CM_CLOUD_VERSION_MAX_LEN + 1, '5')));
    EXPECT_FALSE(CmCloudVersionStringIsValid("20261127 9"));
    EXPECT_FALSE(CmCloudVersionStringIsValid("20261\x7f"));
    EXPECT_FALSE(CmCloudVersionStringIsValid("2026\x80"));
}

TEST(CmCloudSettingValueTest, ParseSettingValueAcceptsOpaqueNonDigitVersion)
{
    /* no numeric interpretation is left: any bounded printable field
     * is a version */
    std::string version = VERSION_SENTINEL;
    int32_t ret = CmCloudParseSettingValue("abc,d", version);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_EQ(version, std::string("abc"));
}

TEST(CmCloudSettingValueTest, ParseSettingValueAcceptsDashVersion)
{
    /* the leading '-' used to be rejected only so a numeric parse
     * could not wrap it; with opaque strings there is no wrap, and
     * '-' is just another printable byte */
    std::string version = VERSION_SENTINEL;
    int32_t ret = CmCloudParseSettingValue("-1,d", version);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_EQ(version, std::string("-1"));
}

TEST(CmCloudSettingValueTest, ParseSettingValueAcceptsLongVersion)
{
    /* 2^64 in digits: above every uint64, a plain version today */
    std::string version = VERSION_SENTINEL;
    int32_t ret = CmCloudParseSettingValue("18446744073709551616,d", version);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_EQ(version, std::string("18446744073709551616"));
}

TEST(CmCloudSettingValueTest, ParseSettingValueMaxLenVersionSucceeds)
{
    /* exactly the bound: still a valid version */
    std::string version = VERSION_SENTINEL;
    std::string value(CM_CLOUD_VERSION_MAX_LEN, '7');
    value += ",d";
    int32_t ret = CmCloudParseSettingValue(value, version);
    EXPECT_EQ(ret, CM_SUCCESS);
    EXPECT_EQ(version, std::string(CM_CLOUD_VERSION_MAX_LEN, '7'));
}

TEST(CmCloudSettingValueTest, ParseSettingValueOversizedVersionFails)
{
    /* one byte past the bound: never accepted, so no round can be
     * gated on a version the store could not round-trip */
    std::string version = VERSION_SENTINEL;
    std::string value(CM_CLOUD_VERSION_MAX_LEN + 1, '7');
    value += ",d";
    int32_t ret = CmCloudParseSettingValue(value, version);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(version, VERSION_SENTINEL);
}

TEST(CmCloudSettingValueTest, ParseSettingValueNoCommaFails)
{
    std::string version = VERSION_SENTINEL;
    int32_t ret = CmCloudParseSettingValue("5", version);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(version, VERSION_SENTINEL);
}

TEST(CmCloudSettingValueTest, ParseSettingValueEmptyFails)
{
    std::string version = VERSION_SENTINEL;
    int32_t ret = CmCloudParseSettingValue("", version);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(version, VERSION_SENTINEL);
}

TEST(CmCloudSettingValueTest, ParseSettingValueEmptyVersionFieldFails)
{
    /* the comma comes first: the version field is empty */
    std::string version = VERSION_SENTINEL;
    int32_t ret = CmCloudParseSettingValue(",2026-11-18", version);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(version, VERSION_SENTINEL);
}

TEST(CmCloudSettingValueTest, ParseSettingValueSpaceInVersionFails)
{
    /* whitespace never lands in version.cfg or the log: rejected
     * here, at the door */
    std::string version = VERSION_SENTINEL;
    int32_t ret = CmCloudParseSettingValue("20 26,d", version);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(version, VERSION_SENTINEL);
}

TEST(CmCloudSettingValueTest, ParseSettingValueNewlineInVersionFails)
{
    std::string version = VERSION_SENTINEL;
    int32_t ret = CmCloudParseSettingValue("2026\n1127,d", version);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(version, VERSION_SENTINEL);
}

TEST(CmCloudSettingValueTest, ParseSettingValueControlByteFails)
{
    std::string version = VERSION_SENTINEL;
    int32_t ret = CmCloudParseSettingValue("20\x01" "26,d", version);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(version, VERSION_SENTINEL);
}

TEST(CmCloudSettingValueTest, ParseSettingValueNonAsciiByteFails)
{
    /* 0x80: above the printable ASCII bound (a negative char on the
     * signed char targets, so it must fail the byte walk, not slip
     * through it) */
    std::string version = VERSION_SENTINEL;
    int32_t ret = CmCloudParseSettingValue("\x80" "2026,d", version);
    EXPECT_EQ(ret, CMR_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(version, VERSION_SENTINEL);
}

/* the gate: a plain lexicographic (strcmp) order over the version
 * strings -- byte order is numeric order for the version shape, so a
 * strictly newer cloud version runs one round, equal versions are the
 * steady state and a cloud rollback keeps the newer local policy */
TEST(CmCloudSettingValueTest, VersionNeedsSyncGate)
{
    /* a newer version runs the round: the date moved, the sequence
     * moved, and the pristine local "0" is below any version */
    EXPECT_TRUE(CmCloudVersionNeedsSync("2026112711", "2026112710"));
    EXPECT_TRUE(CmCloudVersionNeedsSync("202611281", "2026112799"));
    EXPECT_TRUE(CmCloudVersionNeedsSync("202611271", "0"));

    /* the steady state */
    EXPECT_FALSE(CmCloudVersionNeedsSync("202611279", "202611279"));
    EXPECT_FALSE(CmCloudVersionNeedsSync("0", "0"));

    /* an older cloud version keeps the newer local policy */
    EXPECT_FALSE(CmCloudVersionNeedsSync("202611279", "202611281"));
}
