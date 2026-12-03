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
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#include "cm_cloud_policy_store.h"
#include "cm_cloud_setting_value.h"
#include "cm_type.h"

using namespace testing::ext;

namespace {
/* the three files that can live in forceCheck: the cfg/engine-owned user
 * policy this suite must not lose, plus the cloud policy and version state
 * this module owns and the cases exercise */
const std::string USER_POLICY_PATH = FORCE_CHECK_POLICY_FILE;
const std::string POLICY_PATH = FORCE_CHECK_POLICY_DIR "/" CM_CLOUD_POLICY_FILE_NAME;
const std::string VERSION_PATH = FORCE_CHECK_POLICY_DIR "/" CM_CLOUD_VERSION_FILE_NAME;
/* publish source staged outside forceCheck, as the real flow stages inside
 * cloud_tmp before publishing into forceCheck */
const char *SRC_PATH = "/data/local/tmp/cm_cloud_policy_store_test_src.tmp";
/* the suite's private stash: a dotfile sibling of forceCheck inside the
 * revocation cache base -- same filesystem, so stashing forceCheck is a
 * directory rename and the stashed directory keeps its inode: the service's
 * ownership, mode and every file inside survive the suite unchanged. No
 * production path looks at this name (the store only knows forceCheck and
 * cloud_tmp), and the stash exists only between this fixture's SetUp and
 * TearDown */
const char *STASH_DIR = REVOCATION_CACHE_BASE ".cm_cloud_store_test_stash";
/* the st_mode permission bits compared by the ownership-preservation
 * assertions */
constexpr unsigned int MODE_PERM_MASK = 0777;

constexpr uint32_t READ_CHUNK = 4096;
constexpr mode_t MODE_0644 = 0644; /* published policy: readable by every consumer */
constexpr mode_t MODE_0600 = 0600; /* version counter: the service only */
constexpr mode_t MODE_0700 = 0700; /* staging dir: the service only */

bool DirExists(const std::string &path)
{
    struct stat st = {};
    return (stat(path.c_str(), &st) == 0) && S_ISDIR(st.st_mode);
}

bool FileExists(const std::string &path)
{
    struct stat st = {};
    return (stat(path.c_str(), &st) == 0) && S_ISREG(st.st_mode);
}

bool ReadFileString(const std::string &path, std::string &out)
{
    FILE *fp = fopen(path.c_str(), "rb");
    if (fp == nullptr) {
        return false;
    }
    out.clear();
    char chunk[READ_CHUNK] = {0};
    size_t readLen = 0;
    while ((readLen = fread(chunk, 1, sizeof(chunk), fp)) > 0) {
        out.append(chunk, readLen);
    }
    (void)fclose(fp);
    return true;
}

bool WriteFileString(const std::string &path, const std::string &content)
{
    FILE *fp = fopen(path.c_str(), "wb");
    if (fp == nullptr) {
        return false;
    }
    size_t written = content.empty() ? 0 : fwrite(content.data(), 1, content.size(), fp);
    int closeRet = fclose(fp);
    return (written == content.size()) && (closeRet == 0);
}

/* the init boot jobs own the forceCheck directory: the service cfg
 * mkdirs it (0701) at every boot before any SA can start, and this
 * suite must not depend on the device having one; the cases that need
 * a store create it exactly the way the cfg does */
bool CreateStoreDir(void)
{
    /* idempotent like the boot command: an existing directory is fine */
    return (mkdir(FORCE_CHECK_POLICY_DIR, S_IRWXU | S_IXOTH) == 0) ||
        DirExists(FORCE_CHECK_POLICY_DIR);
}

/* depth-first removal of a file or (small) directory tree; lstat based, so
 * a symlink is removed itself and never followed out of the tree */
void RemoveTree(const std::string &path)
{
    struct stat st = {};
    if (lstat(path.c_str(), &st) != 0) {
        return;
    }
    if (!S_ISDIR(st.st_mode)) {
        (void)unlink(path.c_str());
        return;
    }
    DIR *dp = opendir(path.c_str());
    if (dp != nullptr) {
        struct dirent *entry = nullptr;
        while ((entry = readdir(dp)) != nullptr) {
            if ((strcmp(entry->d_name, ".") == 0) || (strcmp(entry->d_name, "..") == 0)) {
                continue;
            }
            RemoveTree(path + "/" + entry->d_name);
        }
        (void)closedir(dp);
    }
    (void)rmdir(path.c_str());
}
} // namespace

/* real paths, self-clean: the suite runs against the service-owned forceCheck
 * directory, so SetUp stashes the whole directory away (an inode-keeping
 * rename into STASH_DIR) and TearDown drops whatever the cases created and
 * renames the original back -- the device keeps its directory with the
 * service's ownership and its files byte-identical, and a failed run cannot
 * leave a half-synced state behind */
class CmCloudPolicyStoreTest : public testing::Test {
public:
    void SetUp() override
    {
        /* crash self-heal: a stash left behind by a crashed earlier run
         * still holds the device's forceCheck; drop whatever residue
         * recreated the directory meanwhile and put the original back
         * before this run stashes it away again */
        if (DirExists(STASH_DIR)) {
            RemoveTree(FORCE_CHECK_POLICY_DIR);
            (void)rename(STASH_DIR, FORCE_CHECK_POLICY_DIR);
        }
        dirExisted_ = ((stat(FORCE_CHECK_POLICY_DIR, &origDirSt_) == 0) &&
            S_ISDIR(origDirSt_.st_mode));
        userPolicyExisted_ = ((stat(USER_POLICY_PATH.c_str(), &origUserPolicySt_) == 0) &&
            S_ISREG(origUserPolicySt_.st_mode));
        if (dirExisted_) {
            /* the whole directory goes into the stash: every case then
             * starts from a missing forceCheck; a failed stash aborts the
             * test before anything can touch the device's state */
            ASSERT_EQ(rename(FORCE_CHECK_POLICY_DIR, STASH_DIR), 0)
                << "cannot stash forceCheck away; refusing to touch the device state";
        }
        /* no staging dir or src leftover from a crashed earlier run */
        RemoveTree(CmCloudStoreTmpDirPath());
        (void)unlink(SRC_PATH);
    }

    void TearDown() override
    {
        /* drop whatever the case created: the directory with the files
         * inside it and the staging area are all this suite's to remove */
        RemoveTree(FORCE_CHECK_POLICY_DIR);
        RemoveTree(CmCloudStoreTmpDirPath());
        (void)unlink(SRC_PATH);
        if (dirExisted_) {
            /* restore the stashed original: the rename keeps the inode, so
             * the cfg-created directory comes back with its original owner,
             * group, mode and content; a concurrent recreation of forceCheck
             * (the engine's status mkdir fallback) loses to the stash */
            if (DirExists(FORCE_CHECK_POLICY_DIR)) {
                RemoveTree(FORCE_CHECK_POLICY_DIR);
            }
            if (rename(STASH_DIR, FORCE_CHECK_POLICY_DIR) != 0) {
                /* one retry: a concurrent creator may have raced the rename */
                RemoveTree(FORCE_CHECK_POLICY_DIR);
                (void)rename(STASH_DIR, FORCE_CHECK_POLICY_DIR);
            }
        }
        /* the suite's contract with the device: forceCheck ends exactly as
         * it started -- present with its original owner, group, mode and
         * user policy file (the service's, on a device), or absent */
        if (dirExisted_) {
            struct stat now = {};
            ASSERT_EQ(stat(FORCE_CHECK_POLICY_DIR, &now), 0) << "forceCheck lost";
            EXPECT_EQ(now.st_uid, origDirSt_.st_uid) << "forceCheck owner changed";
            EXPECT_EQ(now.st_gid, origDirSt_.st_gid) << "forceCheck group changed";
            EXPECT_EQ(now.st_mode & MODE_PERM_MASK, origDirSt_.st_mode & MODE_PERM_MASK) << "forceCheck mode changed";
            if (userPolicyExisted_) {
                struct stat fileNow = {};
                ASSERT_EQ(stat(USER_POLICY_PATH.c_str(), &fileNow), 0) << "user policy file lost";
                EXPECT_EQ(fileNow.st_uid, origUserPolicySt_.st_uid) << "user policy owner changed";
                EXPECT_EQ(fileNow.st_gid, origUserPolicySt_.st_gid) << "user policy group changed";
                EXPECT_EQ(fileNow.st_mode & MODE_PERM_MASK, origUserPolicySt_.st_mode & MODE_PERM_MASK) <<
                    "user policy mode changed";
            }
        } else {
            EXPECT_FALSE(DirExists(FORCE_CHECK_POLICY_DIR)) <<
                "suite left a forceCheck residue behind";
        }
    }

private:
    bool dirExisted_ = false;
    struct stat origDirSt_ = {};
    bool userPolicyExisted_ = false;
    struct stat origUserPolicySt_ = {};
};

/**
 * @tc.name: PrepareVersionFileCreatesFreshCounter
 * @tc.desc: with the store directory in place, prepare creates only the
 *           version file (0600, content "0"): the policy file stays the
 *           init boot jobs' business and is not created here
 */
HWTEST_F(CmCloudPolicyStoreTest, PrepareVersionFileCreatesFreshCounter, testing::ext::TestSize.Level0)
{
    ASSERT_TRUE(CreateStoreDir());

    EXPECT_EQ(CmCloudStorePrepareVersionFile(), CM_SUCCESS);

    struct stat versionSt = {};
    ASSERT_EQ(stat(VERSION_PATH.c_str(), &versionSt), 0);
    EXPECT_TRUE(S_ISREG(versionSt.st_mode));
    EXPECT_EQ(versionSt.st_mode & 0777, MODE_0600);

    std::string version;
    ASSERT_TRUE(ReadFileString(VERSION_PATH, version));
    EXPECT_EQ(version, std::string("0"));

    /* the policy file is the boot jobs' to seed, never the sync's */
    EXPECT_FALSE(FileExists(POLICY_PATH));
}

/**
 * @tc.name: PrepareVersionFileFailsWhenStoreDirMissing
 * @tc.desc: with forceCheck missing (the boot jobs never ran), prepare
 *           fails and creates nothing: the directory is the jobs' to make
 */
HWTEST_F(CmCloudPolicyStoreTest, PrepareVersionFileFailsWhenStoreDirMissing, testing::ext::TestSize.Level0)
{
    /* the fixture stashed forceCheck away: the directory is missing here */

    EXPECT_LT(CmCloudStorePrepareVersionFile(), 0);

    /* nothing was created under the missing directory */
    EXPECT_FALSE(DirExists(FORCE_CHECK_POLICY_DIR));
}

/**
 * @tc.name: PrepareVersionFileIdempotentKeepsExisting
 * @tc.desc: a version file and a policy file that already exist are left
 *           untouched: the stored version and the seeded policy bytes
 *           survive a re-run
 */
HWTEST_F(CmCloudPolicyStoreTest, PrepareVersionFileIdempotentKeepsExisting, testing::ext::TestSize.Level0)
{
    ASSERT_TRUE(CreateStoreDir());
    ASSERT_EQ(CmCloudStorePrepareVersionFile(), CM_SUCCESS);
    ASSERT_EQ(CmCloudStoreWriteVersion("202611279"), CM_SUCCESS);
    const std::string seeded = "1,POLICYSEEDEDBYTHEBOOTJOBS\n";
    ASSERT_TRUE(WriteFileString(POLICY_PATH, seeded));

    EXPECT_EQ(CmCloudStorePrepareVersionFile(), CM_SUCCESS);

    std::string version;
    EXPECT_EQ(CmCloudStoreReadVersion(version), CM_SUCCESS);
    EXPECT_EQ(version, std::string("202611279"));
    std::string content;
    ASSERT_TRUE(ReadFileString(POLICY_PATH, content));
    EXPECT_EQ(content, seeded);
}

/**
 * @tc.name: ReadVersionMissingReturnsZero
 * @tc.desc: a missing version.cfg reads as version "0" with CM_SUCCESS:
 *           the sync keeps gating on "no cloud content yet"
 */
HWTEST_F(CmCloudPolicyStoreTest, ReadVersionMissingReturnsZero, testing::ext::TestSize.Level0)
{
    /* the fixture removed the version file; nothing here re-creates it */
    std::string version = "sentinel"; /* the call must overwrite it */
    EXPECT_EQ(CmCloudStoreReadVersion(version), CM_SUCCESS);
    EXPECT_EQ(version, std::string("0"));
}

/**
 * @tc.name: ReadVersionGarbageReturnsZero
 * @tc.desc: an empty, whitespace-only, control-byte or oversized
 *           version.cfg reads as "0": the version is an opaque string
 *           bounded to printable ASCII, so content the service would
 *           never write is corruption and keeps the sync gating fresh
 */
HWTEST_F(CmCloudPolicyStoreTest, ReadVersionGarbageReturnsZero, testing::ext::TestSize.Level0)
{
    /* the fixture removed forceCheck; the store dir is recreated here and
     * the version file this case overwrites with malformed content */
    ASSERT_TRUE(CreateStoreDir());
    ASSERT_EQ(CmCloudStorePrepareVersionFile(), CM_SUCCESS);

    std::string version = "sentinel";
    ASSERT_TRUE(WriteFileString(VERSION_PATH, "")); /* empty file */
    EXPECT_EQ(CmCloudStoreReadVersion(version), CM_SUCCESS);
    EXPECT_EQ(version, std::string("0"));

    ASSERT_TRUE(WriteFileString(VERSION_PATH, " \t\n ")); /* whitespace only */
    version = "sentinel";
    EXPECT_EQ(CmCloudStoreReadVersion(version), CM_SUCCESS);
    EXPECT_EQ(version, std::string("0"));

    ASSERT_TRUE(WriteFileString(VERSION_PATH, "ab cd")); /* embedded space */
    version = "sentinel";
    EXPECT_EQ(CmCloudStoreReadVersion(version), CM_SUCCESS);
    EXPECT_EQ(version, std::string("0"));

    ASSERT_TRUE(WriteFileString(VERSION_PATH, "a\x01" "b")); /* control byte */
    version = "sentinel";
    EXPECT_EQ(CmCloudStoreReadVersion(version), CM_SUCCESS);
    EXPECT_EQ(version, std::string("0"));

    /* one byte past the store bound: oversized without parsing */
    ASSERT_TRUE(WriteFileString(VERSION_PATH, std::string(CM_CLOUD_VERSION_MAX_LEN + 1, '7')));
    version = "sentinel";
    EXPECT_EQ(CmCloudStoreReadVersion(version), CM_SUCCESS);
    EXPECT_EQ(version, std::string("0"));
}

/**
 * @tc.name: ReadVersionReturnsOpaqueContentVerbatim
 * @tc.desc: the version is an opaque string: non-digit content reads
 *           back verbatim (only the printable-ASCII shape is
 *           enforced, no numeric interpretation), so any cloud-pushed
 *           version round-trips exactly
 */
HWTEST_F(CmCloudPolicyStoreTest, ReadVersionReturnsOpaqueContentVerbatim, testing::ext::TestSize.Level0)
{
    ASSERT_TRUE(CreateStoreDir());

    ASSERT_TRUE(WriteFileString(VERSION_PATH, "abc"));
    std::string version = "sentinel";
    EXPECT_EQ(CmCloudStoreReadVersion(version), CM_SUCCESS);
    EXPECT_EQ(version, std::string("abc"));

    ASSERT_TRUE(WriteFileString(VERSION_PATH, "5"));
    version = "sentinel";
    EXPECT_EQ(CmCloudStoreReadVersion(version), CM_SUCCESS);
    EXPECT_EQ(version, std::string("5"));
}

/**
 * @tc.name: VersionWriteReadRoundTrip
 * @tc.desc: a written version reads back byte-identical: the version
 *           is an opaque string to the store, so even a length change
 *           or a leading zero round-trips as stored bytes, never a
 *           numeric re-formatting. Note "202611279" -> "2026112710"
 *           is an ILLEGAL sequence evolution (a legal one keeps the
 *           sequence width and orders correctly under strcmp); the
 *           pair appears only to pin the byte-faithful storage, not
 *           to bless the evolution
 */
HWTEST_F(CmCloudPolicyStoreTest, VersionWriteReadRoundTrip, testing::ext::TestSize.Level0)
{
    /* write targets forceCheck and does not create the dir itself */
    ASSERT_TRUE(CreateStoreDir());

    ASSERT_EQ(CmCloudStoreWriteVersion("202611279"), CM_SUCCESS);
    std::string version;
    ASSERT_EQ(CmCloudStoreReadVersion(version), CM_SUCCESS);
    EXPECT_EQ(version, std::string("202611279"));

    /* the illegal sequence evolution (the width changed): the store
     * keeps even this pair byte-faithful -- it never judges evolution
     * legality, so an evolution the cloud must not produce still
     * round-trips as stored bytes */
    ASSERT_EQ(CmCloudStoreWriteVersion("2026112710"), CM_SUCCESS);
    version = "sentinel";
    ASSERT_EQ(CmCloudStoreReadVersion(version), CM_SUCCESS);
    EXPECT_EQ(version, std::string("2026112710"));

    /* a leading zero is preserved: the exact bytes are the identity */
    ASSERT_EQ(CmCloudStoreWriteVersion("02026112710"), CM_SUCCESS);
    version = "sentinel";
    ASSERT_EQ(CmCloudStoreReadVersion(version), CM_SUCCESS);
    EXPECT_EQ(version, std::string("02026112710"));
}

/**
 * @tc.name: WriteVersionCreatesMode0600
 * @tc.desc: the version file lands as a regular file with mode 0600
 */
HWTEST_F(CmCloudPolicyStoreTest, WriteVersionCreatesMode0600, testing::ext::TestSize.Level0)
{
    /* write targets forceCheck and does not create the dir itself */
    ASSERT_TRUE(CreateStoreDir());
    ASSERT_EQ(CmCloudStoreWriteVersion("3"), CM_SUCCESS);

    struct stat st = {};
    ASSERT_EQ(stat(VERSION_PATH.c_str(), &st), 0);
    EXPECT_TRUE(S_ISREG(st.st_mode));
    EXPECT_EQ(st.st_mode & 0777, MODE_0600);
}

/**
 * @tc.name: WriteVersionRejectsMalformed
 * @tc.desc: an empty, whitespace-carrying or oversized version string
 *           is refused with CMR_ERROR_INVALID_ARGUMENT and nothing
 *           lands on disk: the write accepts exactly the shape the
 *           settings parse bound the version to
 */
HWTEST_F(CmCloudPolicyStoreTest, WriteVersionRejectsMalformed, testing::ext::TestSize.Level0)
{
    /* write targets forceCheck and does not create the dir itself */
    ASSERT_TRUE(CreateStoreDir());

    EXPECT_EQ(CmCloudStoreWriteVersion(""), CMR_ERROR_INVALID_ARGUMENT); /* empty */
    EXPECT_EQ(CmCloudStoreWriteVersion("ab cd"), CMR_ERROR_INVALID_ARGUMENT); /* space */
    EXPECT_EQ(CmCloudStoreWriteVersion("a\nb"), CMR_ERROR_INVALID_ARGUMENT); /* control */
    EXPECT_EQ(CmCloudStoreWriteVersion(std::string(CM_CLOUD_VERSION_MAX_LEN + 1, '7')),
        CMR_ERROR_INVALID_ARGUMENT); /* one byte past the bound */

    /* no rejected value ever reached the disk */
    EXPECT_FALSE(FileExists(VERSION_PATH));
}

/**
 * @tc.name: PublishFileReplacesAtomically
 * @tc.desc: publish replaces existing dest content with the source bytes,
 *           applies the requested mode, and leaves no ".tmp" behind
 */
HWTEST_F(CmCloudPolicyStoreTest, PublishFileReplacesAtomically, testing::ext::TestSize.Level0)
{
    /* publish targets forceCheck and does not create the directory itself */
    ASSERT_TRUE(CreateStoreDir());
    ASSERT_TRUE(WriteFileString(POLICY_PATH, "old content\n"));

    const std::string fresh = "1,FRESHPUBLISHEDPOLICYCONTENT\n";
    ASSERT_TRUE(WriteFileString(SRC_PATH, fresh));
    /* an odd source mode proves the published mode comes from the argument,
     * not from the source file */
    ASSERT_EQ(chmod(SRC_PATH, MODE_0600), 0);

    EXPECT_EQ(CmCloudStorePublishFile(SRC_PATH, CM_CLOUD_POLICY_FILE_NAME, MODE_0644), CM_SUCCESS);

    std::string content;
    ASSERT_TRUE(ReadFileString(POLICY_PATH, content));
    EXPECT_EQ(content, fresh);
    EXPECT_FALSE(FileExists(POLICY_PATH + ".tmp"));
    struct stat st = {};
    ASSERT_EQ(stat(POLICY_PATH.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & 0777, MODE_0644);
}

/**
 * @tc.name: PublishFileFailsWhenDestDirMissing
 * @tc.desc: with forceCheck missing, publish fails and creates nothing
 */
HWTEST_F(CmCloudPolicyStoreTest, PublishFileFailsWhenDestDirMissing, testing::ext::TestSize.Level0)
{
    /* the fixture stashed forceCheck away: the directory is missing here */
    ASSERT_TRUE(WriteFileString(SRC_PATH, "1,SOMEPOLICYCONTENT\n"));

    EXPECT_LT(CmCloudStorePublishFile(SRC_PATH, CM_CLOUD_POLICY_FILE_NAME, MODE_0644), 0);

    /* nothing was created under the missing directory */
    EXPECT_FALSE(DirExists(FORCE_CHECK_POLICY_DIR));
}

/**
 * @tc.name: TmpDirLifecycle
 * @tc.desc: prepare creates the staging dir 0700, cleanup removes it (also
 *           when absent, also with residual files inside)
 */
HWTEST_F(CmCloudPolicyStoreTest, TmpDirLifecycle, testing::ext::TestSize.Level0)
{
    EXPECT_STREQ(CmCloudStoreTmpDirPath(), REVOCATION_CACHE_BASE CM_CLOUD_TMP_DIR_NAME);

    EXPECT_EQ(CmCloudStorePrepareTmpDir(), CM_SUCCESS);
    struct stat st = {};
    ASSERT_EQ(stat(CmCloudStoreTmpDirPath(), &st), 0);
    EXPECT_TRUE(S_ISDIR(st.st_mode));
    EXPECT_EQ(st.st_mode & 0777, MODE_0700);

    EXPECT_EQ(CmCloudStoreCleanupTmpDir(), CM_SUCCESS);
    EXPECT_FALSE(DirExists(CmCloudStoreTmpDirPath()));

    /* cleanup when absent is also success: the steady state between syncs */
    EXPECT_EQ(CmCloudStoreCleanupTmpDir(), CM_SUCCESS);
    EXPECT_FALSE(DirExists(CmCloudStoreTmpDirPath()));

    /* residual staged files are removed with the directory */
    ASSERT_EQ(CmCloudStorePrepareTmpDir(), CM_SUCCESS);
    ASSERT_TRUE(WriteFileString(std::string(CmCloudStoreTmpDirPath()) + "/staged.cfg", "staged\n"));
    EXPECT_EQ(CmCloudStoreCleanupTmpDir(), CM_SUCCESS);
    EXPECT_FALSE(DirExists(CmCloudStoreTmpDirPath()));
}
