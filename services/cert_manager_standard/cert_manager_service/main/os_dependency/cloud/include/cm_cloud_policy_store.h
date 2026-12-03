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

#ifndef CM_CLOUD_POLICY_STORE_H
#define CM_CLOUD_POLICY_STORE_H

#include <cstdint>
#include <string>
#include <sys/stat.h>

#include "cm_type.h"

/* cloud policy state, all inside the forceCheck directory: the published
 * policy file and the version string of the cloud content it holds */
#define CM_CLOUD_POLICY_FILE_NAME  "certRevocationPolicy_cloud.cfg"
#define CM_CLOUD_VERSION_FILE_NAME "version.cfg"
/* staging directory for a download in flight, cleared again after publish */
#define CM_CLOUD_TMP_DIR_NAME      "cloud_tmp"

/*
 * Ensure the local version string of the published cloud policy exists:
 * a missing version.cfg is created fresh holding "0" (0600, written
 * atomically through "<path>.tmp" then rename, the pattern of
 * cert_manager_status.c WriteAndPublishPolicyFile); a file that already
 * exists is never rewritten, so a synced device keeps its version.
 *
 * Everything else in the store is seeded elsewhere: the forceCheck
 * directory and the preset policy file (CM_CLOUD_POLICY_FILE_NAME) belong
 * to the init boot jobs of the service cfg, which run at every boot before
 * any SA can start. This function creates neither, so a missing forceCheck
 * directory fails the prepare and the next SA start retries the round.
 *
 * @return CM_SUCCESS when version.cfg exists (created or pre-existing);
 *         CMR_ERROR when it is missing and cannot be created
 */
int32_t CmCloudStorePrepareVersionFile(void);

/*
 * Read the local version string of the published cloud policy.
 *
 * Fail-open by design: a missing, empty, oversized or malformed
 * version.cfg reads as version "0" and still returns CM_SUCCESS, so
 * the sync keeps gating on "no cloud content yet" and the next round
 * re-downloads instead of trusting a broken file. Hard IO problems
 * surface at publish/write time. The out parameter is assigned on
 * every return path.
 *
 * The version is an opaque string (the settings parse bounds it to
 * printable non-whitespace ASCII within CM_CLOUD_VERSION_MAX_LEN),
 * and this read enforces the same shape: content the service would
 * never have written is corruption and reads as "0", so a version
 * this module wrote always reads back byte-identical.
 *
 * @param version receives the stored version, "0" when unknown or invalid
 * @return CM_SUCCESS
 */
int32_t CmCloudStoreReadVersion(std::string &version);

/*
 * Store a new version string verbatim, written atomically ("<path>.tmp"
 * then rename) with mode 0600: only the service reads or writes it.
 * Callers serialize writers; the fixed tmp name cannot take two writers.
 *
 * The exact bytes are the sync identity -- the version is a date+
 * sequence string whose length may change between pushes, so the store
 * never reformats it (a leading zero or a length change is
 * information, not formatting). The argument must therefore pass the
 * same shape the settings parse enforces: 1..CM_CLOUD_VERSION_MAX_LEN
 * bytes of printable non-whitespace ASCII.
 *
 * @param version the version to persist
 * @return CM_SUCCESS when version.cfg holds the value; CMR_ERROR on any
 *         write/publish failure; CMR_ERROR_INVALID_ARGUMENT for a
 *         malformed version string
 */
int32_t CmCloudStoreWriteVersion(const std::string &version);

/*
 * Create the cloud_tmp staging directory (0700) under the revocation cache
 * base; a directory that already exists counts as success.
 *
 * @return CM_SUCCESS when the directory exists; CMR_ERROR when it cannot
 *         be created (or something other than a directory occupies the path)
 */
int32_t CmCloudStorePrepareTmpDir(void);

/*
 * The staging directory path: REVOCATION_CACHE_BASE plus CM_CLOUD_TMP_DIR_NAME.
 * Derived from the cm_type.h bases only, never from caller input.
 *
 * @return the fixed staging directory path
 */
const char *CmCloudStoreTmpDirPath(void);

/*
 * Remove the staging directory with everything inside it; a directory that
 * does not exist is also success (the steady state between syncs).
 *
 * @return CM_SUCCESS when nothing is left staged; CMR_ERROR when the
 *         directory exists and cannot be fully removed
 */
int32_t CmCloudStoreCleanupTmpDir(void);

/*
 * Publish srcPath into the forceCheck directory as destName with the given
 * mode, atomically: the bytes are copied to "<dest>.tmp", flushed and fsynced,
 * closed, chmod'ed and renamed over the published path, the atomic pattern
 * of cert_manager_status.c WriteAndPublishPolicyFile. A failed call leaves
 * the published file and no "<dest>.tmp" behind.
 *
 * destName must be a plain file name (no '/'): the only path inputs are
 * this name appended to the fixed FORCE_CHECK_POLICY_DIR, so nothing can
 * publish outside the directory. The source file is left in place; the
 * caller owns its lifecycle (normally the staging directory cleanup).
 * The forceCheck directory is not created here; a missing directory fails
 * the publish. Callers serialize writers; the fixed tmp name cannot take
 * two publishers.
 *
 * @param srcPath existing file whose content becomes the published entry
 * @param destName plain file name inside FORCE_CHECK_POLICY_DIR
 * @param mode the mode pinned on the published file
 * @return CM_SUCCESS when destName holds the source bytes; CMR_ERROR for
 *         a missing destination directory, an unreadable source, or any
 *         copy/publish failure; CMR_ERROR_INVALID_ARGUMENT for an empty
 *         source path or a destName that is null, empty, or contains '/'
 */
int32_t CmCloudStorePublishFile(const std::string &srcPath,
    const char *destName, mode_t mode);

#endif /* CM_CLOUD_POLICY_STORE_H */
