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

#ifndef CM_CLOUD_SETTING_VALUE_H
#define CM_CLOUD_SETTING_VALUE_H

#include <cstdint>
#include <string>

#include "cm_type.h"

/* the bound a version string may not exceed. The cloud pushes a
 * date+sequence identifier whose length can change between pushes,
 * so the version is carried as an opaque string; this bound keeps it
 * within what the store round-trips through version.cfg (which reads
 * at most this many bytes) and within one log line */
inline constexpr uint32_t CM_CLOUD_VERSION_MAX_LEN = 64;

/*
 * One byte of a valid version: printable non-whitespace ASCII. The
 * signed char targets sign-extend a non-ASCII byte, so it fails the
 * lower bound instead of wrapping above the upper one; 0x7F and the
 * control bytes fail the bounds outright. Shared by every layer that
 * accepts version content (the settings parse, the store read and
 * the store write), so all three enforce one shape and a version this
 * module wrote always reads back byte-identical.
 */
inline bool CmCloudVersionByteIsValid(char c)
{
    return (c >= 0x21) && (c <= 0x7E);
}

/*
 * The whole version-string contract in one place: non-empty, at most
 * CM_CLOUD_VERSION_MAX_LEN bytes, every byte valid
 * (CmCloudVersionByteIsValid). Every layer that accepts version
 * content -- the settings parse, the store read and the store write --
 * holds versions to this one shape through this one implementation,
 * so the contract cannot drift between layers, and a version one
 * layer wrote always reads back byte-identical from the next.
 *
 * The bytes form backs the store read, which walks a raw buffer
 * before any std::string exists; the string form backs the callers
 * that already hold one.
 */
inline bool CmCloudVersionBytesAreValid(const char *buf, size_t len)
{
    if ((buf == nullptr) || (len == 0) || (len > CM_CLOUD_VERSION_MAX_LEN)) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        if (!CmCloudVersionByteIsValid(buf[i])) {
            return false;
        }
    }
    return true;
}

inline bool CmCloudVersionStringIsValid(const std::string &version)
{
    return CmCloudVersionBytesAreValid(version.c_str(), version.length());
}

/*
 * Strictly parse a settings VALUE of the shape "<version>,<download date>".
 *
 * The VALUE arrives from an external cloud channel and must be treated
 * as hostile. The version field before the first comma is an opaque
 * string -- a date+sequence identifier whose length may change between
 * pushes -- never a number, so the parse checks shape, not value: the
 * field must hold 1..CM_CLOUD_VERSION_MAX_LEN bytes, each printable
 * non-whitespace ASCII (CmCloudVersionByteIsValid). The explicit byte
 * walk rejects an empty field, embedded whitespace or control bytes
 * and any non-ASCII byte before the version is ever stored or logged;
 * the download date after the comma is not validated (informational
 * only). On any rule violation the function returns
 * CMR_ERROR_INVALID_ARGUMENT and leaves versionOut untouched.
 *
 * Split from cm_cloud_setting_helper.h into its own TU: the unit test
 * binary compiles the parse suite against this small module alone,
 * without linking the DataShare-dependent query TU.
 *
 * @param value the raw settings VALUE string, never trusted
 * @param versionOut receives the parsed version on success only
 * @return CM_SUCCESS with versionOut set, or CMR_ERROR_INVALID_ARGUMENT
 *         for an empty string, a missing comma, an empty version field,
 *         a version byte outside printable ASCII or a version longer
 *         than CM_CLOUD_VERSION_MAX_LEN
 */
int32_t CmCloudParseSettingValue(const std::string &value, std::string &versionOut);

#endif /* CM_CLOUD_SETTING_VALUE_H */
