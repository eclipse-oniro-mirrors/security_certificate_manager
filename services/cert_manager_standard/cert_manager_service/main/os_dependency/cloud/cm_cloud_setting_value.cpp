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

#include "cm_cloud_setting_value.h"

#include <cstddef>

int32_t CmCloudParseSettingValue(const std::string &value, std::string &versionOut)
{
    const std::size_t commaPos = value.find(',');
    if (commaPos == std::string::npos) {
        return CMR_ERROR_INVALID_ARGUMENT;
    }
    /* the version field is [0, commaPos): the one shared version-string
     * contract decides whether it is a version */
    if (!CmCloudVersionBytesAreValid(value.c_str(), commaPos)) {
        return CMR_ERROR_INVALID_ARGUMENT;
    }

    versionOut = value.substr(0, commaPos);
    return CM_SUCCESS;
}
