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

/**
 * @addtogroup CertManager
 * @{
 *
 * @brief Provides certificate management capabilities, including querying and importing certificates and credentials
 * for applications.
 *
 * @since 26.1.0
 */
/**
 * @file cm_dialog_type.h
 *
 * @brief Defines the macros, enumeration values, data structures, and error codes used by the certificate management
 * dialog API.
 * @include <device_certificate/certmanager/cm_dialog_type.h>
 * @library libohcert_manager.z.so
 * @kit DeviceCertificateKit
 * @syscap SystemCapability.Security.CertificateManagerDialog
 * @since 26.1.0
 */

#ifndef CM_DIALOG_TYPE_H
#define CM_DIALOG_TYPE_H

#include <stdint.h>
#include "cm_native_type.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Error code of the certificate management dialog box module.
 * @since 26.1.0
 */
typedef enum {
    /**
     * @brief The operation is successful.
     * @since 26.1.0
     */
    OH_CERTMANAGER_DIALOG_SUCCESS = 0,

    /**
     * @brief Permission verification failed.
     * @since 26.1.0
     */
    OH_CERTMANAGER_DIALOG_HAS_NO_PERMISSION = 201,

    /**
     * @brief The system capability does not support the current device.
     * @since 26.1.0
     */
    OH_CERTMANAGER_DIALOG_CAPABILITY_NOT_SUPPORTED = 801,

    /**
     * @brief Internal error. Possible causes: 1. The IPC communication fails. 2. Memory operation error; 3. File
     * operation error.
     * @since 26.1.0
     */
    OH_CERTMANAGER_DIALOG_INNER_FAILURE = 29700001,

    /**
     * @brief The user cancels the operation in the Certificate Management dialog box.
     * @since 26.1.0
     */
    OH_CERTMANAGER_DIALOG_OPERATION_CANCELED = 29700002,

    /**
     * @brief A user fails to perform an operation in the certificate management dialog box. For example, the
     * certificate fails to be installed.
     * @since 26.1.0
     */
    OH_CERTMANAGER_DIALOG_OPERATION_FAILED = 29700003,

    /**
     * @brief The device does not support the current interface. For example, the device does not allow you to open the
     * Install User CA Certificate dialog box.
     * @since 26.1.0
     */
    OH_CERTMANAGER_DIALOG_DEVICE_NOT_SUPPORTED = 29700004,

    /**
     * @brief The operation does not comply with the security policy of the device. For example, the device does not
     * allow users to manage the CA certificate of GLOBAL_USER.
     * @since 26.1.0
     */
    OH_CERTMANAGER_DIALOG_NOT_COMPLY_SECURITY_POLICY = 29700005,

    /**
     * @brief Failed to verify the parameter. For example, the parameter format or range is invalid.
     * @since 26.1.0
     */
    OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED = 29700006,

    /**
     * @brief No certificate is available.
     * @since 26.1.0
     */
    OH_CERTMANAGER_DIALOG_NO_AVAILABLE_CERTIFICATE = 29700007,

    /**
     * @brief The password is incorrect.
     * @since 26.1.0
     */
    OH_CERTMANAGER_DIALOG_PASSWORD_IS_INCORRECT = 29700008,

    /**
     * @brief The certificate management dialog box operation timed out.
     * @since 26.1.0
     */
    OH_CERTMANAGER_DIALOG_OPERATION_TIMEOUT = 29700009,

    /**
     * @brief APIs cannot be invoked concurrently.
     * @since 26.1.0
     */
    OH_CERTMANAGER_DIALOG_NOT_CONCURRENT_SUPPORT = 29700010
} OH_CertManager_Dialog_ErrorCode;

/**
 * @brief Ability type.
 * @since 26.1.0
 */
typedef enum {
    /**
     * @brief The ability of the UkeyAuthExtensionAbility type.
     * @since 26.1.0
     */
    OH_CERTMANAGER_UKEY_AUTH_EXTENSION_ABILITY = 1
} OH_CertManager_AbilityType;

/**
 * @brief Information about the USB key authentication dialog box to be opened.
 * @since 26.1.0
 */
typedef struct {
    /**
     * @brief Ability name of the USB key authentication dialog box. The value contains a maximum of 256 bytes and
     * cannot be empty.
     * @since 26.1.0
     */
    OH_CM_Blob abilityName;

    /**
     * @brief Ability type of the USB key authentication dialog box. Currently, only the
     * OH_CERTMANAGER_UKEY_AUTH_EXTENSION_ABILITY type is supported.
     * @since 26.1.0
     */
    OH_CertManager_AbilityType abilityType;
} OH_CertManager_UkeyAuthDialogInfo;

/**
 * @brief USB key PIN authentication request.
 * @since 26.1.0
 */
typedef struct {
    /**
     * @brief Indicates the unique identifier of the USB Key certificate credential. The length is greater than 0 and
     * less than 256.
     * @since 26.1.0
     */
    OH_CM_Blob keyUri;

    /**
     * @brief Timeout interval of the USB key authentication dialog box. Unit: s. The value must be an integer ranging
     * from 180 to 600. If the value is not within the range, the default value 300 is used.
     * @since 26.1.0
     */
    uint32_t timeoutDuration;

    /**
     * @brief User-defined data in the USB Key Authentication dialog box. The value contains a maximum of 2048 bytes.
     * @since 26.1.0
     */
    OH_CM_Blob customData;
} OH_CertManager_UkeyAuthRequest;

/**
 * @brief Defines the callback function for USB key PIN authentication. The resultCode parameter indicates the error
 * code of certificate management. For details, see the error code definition of the
 * {@link OH_CertManager_OpenAuthDialogForUkeyProvider} function. The callerContext parameter is the context information
 * of the caller, which is specified by the {@link OH_CertManager_OpenAuthDialogForUkeyProvider} function.
 * @since 26.1.0
 */
typedef void (*OH_CertManager_UkeyAuthDialogResultCallback)(int32_t resultCode, void *callerContext);

#ifdef __cplusplus
}
#endif

/** @} */
#endif /* CM_DIALOG_TYPE_H */
