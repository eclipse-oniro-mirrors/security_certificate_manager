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
 * @file cm_dialog_api.h
 *
 * @brief Defines the APIs for opening the certificate management dialog box.
 * @include <device_certificate/certmanager/cm_dialog_api.h>
 * @library libohcert_manager.z.so
 * @kit DeviceCertificateKit
 * @syscap SystemCapability.Security.CertificateManagerDialog
 * @since 26.1.0
 */

#ifndef CM_DIALOG_API_H
#define CM_DIALOG_API_H

#include "cm_dialog_type.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Opens the PIN authentication dialog box for the USB key. This MPI can be invoked only by applications driven
 * by the USB key. Customize dialog boxes in scenarios such as payment and certificate update. The USB key
 * authentication dialog box needs to be implemented by the USB key driver application. This interface is invoked
 * asynchronously and uses OH_CertManager_UkeyAuthDialogResultCallback to return the result.
 * @permission ohos.permission.CRYPTO_EXTENSION_REGISTER
 * @param dialogInfo [in] USB key PIN authentication dialog box to be opened.
 * @param ukeyAuthRequest [in] USB key authentication request.
 * @param callback [in] Callback function, which returns the asynchronous invoking result.
 * @param callerContext [in] Context information of the caller, which is returned to the caller in the callback
 * function.
 * @return Indicates the error code of certificate management, including the return value of a function and the
 * definition of the result code of callback.<ul>
 * <li>{@link OH_CertManager_Dialog_ErrorCode#OH_CERTMANAGER_DIALOG_SUCCESS}: Operation succeeded. </li>
 * <li>{@link OH_CertManager_Dialog_ErrorCode#OH_CERTMANAGER_DIALOG_HAS_NO_PERMISSION}: Failed to verify the
 * permission. </li>
 * <li>{@link OH_CertManager_Dialog_ErrorCode#OH_CERTMANAGER_DIALOG_CAPABILITY_NOT_SUPPORTED}: The device does not
 * support this function. </li>
 * <li>{@link OH_CertManager_Dialog_ErrorCode#OH_CERTMANAGER_DIALOG_INNER_FAILURE}: Internal error. Please try
 * again. Possible causes:
 * <br>1. The IPC communication fails.
 * <br>2. Memory operation error.
 * <br>3. File operation error. </li>
 * <li>{@link OH_CertManager_Dialog_ErrorCode#OH_CERTMANAGER_DIALOG_OPERATION_CANCELED}: The user cancels the
 * operation in the USB Key Authentication dialog box.
 * </li>
 * <li>{@link OH_CertManager_Dialog_ErrorCode#OH_CERTMANAGER_DIALOG_OPERATION_FAILED}: USB key PIN authentication
 * failed. Possible causes:
 * <br>1. The specified keyUri does not exist.
 * <br>2. If the USB key status is abnormal, ask the user to check the USB key status. </li>
 * <li>{@link OH_CertManager_Dialog_ErrorCode#OH_CERTMANAGER_DIALOG_NOT_COMPLY_SECURITY_POLICY}: The operation does
 * not comply with the security policy of the device.
 * Only PC/2in1 devices can start the UkeyAuthExtensionAbility dialog box. </li>
 * <li>{@link OH_CertManager_Dialog_ErrorCode#OH_CERTMANAGER_DIALOG_PARAMETER_VALIDATION_FAILED}: Input parameter
 * validation failed. Possible causes:
 * <br>1. The parameter format is incorrect.
 * <br>2. The parameter range is invalid. </li>
 * <li>{@link OH_CertManager_Dialog_ErrorCode#OH_CERTMANAGER_DIALOG_OPERATION_TIMEOUT}: The user's operation in the
 * USB key authentication dialog box times out.
 * </li>
 * <li>{@link OH_CertManager_Dialog_ErrorCode#OH_CERTMANAGER_DIALOG_NOT_CONCURRENT_SUPPORT}: The API does not
 * support concurrent invoking. </li>
 * </ul>
 * @since 26.1.0
 */
int32_t OH_CertManager_OpenAuthDialogForUkeyProvider(const OH_CertManager_UkeyAuthDialogInfo *dialogInfo,
    const OH_CertManager_UkeyAuthRequest *ukeyAuthRequest, OH_CertManager_UkeyAuthDialogResultCallback callback,
    const void *callerContext);

#ifdef __cplusplus
}
#endif

/** @} */
#endif /* CM_DIALOG_API_H */
