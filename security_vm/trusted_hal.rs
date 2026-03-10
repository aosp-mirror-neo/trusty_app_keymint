/*
* Copyright (C) 2025 The Android Open Source Project
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
*      http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
*/

//! Regroups Trusted HAL structs exposed to KeyMint Security VM.

// TODO(b/438121485): Factor out trusted hal wrapper of keymint into a
// reusable rust crate

use super::common::KmResult;
use android_hardware_security_see_devicestate::aidl::android::hardware::security::see::devicestate::IDeviceState::IDeviceState;
use android_hardware_security_see_devicestate::binder::{Result, Strong};
use secure_storage_aidl_wrapper::{SecureStorage, Availability, Filesystem, Integrity, Session};
use kmr_common::km_err;
use service_manager::wait_for_interface;
use hwcrypto_thal::{HwCryptoKey, IHwCryptoKey};

const DEVICE_STATE_SERVICE_NAME: &str =
    "android.hardware.security.see.devicestate.IDeviceState/default";
const HW_CRYPTO_KEY_SERVICE_NAME: &str =
    "android.hardware.security.see.hwcrypto.IHwCryptoKey/default";

/// Creates a new IDeviceState binder.
///
/// This is a convenience function that connects to the `IDeviceState` service.
pub(super) fn new_device_state() -> Result<Strong<dyn IDeviceState>> {
    Ok(wait_for_interface::<dyn IDeviceState>(DEVICE_STATE_SERVICE_NAME)?)
}

#[cfg(feature = "use_in_memory_storage_mock")]
pub(super) fn new_secure_storage() -> KmResult<SecureStorage> {
    let storage = secure_storage_mock::SecureStorageMock::default().to_binder();
    Ok(SecureStorage::new(storage))
}

#[cfg(not(feature = "use_in_memory_storage_mock"))]
pub(super) fn new_secure_storage() -> KmResult<SecureStorage> {
    use android_hardware_security_see_storage::aidl::android::hardware::security::see::storage::ISecureStorage::ISecureStorage;

    const DEFAULT_SECURE_STORAGE_SERVICE_NAME: &str =
        "android.hardware.security.see.storage.ISecureStorage/default";

    let storage = wait_for_interface::<dyn ISecureStorage>(DEFAULT_SECURE_STORAGE_SERVICE_NAME)
        .map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))?;
    Ok(SecureStorage::new(storage))
}

/// Creates a new transactional session for the tamper-proof filesystem.
pub(super) fn new_early_persistent_fs_session(storage: &SecureStorage) -> KmResult<Session> {
    const EARLY_ACCESS_PERSISTENT_FS: Filesystem = Filesystem {
        integrity: Integrity::TAMPER_DETECT,
        availability: Availability::BEFORE_USERDATA,
        persistent: true,
    };
    storage
        .start_session(&EARLY_ACCESS_PERSISTENT_FS)
        .map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))
}

/// Creates a new IHwCryptoKey binder.
pub(super) fn new_hw_crypto_key() -> KmResult<HwCryptoKey> {
    let hw_crypto_key_service = wait_for_interface::<dyn IHwCryptoKey>(HW_CRYPTO_KEY_SERVICE_NAME)
        .map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))?;
    Ok(HwCryptoKey::new(hw_crypto_key_service))
}
