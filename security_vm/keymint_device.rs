/*
 * Copyright (C) 2026 The Android Open Source Project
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

//! Provides the `IKeyMintDevice` binder implementation for the KeyMint TA

use alloc::{rc::Rc, vec::Vec};
use android_hardware_security_keymint::aidl::android::hardware::security::keymint::{
    AttestationKey::AttestationKey, BeginResult::BeginResult,
    HardwareAuthToken::HardwareAuthToken,
    IKeyMintDevice::{BnKeyMintDevice, IKeyMintDevice},
    KeyCharacteristics::KeyCharacteristics, KeyCreationResult::KeyCreationResult,
    KeyFormat::KeyFormat, KeyMintHardwareInfo::KeyMintHardwareInfo,
    KeyParameter::KeyParameter, KeyPurpose::KeyPurpose,
};
use android_hardware_security_secureclock::aidl::android::hardware::security::secureclock::TimeStampToken::TimeStampToken;
use android_hardware_security_keymint::binder::{self, Status};
use core::cell::{RefCell, RefMut};
use fragile::Fragile;
use kmr_hal_conversions::{failed_conversion, Innto, TryInnto};
use kmr_ta::KeyMintTa;
use kmr_wire::keymint::{ErrorCode, KeyParam};
use super::operation::VmKeyMintOperation;
use super::common::km_error_to_binder_status;

fn aidl_to_wire_key_params(params: &[KeyParameter]) -> binder::Result<Vec<KeyParam>> {
    params
        .iter()
        .filter_map(|p| p.try_innto().transpose())
        .collect::<Result<Vec<_>, _>>()
        .map_err(failed_conversion)
}

/// Implementation of the `IKeyMintDevice` binder for KeyMint.
pub(super) struct VmKeyMintDevice {
    km_ta: Fragile<Rc<RefCell<KeyMintTa>>>,
}

impl binder::Interface for VmKeyMintDevice {}

impl VmKeyMintDevice {
    /// Creates a new `IKeyMintDevice` binder service.
    pub(super) fn new_binder(
        km_ta: Fragile<Rc<RefCell<KeyMintTa>>>,
    ) -> binder::Strong<dyn IKeyMintDevice> {
        let service = Self { km_ta };
        BnKeyMintDevice::new_binder(service, binder::BinderFeatures::default())
    }

    fn try_borrow_ta(&self) -> binder::Result<RefMut<'_, KeyMintTa>> {
        self.km_ta.get().try_borrow_mut().map_err(|_| {
            Status::new_exception_str(
                binder::ExceptionCode::TRANSACTION_FAILED,
                Some("KeyMintTa TA is already borrowed; re-entrant call detected!"),
            )
        })
    }
}

impl IKeyMintDevice for VmKeyMintDevice {
    fn getHardwareInfo(&self) -> binder::Result<KeyMintHardwareInfo> {
        let ta = self.try_borrow_ta()?;

        ta.get_hardware_info()
            .map(|hw_info| hw_info.innto())
            .map_err(|e| km_error_to_binder_status(e, "VmKeyMintDevice::getHardwareInfo"))
    }

    fn addRngEntropy(&self, data: &[u8]) -> binder::Result<()> {
        let mut ta = self.try_borrow_ta()?;

        ta.add_rng_entropy(data)
            .map_err(|e| km_error_to_binder_status(e, "VmKeyMintDevice::addRngEntropy"))
    }

    fn generateKey(
        &self,
        key_params: &[KeyParameter],
        attestation_key: Option<&AttestationKey>,
    ) -> binder::Result<KeyCreationResult> {
        let wire_key_params = aidl_to_wire_key_params(key_params)?;

        let wire_attestation_key = attestation_key
            .cloned()
            .map(|ak| ak.try_innto())
            .transpose()
            .map_err(failed_conversion)?;

        let mut ta = self.try_borrow_ta()?;

        ta.generate_key(&wire_key_params, wire_attestation_key)
            .map(|res| res.innto())
            .map_err(|e| km_error_to_binder_status(e, "VmKeyMintDevice::generateKey"))
    }

    fn importKey(
        &self,
        key_params: &[KeyParameter],
        key_format: KeyFormat,
        key_data: &[u8],
        attestation_key: Option<&AttestationKey>,
    ) -> binder::Result<KeyCreationResult> {
        let wire_key_params = aidl_to_wire_key_params(key_params)?;

        let wire_key_format = key_format.try_innto().map_err(failed_conversion)?;

        let wire_attestation_key = attestation_key
            .cloned()
            .map(|ak| ak.try_innto())
            .transpose()
            .map_err(failed_conversion)?;

        let mut ta = self.try_borrow_ta()?;

        ta.import_key(
            &wire_key_params,
            wire_key_format,
            key_data,
            wire_attestation_key,
            kmr_ta::keys::KeyImport::NonWrapped,
        )
        .map(|res| res.innto())
        .map_err(|e| km_error_to_binder_status(e, "VmKeyMintDevice::importKey"))
    }

    fn importWrappedKey(
        &self,
        wrapped_key_data: &[u8],
        wrapping_key_blob: &[u8],
        masking_key: &[u8],
        unwrapping_params: &[KeyParameter],
        password_sid: i64,
        biometric_sid: i64,
    ) -> binder::Result<KeyCreationResult> {
        let wire_unwrapping_params = aidl_to_wire_key_params(unwrapping_params)?;

        let mut ta = self.try_borrow_ta()?;

        ta.import_wrapped_key(
            wrapped_key_data,
            wrapping_key_blob,
            masking_key,
            &wire_unwrapping_params,
            password_sid,
            biometric_sid,
        )
        .map(|res| res.innto())
        .map_err(|e| km_error_to_binder_status(e, "VmKeyMintDevice::importWrappedKey"))
    }

    fn upgradeKey(
        &self,
        key_blob_to_upgrade: &[u8],
        upgrade_params: &[KeyParameter],
    ) -> binder::Result<Vec<u8>> {
        let wire_upgrade_params = aidl_to_wire_key_params(upgrade_params)?;

        let mut ta = self.try_borrow_ta()?;

        ta.upgrade_key(key_blob_to_upgrade, wire_upgrade_params)
            .map_err(|e| km_error_to_binder_status(e, "VmKeyMintDevice::upgradeKey"))
    }

    fn deleteKey(&self, key_blob: &[u8]) -> binder::Result<()> {
        let mut ta = self.try_borrow_ta()?;

        ta.delete_key(key_blob)
            .map_err(|e| km_error_to_binder_status(e, "VmKeyMintDevice::deleteKey"))
    }

    fn deleteAllKeys(&self) -> binder::Result<()> {
        let mut ta = self.try_borrow_ta()?;

        ta.delete_all_keys()
            .map_err(|e| km_error_to_binder_status(e, "VmKeyMintDevice::deleteAllKeys"))
    }

    fn destroyAttestationIds(&self) -> binder::Result<()> {
        Err(Status::new_service_specific_error_str(
            ErrorCode::Unimplemented as i32,
            Some("destroyAttestationIds is deprecated"),
        ))
    }

    fn begin(
        &self,
        purpose: KeyPurpose,
        key_blob: &[u8],
        params: &[KeyParameter],
        auth_token: Option<&HardwareAuthToken>,
    ) -> binder::Result<BeginResult> {
        let wire_purpose = purpose.try_innto().map_err(failed_conversion)?;

        let wire_params = aidl_to_wire_key_params(params)?;

        let wire_auth_token =
            auth_token.cloned().map(|at| at.try_innto()).transpose().map_err(failed_conversion)?;

        let mut ta = self.try_borrow_ta()?;

        ta.begin_operation(wire_purpose, key_blob, wire_params, wire_auth_token)
            .map(|res| BeginResult {
                challenge: res.challenge,
                params: res.params.innto(),
                operation: Some(VmKeyMintOperation::new_binder(self.km_ta.clone(), res.op_handle)),
            })
            .map_err(|e| km_error_to_binder_status(e, "VmKeyMintDevice::begin"))
    }

    fn deviceLocked(
        &self,
        _password_only: bool,
        _timestamp_token: Option<&TimeStampToken>,
    ) -> binder::Result<()> {
        Err(Status::new_service_specific_error_str(
            ErrorCode::Unimplemented as i32,
            Some("deviceLocked is deprecated"),
        ))
    }

    fn earlyBootEnded(&self) -> binder::Result<()> {
        let mut ta = self.try_borrow_ta()?;

        ta.early_boot_ended()
            .map_err(|e| km_error_to_binder_status(e, "VmKeyMintDevice::earlyBootEnded"))
    }

    fn convertStorageKeyToEphemeral(&self, storage_key_blob: &[u8]) -> binder::Result<Vec<u8>> {
        let ta = self.try_borrow_ta()?;

        ta.convert_storage_key_to_ephemeral(storage_key_blob).map_err(|e| {
            km_error_to_binder_status(e, "VmKeyMintDevice::convertStorageKeyToEphemeral")
        })
    }

    fn getKeyCharacteristics(
        &self,
        key_blob: &[u8],
        app_id: &[u8],
        app_data: &[u8],
    ) -> binder::Result<Vec<KeyCharacteristics>> {
        let ta = self.try_borrow_ta()?;

        ta.get_key_characteristics(key_blob, app_id.to_vec(), app_data.to_vec())
            .map(|res| res.innto())
            .map_err(|e| km_error_to_binder_status(e, "VmKeyMintDevice::getKeyCharacteristics"))
    }

    fn getRootOfTrustChallenge(&self) -> binder::Result<[u8; 16]> {
        let mut ta = self.try_borrow_ta()?;

        ta.get_root_of_trust_challenge()
            .map_err(|e| km_error_to_binder_status(e, "VmKeyMintDevice::getRootOfTrustChallenge"))
    }

    fn getRootOfTrust(&self, challenge: &[u8; 16]) -> binder::Result<Vec<u8>> {
        let mut ta = self.try_borrow_ta()?;

        ta.get_root_of_trust(challenge)
            .map_err(|e| km_error_to_binder_status(e, "VmKeyMintDevice::getRootOfTrust"))
    }

    fn sendRootOfTrust(&self, root_of_trust: &[u8]) -> binder::Result<()> {
        let mut ta = self.try_borrow_ta()?;

        ta.send_root_of_trust(root_of_trust)
            .map_err(|e| km_error_to_binder_status(e, "VmKeyMintDevice::sendRootOfTrust"))
    }

    fn setAdditionalAttestationInfo(&self, info: &[KeyParameter]) -> binder::Result<()> {
        let wire_info = aidl_to_wire_key_params(info)?;

        let mut ta = self.try_borrow_ta()?;

        ta.set_additional_attestation_info(wire_info).map_err(|e| {
            km_error_to_binder_status(e, "VmKeyMintDevice::setAdditionalAttestationInfo")
        })
    }
}
