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

//! Implementation of `RetrieveKeyMaterial` trait for the KeyMint Security VM.
//!
//! This implementation derives key material from a hardware root of trust
//! using the `IHwCryptoKey` Trusted HAL. It relies on DICE policies to
//! ensure keys are hardware-bound and consistent.

use super::common::{Context, KmResult};
use super::trusted_hal::{new_early_persistent_fs_session, new_secure_storage};
use crate::consts::keys::TRUSTY_KM_WRAPPING_KEY_SIZE;
use alloc::boxed::Box;
use hwcrypto_thal::{self, DeviceKeyId, DiceBoundDerivationKey, DiceBoundKeyResult, HwCryptoKey};
use kmr_common::{crypto, km_err};
use kmr_ta::device::{DeviceHmac, RetrieveKeyMaterial};
use log::{debug, info};
use secure_storage_aidl_wrapper::OPEN_READ_WRITE;
use serde::{Deserialize, Serialize};

const ROOT_KEK_CONTEXT: &[u8] = b"trusty_km_root_kek_v1";

const UNIQUE_ID_KEY_SIZE: usize = 32;
const UNIQUE_ID_KEY_DICE_POLICY_FILE: &str = "UniqueIDKeyDicePolicy_1";
const UNIQUE_ID_KEY_CONTEXT: &[u8] = b"trusty_km_unique_id_v1";
const UNIQUE_ID_SIZE: usize = 32;
const UNIQUE_ID_LABEL: &[u8] = b"UniqueID HBK 32B";

/// An implementation of `RetrieveKeyMaterial` that uses the `HwCryptoKey` service.
///
/// This struct maintains a persistent connection to the hardware crypto service to
/// avoid the overhead of reconnecting for each key retrieval operation.
#[derive(Debug)]
pub(super) struct VmRetrieveKeyMaterial {
    hw_crypto_key: HwCryptoKey,
}

impl VmRetrieveKeyMaterial {
    /// Creates a new `VmRetrieveKeyMaterial` instance.
    pub(super) fn new(hw_crypto_key: HwCryptoKey) -> Self {
        Self { hw_crypto_key }
    }

    fn current_dice_policy_context(&self) -> KmResult<Vec<u8>> {
        DicePolicyContext::V1(
            self.hw_crypto_key
                .current_dice_policy()
                .map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))?,
        )
        .to_bytes()
    }

    fn derive_dice_policy_bound_key(
        &self,
        dice_policy_context: &[u8],
    ) -> KmResult<DiceBoundKeyResult> {
        let DicePolicyContext::V1(dice_policy) =
            DicePolicyContext::from_bytes(dice_policy_context)?;
        let derivation_key = DiceBoundDerivationKey::KeyId(DeviceKeyId::DEVICE_BOUND_KEY);
        self.hw_crypto_key
            .derive_dice_policy_bound_key(&derivation_key, &dice_policy)
            .map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))
    }

    fn get_or_create_unique_id_dice_policy(&self) -> KmResult<Vec<u8>> {
        let storage = new_secure_storage()?;
        let session = new_early_persistent_fs_session(&storage)?;
        let file = session
            .open_file(UNIQUE_ID_KEY_DICE_POLICY_FILE, &OPEN_READ_WRITE)
            .map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))?;

        if file.is_empty().map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))? {
            info!("No DICE policy found in storage; generating and storing a new one.");
            let policy = self.current_dice_policy_context()?;
            debug!("Generated new DICE policy of size {} bytes.", policy.len());
            file.write_all_at(0, &policy)
                .map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))?;
            session.close().map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))?;
            info!("Successfully stored new DICE policy.");
            Ok(policy)
        } else {
            let policy =
                file.read_all().map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))?;
            debug!("Read DICE policy of size {} bytes from storage.", policy.len());
            Ok(policy)
        }
    }
}

impl RetrieveKeyMaterial for VmRetrieveKeyMaterial {
    /// Retrieves the root Key Encryption Key (KEK).
    fn root_kek(&self, context: &[u8]) -> KmResult<crypto::OpaqueOr<crypto::hmac::Key>> {
        let key_result = self.derive_dice_policy_bound_key(context)?;
        let key: [u8; TRUSTY_KM_WRAPPING_KEY_SIZE] = self
            .hw_crypto_key
            .derive_clear_key(key_result.diceBoundKey, ROOT_KEK_CONTEXT)
            .map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))?;
        Ok(crypto::hmac::Key::new(key.to_vec()).into())
    }

    /// Returns a versioned, serialized DICE policy context for use with `root_kek`.
    fn kek_context(&self) -> KmResult<Vec<u8>> {
        self.current_dice_policy_context()
    }

    /// Checks if a KEK context is outdated.
    ///
    /// Returns `true` if the DICE policy embedded in the `kek_context` is older
    /// than the current policy. See b/445380117 for more context.
    fn kek_context_is_outdated(&self, kek_context: &[u8]) -> KmResult<bool> {
        let key_result = self.derive_dice_policy_bound_key(kek_context)?;
        Ok(!key_result.dicePolicyWasCurrent)
    }

    fn kak(&self) -> KmResult<crypto::OpaqueOr<crypto::aes::Key>> {
        Err(km_err!(
            Unimplemented,
            "KAK is not supported in security VM. \
             See b/447285715 for more details."
        ))
    }

    /// This method is not supported in the Security VM configuration.
    ///
    /// The `ISharedSecret` HAL, which would use this key agreement, is
    /// handled outside of the KeyMint TA in this environment. Calling this
    /// method will result in a panic.
    fn hmac_key_agreed(&self, _key: &crypto::hmac::Key) -> Option<Box<dyn DeviceHmac>> {
        unimplemented!(
            "ISharedSecret is not used by KeyMint in the Security VM; \
            this method should not be called."
        )
    }

    fn unique_id_hbk(&self, ckdf: &dyn crypto::Ckdf) -> KmResult<crypto::hmac::Key> {
        debug!("Generating unique ID hardware-bound key.");
        let dice_policy = self.get_or_create_unique_id_dice_policy()?;
        let key_result = self.derive_dice_policy_bound_key(&dice_policy)?;
        let key: [u8; UNIQUE_ID_KEY_SIZE] = self
            .hw_crypto_key
            .derive_clear_key(key_result.diceBoundKey, UNIQUE_ID_KEY_CONTEXT)
            .map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))?;
        let key = crypto::OpaqueOr::Explicit(crypto::aes::Key::Aes256(key));

        debug!("Deriving final HMAC key using CKDF.");
        ckdf.ckdf(&key, UNIQUE_ID_LABEL, &[], UNIQUE_ID_SIZE).map(crypto::hmac::Key::new)
    }
}

/// A versioned context containing a DICE policy for key derivation.
///
/// This wrapper allows the policy format to evolve over time while maintaining
/// backward compatibility. It is serialized to CBOR for storage and transport.
#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
enum DicePolicyContext {
    V1(Vec<u8>),
}

impl DicePolicyContext {
    /// Serializes the `DicePolicyContext` into a CBOR byte vector.
    fn to_bytes(&self) -> KmResult<Vec<u8>> {
        let mut bytes = Vec::new();
        ciborium::into_writer(&self, &mut bytes).context("serialize dice policy context")?;
        Ok(bytes)
    }

    /// Deserializes a CBOR byte slice into a `DicePolicyContext`.
    fn from_bytes(bytes: &[u8]) -> KmResult<Self> {
        ciborium::from_reader(bytes).context("deserialize dice policy context")
    }
}
