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

//! Provides a safe wrapper for the `IHwCryptoKey` AIDL interface.
#![no_std]

extern crate alloc;

use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
mod error;
mod hmac;

use android_hardware_security_see_hwcrypto::aidl::android::hardware::security::see::hwcrypto::{
    types::{
        ExplicitKeyMaterial::ExplicitKeyMaterial, HmacOperationParameters::HmacOperationParameters,
        OpaqueKeyToken::OpaqueKeyToken, OperationData::OperationData,
    },
    CryptoOperation::CryptoOperation,
    CryptoOperationSet::CryptoOperationSet,
    IHwCryptoKey::{
        ClearKeyPolicy::ClearKeyPolicy, DerivedKey::DerivedKey,
        DerivedKeyParameters::DerivedKeyParameters, DerivedKeyPolicy::DerivedKeyPolicy,
    },
    IHwCryptoOperations::IHwCryptoOperations,
    IOpaqueKey::IOpaqueKey,
    KeyPolicy::KeyPolicy,
    OperationParameters::OperationParameters,
};
use android_hardware_security_see_hwcrypto::binder::Strong;

// Re-export AIDL types for convenient use by clients of this module.
pub use android_hardware_security_see_hwcrypto::aidl::android::hardware::security::see::hwcrypto::IHwCryptoKey::{
    DeviceKeyId::DeviceKeyId,
    DiceBoundDerivationKey::DiceBoundDerivationKey,
    DiceCurrentBoundKeyResult::DiceCurrentBoundKeyResult,
    DiceBoundKeyResult::DiceBoundKeyResult,
    KeySlot::KeySlot,
    IHwCryptoKey,
};
pub use error::{Error, Result};
pub use hmac::HwCryptoHmac;

/// A strong reference to an opaque hardware-bound key.
pub type OpaqueKey = Strong<dyn IOpaqueKey>;

/// Encapsulates `IHwCryptoOperations` binder connection.
#[derive(Debug)]
pub(crate) struct HwCryptoOperations(Strong<dyn IHwCryptoOperations>);

impl HwCryptoOperations {
    /// Computes an HMAC for the given `context` data using an opaque hardware key.
    ///
    /// This method constructs and processes a command list for the `IHwCryptoOperations` HAL
    /// to perform the HMAC operation entirely within Trusted HAL, without exposing the key
    /// material.
    pub(crate) fn hmac(&self, key: OpaqueKey, context: &[u8]) -> Result<Vec<u8>> {
        // Build the command list.
        let hmac_parameters = HmacOperationParameters { key: Some(key) };
        let op_parameters = OperationParameters::Hmac(hmac_parameters);
        let operations = vec![
            CryptoOperation::DataOutput(OperationData::DataBuffer(Vec::new())),
            CryptoOperation::SetOperationParameters(op_parameters),
            CryptoOperation::DataInput(OperationData::DataBuffer(context.to_vec())),
            CryptoOperation::Finish(None),
        ];
        let mut crypto_sets = vec![CryptoOperationSet { context: None, operations }];

        // Execute the command list.
        self.0.processCommandList(&mut crypto_sets)?;

        let result_set = crypto_sets
            .into_iter()
            .next()
            .ok_or(Error::Unexpected("Hardware returned no operation sets".to_string()))?;
        let output_op = result_set
            .operations
            .into_iter()
            .next()
            .ok_or(Error::Unexpected("Operation set was empty".to_string()))?;
        match output_op {
            CryptoOperation::DataOutput(OperationData::DataBuffer(mac)) => Ok(mac),
            _ => Err(Error::Unexpected(
                "First operation was not the expected DataOutput".to_string(),
            )),
        }
    }
}

/// A client for the `IHwCryptoKey` Trusted HAL.
///
/// This struct holds a strong reference to the remote binder service, providing
/// high-level methods for key derivation and management operations. An instance of
/// this struct represents an active connection.
#[derive(Debug, Clone)]
pub struct HwCryptoKey {
    inner: Strong<dyn IHwCryptoKey>,
}

impl HwCryptoKey {
    /// Creates a new `HwCryptoKey` client from an existing `IHwCryptoKey` strong reference.
    pub fn new(inner: Strong<dyn IHwCryptoKey>) -> Self {
        Self { inner }
    }

    /// Returns the client current DICE policy.
    /// This policy is encrypted and considered opaque from the client perspective.
    pub fn current_dice_policy(&self) -> Result<Vec<u8>> {
        Ok(self.inner.getCurrentDicePolicy()?)
    }

    /// Derives a key that is bound to the given DICE policy.
    pub fn derive_dice_policy_bound_key(
        &self,
        derivation_key: &DiceBoundDerivationKey,
        dice_policy: &[u8],
    ) -> Result<DiceBoundKeyResult> {
        Ok(self.inner.deriveDicePolicyBoundKey(derivation_key, dice_policy)?)
    }

    /// Derives a new key from the given parameters.
    pub fn derive_key(&self, params: &DerivedKeyParameters) -> Result<DerivedKey> {
        Ok(self.inner.deriveKey(params)?)
    }

    /// Derives a clear (plaintext) key of a specified size `N`.
    pub fn derive_clear_key<const N: usize>(
        &self,
        derivation_key: Option<OpaqueKey>,
        context: &[u8],
    ) -> Result<[u8; N]> {
        let params = DerivedKeyParameters {
            derivationKey: derivation_key,
            keyPolicy: DerivedKeyPolicy::ClearKeyPolicy(ClearKeyPolicy {
                keySizeBytes: N.try_into()?,
            }),
            context: context.to_vec(),
        };
        let derived_key = self.derive_key(&params)?;

        let DerivedKey::ExplicitKey(raw_key) = derived_key else {
            return Err(Error::Unexpected(
                "derive_key did not return an explicit key as expected".to_string(),
            ));
        };
        raw_key
            .try_into()
            .map_err(|v: Vec<u8>| Error::VecConversion { expected: N, actual: v.len() })
    }

    /// Retrieves the opaque keyslot material from the given key slot.
    pub fn get_keyslot_data(&self, slot: KeySlot) -> Result<OpaqueKey> {
        Ok(self.inner.getKeyslotData(slot)?)
    }

    /// Derives a key that is bound to the client's current DICE policy.
    pub fn derive_current_dice_policy_bound_key(
        &self,
        derivation_key: &DiceBoundDerivationKey,
    ) -> Result<DiceCurrentBoundKeyResult> {
        Ok(self.inner.deriveCurrentDicePolicyBoundKey(derivation_key)?)
    }

    /// Imports a key from a different client service instance
    pub fn key_token_import(
        &self,
        key_token: &OpaqueKeyToken,
        sealing_client_policy: &[u8],
    ) -> Result<Strong<dyn IOpaqueKey>> {
        Ok(self.inner.keyTokenImport(key_token, sealing_client_policy)?)
    }

    /// Imports a SW clear key into the secure environment
    pub fn import_clear_key(
        &self,
        key_to_be_imported: &ExplicitKeyMaterial,
        new_key_policy: &KeyPolicy,
    ) -> Result<Strong<dyn IOpaqueKey>> {
        Ok(self.inner.importClearKey(key_to_be_imported, new_key_policy)?)
    }

    /// Returns an interface used to work on opaque keys
    pub fn get_hwcrypto_operations(&self) -> Result<Strong<dyn IHwCryptoOperations>> {
        Ok(self.inner.getHwCryptoOperations()?)
    }
}
