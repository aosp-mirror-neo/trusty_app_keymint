// Copyright 2025, The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Implementation of HwCryptoHmac for the hwcrypto_thal crate.

use crate::error::Result;
use crate::{HwCryptoKey, HwCryptoOperations, KeySlot, OpaqueKey};
use alloc::vec::Vec;

/// An implementation helper for HMAC operations, initialized using `HwCryptoKey`.
///
/// In this implementation, no clear Device HMAC key is returned.
/// The MAC is computed via the IHwCryptoOperations HAL.
#[derive(Debug)]
pub struct HwCryptoHmac {
    hw_crypto_ops: HwCryptoOperations,
    authtoken_hmac_key: OpaqueKey,
}

impl HwCryptoHmac {
    /// Creates a new HwCryptoHmac object. This method makes IPC calls and may return an error if
    /// it fails.
    pub fn new(hw_crypto_key: HwCryptoKey) -> Result<Self> {
        let hw_crypto_ops = HwCryptoOperations(hw_crypto_key.get_hwcrypto_operations()?);
        let authtoken_hmac_key =
            hw_crypto_key.get_keyslot_data(KeySlot::KEYMINT_SHARED_HMAC_KEY)?;
        Ok(Self { hw_crypto_ops, authtoken_hmac_key })
    }

    /// Calculates the HMAC over the data using the agreed device HMAC key managed by
    /// the IHwCryptoKey Trusted HAL.
    pub fn hmac(&self, data: &[u8]) -> Result<Vec<u8>> {
        self.hw_crypto_ops.hmac(self.authtoken_hmac_key.clone(), data)
    }
}
