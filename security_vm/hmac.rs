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

//! Implementation of `DeviceHmac` trait for the KeyMint Security VM.

use super::common::KmResult;
use hwcrypto_thal::{HwCryptoHmac, HwCryptoKey};
use kmr_common::{crypto, km_err};
use kmr_ta::device::DeviceHmac;

/// Implementation of DeviceHmac using the HwCryptoHmac backed by IHwCryptoKey Trusted HAL.
pub(super) struct VmDeviceHmac(HwCryptoHmac);

impl VmDeviceHmac {
    /// Creates a new `VmDeviceHmac` instance.
    pub(super) fn new(hw_crypto_key: HwCryptoKey) -> KmResult<Self> {
        let hw_crypto_hmac = HwCryptoHmac::new(hw_crypto_key).map_err(|e| {
            km_err!(SecureHwCommunicationFailed, "HwCryptoHmac::new operation failed: {:?}", e)
        })?;
        Ok(Self(hw_crypto_hmac))
    }
}

impl DeviceHmac for VmDeviceHmac {
    fn hmac(&self, _imp: &dyn crypto::Hmac, data: &[u8]) -> KmResult<Vec<u8>> {
        self.0.hmac(data).map_err(|e| {
            km_err!(SecureHwCommunicationFailed, "HwCryptoHmac::hmac operation failed: {:?}", e)
        })
    }
}
