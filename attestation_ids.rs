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

//! Provides type conversions for attestation ID structures.
//!
//! This module defines the `AttestationIdsWrapper` type and implements
//! `From` traits to allow clean, idiomatic conversion between the
//! various attestation ID formats used in the system.

use crate::keymaster_attributes;
use alloc::vec::Vec;
use kmr_common::wire::{self, legacy};

use kmr_common::Error;
use kmr_ta::device::RetrieveAttestationIds;

/// A wrapper around `wire::AttestationIdInfo`.
///
/// This wrapper exists to implement the `From` traits, acting as a
/// central bridge for converting between different attestation ID
/// formats.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct AttestationIdsWrapper {
    wire_info: wire::AttestationIdInfo,
}

impl From<wire::AttestationIdInfo> for AttestationIdsWrapper {
    fn from(wire_info: wire::AttestationIdInfo) -> Self {
        Self { wire_info }
    }
}

impl From<AttestationIdsWrapper> for wire::AttestationIdInfo {
    fn from(wrapper: AttestationIdsWrapper) -> Self {
        wrapper.wire_info
    }
}

#[cfg(feature = "security_vm_km_w_trusted_hal")]
impl From<&crate::security_vm::AttestationIds> for AttestationIdsWrapper {
    fn from(attest_ids: &crate::security_vm::AttestationIds) -> Self {
        wire::AttestationIdInfo {
            brand: attest_ids.brand.clone(),
            device: attest_ids.device.clone(),
            product: attest_ids.product.clone(),
            serial: attest_ids.serial.clone(),
            imei: attest_ids.imei.clone(),
            imei2: attest_ids.imei2.clone(),
            meid: attest_ids.meid.clone(),
            manufacturer: attest_ids.manufacturer.clone(),
            model: attest_ids.model.clone(),
        }
        .into()
    }
}

#[cfg(feature = "security_vm_km_w_trusted_hal")]
impl From<AttestationIdsWrapper> for crate::security_vm::AttestationIds {
    fn from(attest_ids: AttestationIdsWrapper) -> Self {
        crate::security_vm::AttestationIds {
            brand: attest_ids.wire_info.brand.clone(),
            device: attest_ids.wire_info.device.clone(),
            product: attest_ids.wire_info.product.clone(),
            serial: attest_ids.wire_info.serial.clone(),
            imei: attest_ids.wire_info.imei.clone(),
            imei2: attest_ids.wire_info.imei2.clone(),
            meid: attest_ids.wire_info.meid.clone(),
            manufacturer: attest_ids.wire_info.manufacturer.clone(),
            model: attest_ids.wire_info.model.clone(),
        }
    }
}

impl From<keymaster_attributes::AttestationIds> for AttestationIdsWrapper {
    fn from(mut attest_ids: keymaster_attributes::AttestationIds) -> Self {
        let brand = attest_ids.take_brand();
        let device = attest_ids.take_device();
        let product = attest_ids.take_product();
        let serial = attest_ids.take_serial();
        let imei = attest_ids.take_imei();
        let meid = attest_ids.take_meid();
        let manufacturer = attest_ids.take_manufacturer();
        let model = attest_ids.take_model();

        let imei2 = if attest_ids.has_second_imei() {
            attest_ids.take_second_imei()
        } else if cfg!(feature = "auto_second_imei") {
            kmr_common::tag::increment_imei(&imei)
        } else {
            Vec::new()
        };

        wire::AttestationIdInfo {
            brand,
            device,
            product,
            serial,
            imei,
            imei2,
            meid,
            manufacturer,
            model,
        }
        .into()
    }
}

impl From<AttestationIdsWrapper> for keymaster_attributes::AttestationIds {
    fn from(wrapper: AttestationIdsWrapper) -> Self {
        let mut attest_ids = keymaster_attributes::AttestationIds::new();
        let wire::AttestationIdInfo {
            brand,
            device,
            product,
            serial,
            imei,
            imei2,
            meid,
            manufacturer,
            model,
        } = wrapper.wire_info;

        if !brand.is_empty() {
            attest_ids.set_brand(brand);
        }
        if !device.is_empty() {
            attest_ids.set_device(device);
        }
        if !product.is_empty() {
            attest_ids.set_product(product);
        }
        if !serial.is_empty() {
            attest_ids.set_serial(serial);
        }
        if !imei.is_empty() {
            attest_ids.set_imei(imei);
        }
        if !meid.is_empty() {
            attest_ids.set_meid(meid);
        }
        if !manufacturer.is_empty() {
            attest_ids.set_manufacturer(manufacturer);
        }
        if !model.is_empty() {
            attest_ids.set_model(model);
        }
        if !imei2.is_empty() {
            attest_ids.set_second_imei(imei2);
        }
        attest_ids
    }
}

impl From<legacy::SetAttestationIdsRequest> for AttestationIdsWrapper {
    fn from(req: legacy::SetAttestationIdsRequest) -> Self {
        wire::AttestationIdInfo {
            brand: req.brand.clone(),
            device: req.device.clone(),
            product: req.product.clone(),
            serial: req.serial.clone(),
            imei: req.imei.clone(),
            // `imei2` is explicitly set to empty, as this legacy format
            // did not support it.
            imei2: Vec::new(),
            meid: req.meid.clone(),
            manufacturer: req.manufacturer.clone(),
            model: req.model.clone(),
        }
        .into()
    }
}

impl From<legacy::SetAttestationIdsKM3Request> for AttestationIdsWrapper {
    fn from(req: legacy::SetAttestationIdsKM3Request) -> Self {
        let mut wrapper: Self = req.base.clone().into();
        wrapper.wire_info.imei2 = req.second_imei.clone();
        wrapper
    }
}

/// Decorator that modifies the product value in `AttestationIdInfo` by removing
/// any characters after and including the first underscore ('_').
/// For example, "raven_2" becomes "raven".
///
/// This allows the product to ignore variant suffixes in the product identifier
/// for ID attestation, enabling all variants to use a common base identifier.
/// Details for this change are captured in b/504348597.
pub struct VariantAgnosticAttestIds<T>(pub T);

impl<T: RetrieveAttestationIds> RetrieveAttestationIds for VariantAgnosticAttestIds<T> {
    fn get(&self) -> Result<wire::AttestationIdInfo, Error> {
        let mut ids = self.0.get()?;
        if let Some(pos) = ids.product.iter().position(|&x| x == b'_') {
            if pos > 0 {
                ids.product.truncate(pos);
            }
        }
        Ok(ids)
    }

    fn destroy_all(&mut self) -> Result<(), Error> {
        self.0.destroy_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests the round-trip conversion:
    /// wire::AttestationIdInfo -> AttestationIdsWrapper -> keymaster_attributes::AttestationIds
    /// and back:
    /// keymaster_attributes::AttestationIds -> AttestationIdsWrapper -> wire::AttestationIdInfo
    #[test]
    fn test_full_round_trip_conversion() {
        let original_wire_info = wire::AttestationIdInfo {
            brand: b"brand".to_vec(),
            device: b"device".to_vec(),
            product: b"product".to_vec(),
            serial: b"serial".to_vec(),
            imei: b"imei".to_vec(),
            imei2: b"imei2".to_vec(),
            meid: b"meid".to_vec(),
            manufacturer: b"manufacturer".to_vec(),
            model: b"model".to_vec(),
        };

        // 1. Convert wire::AttestationIdInfo -> AttestationIdsWrapper
        let wrapper: AttestationIdsWrapper = original_wire_info.clone().into();
        assert_eq!(wrapper.wire_info, original_wire_info);

        // 2. Convert AttestationIdsWrapper -> keymaster_attributes::AttestationIds
        // We must clone `wrapper` as the `From` impl takes ownership
        let km_ids: keymaster_attributes::AttestationIds = wrapper.clone().into();

        // Check that all fields were set correctly in keymaster_attributes
        assert_eq!(km_ids.get_brand(), &original_wire_info.brand);
        assert_eq!(km_ids.get_device(), &original_wire_info.device);
        assert_eq!(km_ids.get_product(), &original_wire_info.product);
        assert_eq!(km_ids.get_serial(), &original_wire_info.serial);
        assert_eq!(km_ids.get_imei(), &original_wire_info.imei);
        assert_eq!(km_ids.get_second_imei(), &original_wire_info.imei2);
        assert_eq!(km_ids.get_meid(), &original_wire_info.meid);
        assert_eq!(km_ids.get_manufacturer(), &original_wire_info.manufacturer);
        assert_eq!(km_ids.get_model(), &original_wire_info.model);

        // 3. Convert keymaster_attributes::AttestationIds -> AttestationIdsWrapper
        // This `From` impl also takes ownership
        let round_trip_wrapper: AttestationIdsWrapper = km_ids.into();

        // 4. Convert AttestationIdsWrapper -> wire::AttestationIdInfo
        let round_trip_wire_info: wire::AttestationIdInfo = round_trip_wrapper.into();

        // 5. Assert equality with the original
        assert_eq!(original_wire_info, round_trip_wire_info);
    }

    /// Tests the round-trip conversion with empty fields.
    /// This verifies the `if !field.is_empty()` logic in the `From<Wrapper>` impl
    /// and the `auto_second_imei` logic in the `From<AttestationIds>` impl.
    #[test]
    fn test_empty_round_trip_conversion() {
        let original_wire_info_empty = wire::AttestationIdInfo {
            brand: Vec::new(),
            device: Vec::new(),
            product: Vec::new(),
            serial: Vec::new(),
            imei: Vec::new(),
            imei2: Vec::new(),
            meid: Vec::new(),
            manufacturer: Vec::new(),
            model: Vec::new(),
        };

        // 1. Convert wire::AttestationIdInfo -> AttestationIdsWrapper
        let wrapper: AttestationIdsWrapper = original_wire_info_empty.clone().into();

        // 2. Convert AttestationIdsWrapper -> keymaster_attributes::AttestationIds
        let km_ids: keymaster_attributes::AttestationIds = wrapper.into();

        // The resulting keymaster_attributes::AttestationIds should be empty
        // (because all checks `!is_empty()` would fail)
        assert_eq!(km_ids, keymaster_attributes::AttestationIds::new());
        assert!(!km_ids.has_brand());
        assert!(!km_ids.has_imei());
        assert!(!km_ids.has_second_imei());

        // 3. Convert keymaster_attributes::AttestationIds -> AttestationIdsWrapper
        let round_trip_wrapper: AttestationIdsWrapper = km_ids.into();

        // 4. Convert AttestationIdsWrapper -> wire::AttestationIdInfo
        let round_trip_wire_info: wire::AttestationIdInfo = round_trip_wrapper.into();

        // 5. Assert equality with the *expected* result
        let mut expected_wire_info = original_wire_info_empty;
        if cfg!(feature = "auto_second_imei") {
            expected_wire_info.imei2 = kmr_common::tag::increment_imei(&Vec::new());
        }

        assert_eq!(round_trip_wire_info, expected_wire_info);
    }

    /// Tests the one-way conversion from `legacy::SetAttestationIdsRequest`.
    #[test]
    fn test_from_legacy_request() {
        let legacy_req = legacy::SetAttestationIdsRequest {
            brand: b"legacy_brand".to_vec(),
            device: b"legacy_device".to_vec(),
            product: b"legacy_product".to_vec(),
            serial: b"legacy_serial".to_vec(),
            imei: b"legacy_imei".to_vec(),
            meid: b"legacy_meid".to_vec(),
            manufacturer: b"legacy_manufacturer".to_vec(),
            model: b"legacy_model".to_vec(),
        };

        // Action
        let wrapper: AttestationIdsWrapper = legacy_req.clone().into();
        let wire_info: wire::AttestationIdInfo = wrapper.into();

        // Assert
        let expected_wire_info = wire::AttestationIdInfo {
            brand: b"legacy_brand".to_vec(),
            device: b"legacy_device".to_vec(),
            product: b"legacy_product".to_vec(),
            serial: b"legacy_serial".to_vec(),
            imei: b"legacy_imei".to_vec(),
            imei2: Vec::new(), // Legacy request does not have imei2
            meid: b"legacy_meid".to_vec(),
            manufacturer: b"legacy_manufacturer".to_vec(),
            model: b"legacy_model".to_vec(),
        };
        assert_eq!(wire_info, expected_wire_info);
    }

    /// Tests the one-way conversion from `legacy::SetAttestationIdsKM3Request`.
    #[test]
    fn test_from_legacy_km3_request() {
        let legacy_req_km3 = legacy::SetAttestationIdsKM3Request {
            base: legacy::SetAttestationIdsRequest {
                brand: b"km3_brand".to_vec(),
                device: b"km3_device".to_vec(),
                product: b"km3_product".to_vec(),
                serial: b"km3_serial".to_vec(),
                imei: b"km3_imei".to_vec(),
                meid: b"km3_meid".to_vec(),
                manufacturer: b"km3_manufacturer".to_vec(),
                model: b"km3_model".to_vec(),
            },
            second_imei: b"km3_imei2".to_vec(),
        };

        // Action
        let wrapper: AttestationIdsWrapper = legacy_req_km3.clone().into();
        let wire_info: wire::AttestationIdInfo = wrapper.into();

        // Assert
        let expected_wire_info = wire::AttestationIdInfo {
            brand: b"km3_brand".to_vec(),
            device: b"km3_device".to_vec(),
            product: b"km3_product".to_vec(),
            serial: b"km3_serial".to_vec(),
            imei: b"km3_imei".to_vec(),
            // KM3 request *does* have imei2
            imei2: b"km3_imei2".to_vec(),
            meid: b"km3_meid".to_vec(),
            manufacturer: b"km3_manufacturer".to_vec(),
            model: b"km3_model".to_vec(),
        };
        assert_eq!(wire_info, expected_wire_info);
    }

    struct MockAttestationIds(wire::AttestationIdInfo);

    impl RetrieveAttestationIds for MockAttestationIds {
        fn get(&self) -> Result<wire::AttestationIdInfo, Error> {
            Ok(self.0.clone())
        }
        fn destroy_all(&mut self) -> Result<(), Error> {
            Ok(())
        }
    }

    /// Tests that a typical product variant string (e.g., "raven_2") is correctly
    /// truncated at the underscore, returning the base product name ("raven").
    #[test]
    fn test_decorator_truncates_underscore() {
        let original_ids =
            wire::AttestationIdInfo { product: b"raven_2".to_vec(), ..Default::default() };
        let mock = MockAttestationIds(original_ids);
        let decorator = VariantAgnosticAttestIds(mock);

        let result = decorator.get().unwrap();
        assert_eq!(result.product, b"raven".to_vec());
    }

    /// Tests that a base product string without any underscores (e.g., "raven")
    /// passes through the decorator unmodified.
    #[test]
    fn test_decorator_no_underscore() {
        let original_ids =
            wire::AttestationIdInfo { product: b"raven".to_vec(), ..Default::default() };
        let mock = MockAttestationIds(original_ids);
        let decorator = VariantAgnosticAttestIds(mock);

        let result = decorator.get().unwrap();
        assert_eq!(result.product, b"raven".to_vec());
    }

    /// Tests that if a product string begins with an underscore, it is
    /// intentionally NOT truncated, avoiding an empty product string.
    #[test]
    fn test_decorator_leading_underscore() {
        let original_ids =
            wire::AttestationIdInfo { product: b"_raven".to_vec(), ..Default::default() };
        let mock = MockAttestationIds(original_ids);
        let decorator = VariantAgnosticAttestIds(mock);

        let result = decorator.get().unwrap();
        assert_eq!(result.product, b"_raven".to_vec());
    }

    /// Tests that an empty product string is handled gracefully.
    #[test]
    fn test_decorator_empty_string() {
        let original_ids = wire::AttestationIdInfo { product: b"".to_vec(), ..Default::default() };
        let mock = MockAttestationIds(original_ids);
        let decorator = VariantAgnosticAttestIds(mock);

        let result = decorator.get().unwrap();
        assert_eq!(result.product, b"".to_vec());
    }
}
