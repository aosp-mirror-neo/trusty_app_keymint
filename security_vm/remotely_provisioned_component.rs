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

//! Provides the `IRemotelyProvisionedComponent` binder implementation for the KeyMint TA.

use alloc::{rc::Rc, vec::Vec};
use android_hardware_security_rkp::aidl::android::hardware::security::keymint::{
    DeviceInfo::DeviceInfo,
    IRemotelyProvisionedComponent::{
        BnRemotelyProvisionedComponent, IRemotelyProvisionedComponent, STATUS_FAILED,
        STATUS_INVALID_MAC, STATUS_REMOVED,
    },
    MacedPublicKey::MacedPublicKey,
    ProtectedData::ProtectedData,
    RpcHardwareInfo::RpcHardwareInfo,
};
use android_hardware_security_rkp::binder::{self, Status};
use core::cell::{RefCell, RefMut};
use fragile::Fragile;
use kmr_common::{Error, ErrorKind};
use kmr_ta::KeyMintTa;
use kmr_wire::{rpc as kmr_rpc, rpc::ErrorCode as RpcErrorCode};
use log::error;

/// Implementation of the `IRemotelyProvisionedComponent` binder for KeyMint.
pub(super) struct VmRemotelyProvisionedComponent {
    km_ta: Fragile<Rc<RefCell<KeyMintTa>>>,
}

impl binder::Interface for VmRemotelyProvisionedComponent {}

impl VmRemotelyProvisionedComponent {
    pub(super) fn new_binder(
        km_ta: Fragile<Rc<RefCell<KeyMintTa>>>,
    ) -> binder::Strong<dyn IRemotelyProvisionedComponent> {
        let service = Self { km_ta };
        BnRemotelyProvisionedComponent::new_binder(service, binder::BinderFeatures::default())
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

fn km_error_to_binder_status(e: Error, context: &str) -> Status {
    error!("{}: {:?}", context, e);
    let service_specific_code = match e.kind() {
        ErrorKind::Rpc(RpcErrorCode::InvalidMac, _) => STATUS_INVALID_MAC,
        ErrorKind::Rpc(RpcErrorCode::Removed, _) => STATUS_REMOVED,
        _ => STATUS_FAILED,
    };

    Status::new_service_specific_error_str(service_specific_code, Some(context))
}

impl IRemotelyProvisionedComponent for VmRemotelyProvisionedComponent {
    fn getHardwareInfo(&self) -> binder::Result<RpcHardwareInfo> {
        let ta = self.try_borrow_ta()?;
        let hw_info = ta.get_rpc_hardware_info().map_err(|e| {
            km_error_to_binder_status(e, "getHardwareInfo failed in VmRemotelyProvisionedComponent")
        })?;

        Ok(RpcHardwareInfo {
            versionNumber: hw_info.version_number,
            rpcAuthorName: hw_info.rpc_author_name,
            supportedEekCurve: hw_info.supported_eek_curve as i32,
            uniqueId: hw_info.unique_id,
            supportedNumKeysInCsr: hw_info.supported_num_keys_in_csr,
        })
    }

    fn generateEcdsaP256KeyPair(
        &self,
        test_mode: bool,
        maced_public_key: &mut MacedPublicKey,
    ) -> binder::Result<Vec<u8>> {
        let mut ta = self.try_borrow_ta()?;
        let rpc_test_mode = kmr_rpc::TestMode(test_mode);
        let (kmr_maced_pk, private_key_blob) =
            ta.generate_ecdsa_p256_keypair(rpc_test_mode).map_err(|e| {
                km_error_to_binder_status(
                    e,
                    "generateEcdsaP256KeyPair failed in VmRemotelyProvisionedComponent",
                )
            })?;

        *maced_public_key = MacedPublicKey { macedKey: kmr_maced_pk.maced_key };
        Ok(private_key_blob)
    }

    fn generateCertificateRequest(
        &self,
        _test_mode: bool,
        _keys_to_sign: &[MacedPublicKey],
        _endpoint_encryption_cert_chain: &[u8],
        _challenge: &[u8],
        _device_info: &mut DeviceInfo,
        _protected_data: &mut ProtectedData,
    ) -> binder::Result<Vec<u8>> {
        Err(Status::new_service_specific_error_str(
            STATUS_REMOVED,
            Some("generateCertificateRequest was deprecated in v3 of the interface."),
        ))
    }

    fn generateCertificateRequestV2(
        &self,
        keys_to_sign: &[MacedPublicKey],
        challenge: &[u8],
    ) -> binder::Result<Vec<u8>> {
        let ta = self.try_borrow_ta()?;
        let kmr_keys_to_sign: Vec<kmr_rpc::MacedPublicKey> = keys_to_sign
            .iter()
            .map(|k| kmr_rpc::MacedPublicKey { maced_key: k.macedKey.clone() })
            .collect();
        ta.generate_cert_req_v2(kmr_keys_to_sign, challenge).map_err(|e| {
            km_error_to_binder_status(
                e,
                "generateCertificateRequestV2 failed in VmRemotelyProvisionedComponent",
            )
        })
    }
}
