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
use core::cell::RefCell;
use fragile::Fragile;
use kmr_ta::KeyMintTa;
use kmr_wire::{
    rpc as kmr_rpc,
    rpc::ErrorCode as RpcErrorCode,
    types::{
        GenerateCertificateRequestV2Request, GenerateEcdsaP256KeyPairRequest,
        GetRpcHardwareInfoRequest, PerformOpReq, PerformOpResponse, PerformOpRsp,
    },
    AsCborValue,
};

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

    fn execute_req(&self, req: PerformOpReq) -> binder::Result<PerformOpResponse> {
        let mut ta = self
            .km_ta
            .get()
            .try_borrow_mut()
            .expect("KeyMintTa TA is already borrowed; re-entrant call detected!");

        let req_data = req
            .into_vec()
            .map_err(|_| Status::new_exception(binder::ExceptionCode::BAD_PARCELABLE, None))?;

        let rsp_data = ta.process(&req_data);
        PerformOpResponse::from_slice(&rsp_data)
            .map_err(|_| Status::new_exception(binder::ExceptionCode::BAD_PARCELABLE, None))
    }
}

fn km_error_to_binder_status(error_code: i32, msg: &str) -> Status {
    let service_specific_code = match error_code {
        code if code == RpcErrorCode::InvalidMac as i32 => STATUS_INVALID_MAC,
        code if code == RpcErrorCode::Removed as i32 => STATUS_REMOVED,
        _ => STATUS_FAILED,
    };

    Status::new_service_specific_error_str(service_specific_code, Some(msg))
}

// TODO(b/491053680): Remove serialization code and use the kmr_ta method directly
// once all methods for IRemotelyProvisionedComponent are made public.
impl IRemotelyProvisionedComponent for VmRemotelyProvisionedComponent {
    fn getHardwareInfo(&self) -> binder::Result<RpcHardwareInfo> {
        let req = PerformOpReq::RpcGetHardwareInfo(GetRpcHardwareInfoRequest {});
        let response = self.execute_req(req)?;
        match response.rsp {
            Some(PerformOpRsp::RpcGetHardwareInfo(result)) => Ok(RpcHardwareInfo {
                versionNumber: result.ret.version_number,
                rpcAuthorName: result.ret.rpc_author_name,
                supportedEekCurve: result.ret.supported_eek_curve as i32,
                uniqueId: result.ret.unique_id,
                supportedNumKeysInCsr: result.ret.supported_num_keys_in_csr,
            }),
            None => Err(km_error_to_binder_status(
                response.error_code,
                "getHardwareInfo failed in VmRemotelyProvisionedComponent",
            )),
            _ => Err(Status::new_exception_str(
                binder::ExceptionCode::ILLEGAL_STATE,
                Some("Invalid or unexpected response from Service VM"),
            )),
        }
    }

    fn generateEcdsaP256KeyPair(
        &self,
        test_mode: bool,
        maced_public_key: &mut MacedPublicKey,
    ) -> binder::Result<Vec<u8>> {
        let req = PerformOpReq::RpcGenerateEcdsaP256KeyPair(GenerateEcdsaP256KeyPairRequest {
            test_mode,
        });
        let response = self.execute_req(req)?;
        match response.rsp {
            Some(PerformOpRsp::RpcGenerateEcdsaP256KeyPair(result)) => {
                *maced_public_key = MacedPublicKey { macedKey: result.maced_public_key.maced_key };
                Ok(result.ret)
            }
            None => Err(km_error_to_binder_status(
                response.error_code,
                "generateEcdsaP256KeyPair failed in VmRemotelyProvisionedComponent",
            )),
            _ => Err(Status::new_exception_str(
                binder::ExceptionCode::ILLEGAL_STATE,
                Some("Invalid or unexpected response from Service VM for keypair generation"),
            )),
        }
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
        let kmr_keys_to_sign: Vec<kmr_rpc::MacedPublicKey> = keys_to_sign
            .iter()
            .map(|k| kmr_rpc::MacedPublicKey { maced_key: k.macedKey.clone() })
            .collect();
        let req =
            PerformOpReq::RpcGenerateCertificateV2Request(GenerateCertificateRequestV2Request {
                keys_to_sign: kmr_keys_to_sign,
                challenge: challenge.to_vec(),
            });
        let response = self.execute_req(req)?;
        match response.rsp {
            Some(PerformOpRsp::RpcGenerateCertificateV2Request(result)) => Ok(result.ret),
            None => Err(km_error_to_binder_status(
                response.error_code,
                "generateCertificateRequestV2 failed in VmRemotelyProvisionedComponent",
            )),
            _ => Err(Status::new_exception_str(
                binder::ExceptionCode::ILLEGAL_STATE,
                Some("Invalid or unexpected response from Service VM for CSR V2"),
            )),
        }
    }
}
