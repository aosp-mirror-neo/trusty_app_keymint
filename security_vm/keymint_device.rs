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
use android_hardware_security_keymint::binder::{self, ExceptionCode, Status};
use core::cell::RefCell;
use fragile::Fragile;
use kmr_hal_conversions::{failed_conversion, Innto, TryInnto};
use kmr_ta::KeyMintTa;
use kmr_wire::{
    AsCborValue,
    keymint::{ErrorCode, KeyParam},
    types::{
        AddRngEntropyRequest, BeginRequest, ConvertStorageKeyToEphemeralRequest, DeleteAllKeysRequest,
        DeleteKeyRequest, EarlyBootEndedRequest, GenerateKeyRequest, GetHardwareInfoRequest,
        GetKeyCharacteristicsRequest, GetRootOfTrustChallengeRequest, GetRootOfTrustRequest,
        ImportKeyRequest, ImportWrappedKeyRequest, PerformOpReq, PerformOpResponse, PerformOpRsp,
        SendRootOfTrustRequest, SetAdditionalAttestationInfoRequest, UpgradeKeyRequest,
    },
};
use super::operation::VmKeyMintOperation;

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

    // TODO(b/500646209): Remove serialization code and use the `kmr_ta` methods directly
    // once it is made public
    fn execute_req(&self, req: PerformOpReq) -> binder::Result<PerformOpResponse> {
        let mut ta = self
            .km_ta
            .get()
            .try_borrow_mut()
            .expect("KeyMintTa TA is already borrowed; re-entrant call detected!");

        let req_data = req
            .into_vec()
            .map_err(|_| Status::new_exception(ExceptionCode::BAD_PARCELABLE, None))?;

        let rsp_data = ta.process(&req_data);
        PerformOpResponse::from_slice(&rsp_data)
            .map_err(|_| Status::new_exception(ExceptionCode::BAD_PARCELABLE, None))
    }
}

impl IKeyMintDevice for VmKeyMintDevice {
    fn getHardwareInfo(&self) -> binder::Result<KeyMintHardwareInfo> {
        let req = PerformOpReq::DeviceGetHardwareInfo(GetHardwareInfoRequest {});
        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::DeviceGetHardwareInfo(result)) => Ok(result.ret.innto()),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("getHardwareInfo failed in VmKeyMintDevice"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for getHardwareInfo"),
            )),
        }
    }

    fn addRngEntropy(&self, data: &[u8]) -> binder::Result<()> {
        let req = PerformOpReq::DeviceAddRngEntropy(AddRngEntropyRequest { data: data.to_vec() });
        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::DeviceAddRngEntropy(_)) => Ok(()),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("addRngEntropy failed in VmKeyMintDevice"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for addRngEntropy"),
            )),
        }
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

        let req = PerformOpReq::DeviceGenerateKey(GenerateKeyRequest {
            key_params: wire_key_params,
            attestation_key: wire_attestation_key,
        });

        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::DeviceGenerateKey(result)) => Ok(result.ret.innto()),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("generateKey failed in VmKeyMintDevice"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for generateKey"),
            )),
        }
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

        let req = PerformOpReq::DeviceImportKey(ImportKeyRequest {
            key_params: wire_key_params,
            key_format: wire_key_format,
            key_data: key_data.to_vec(),
            attestation_key: wire_attestation_key,
        });

        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::DeviceImportKey(result)) => Ok(result.ret.innto()),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("importKey failed in VmKeyMintDevice"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for importKey"),
            )),
        }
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

        let req = PerformOpReq::DeviceImportWrappedKey(ImportWrappedKeyRequest {
            wrapped_key_data: wrapped_key_data.to_vec(),
            wrapping_key_blob: wrapping_key_blob.to_vec(),
            masking_key: masking_key.to_vec(),
            unwrapping_params: wire_unwrapping_params,
            password_sid,
            biometric_sid,
        });

        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::DeviceImportWrappedKey(result)) => Ok(result.ret.innto()),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("importWrappedKey failed in VmKeyMintDevice"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for importWrappedKey"),
            )),
        }
    }

    fn upgradeKey(
        &self,
        key_blob_to_upgrade: &[u8],
        upgrade_params: &[KeyParameter],
    ) -> binder::Result<Vec<u8>> {
        let wire_upgrade_params = aidl_to_wire_key_params(upgrade_params)?;

        let req = PerformOpReq::DeviceUpgradeKey(UpgradeKeyRequest {
            key_blob_to_upgrade: key_blob_to_upgrade.to_vec(),
            upgrade_params: wire_upgrade_params,
        });

        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::DeviceUpgradeKey(result)) => Ok(result.ret),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("upgradeKey failed in VmKeyMintDevice"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for upgradeKey"),
            )),
        }
    }

    fn deleteKey(&self, key_blob: &[u8]) -> binder::Result<()> {
        let req = PerformOpReq::DeviceDeleteKey(DeleteKeyRequest { key_blob: key_blob.to_vec() });
        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::DeviceDeleteKey(_)) => Ok(()),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("deleteKey failed in VmKeyMintDevice"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for deleteKey"),
            )),
        }
    }

    fn deleteAllKeys(&self) -> binder::Result<()> {
        let req = PerformOpReq::DeviceDeleteAllKeys(DeleteAllKeysRequest {});
        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::DeviceDeleteAllKeys(_)) => Ok(()),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("deleteAllKeys failed in VmKeyMintDevice"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for deleteAllKeys"),
            )),
        }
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

        let req = PerformOpReq::DeviceBegin(BeginRequest {
            purpose: wire_purpose,
            key_blob: key_blob.to_vec(),
            params: wire_params,
            auth_token: wire_auth_token,
        });

        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::DeviceBegin(result)) => {
                let operation_binder =
                    VmKeyMintOperation::new_binder(self.km_ta.clone(), result.ret.op_handle);

                Ok(BeginResult {
                    challenge: result.ret.challenge,
                    params: result.ret.params.innto(),
                    operation: Some(operation_binder),
                })
            }
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("begin failed in VmKeyMintDevice"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for begin"),
            )),
        }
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
        let req = PerformOpReq::DeviceEarlyBootEnded(EarlyBootEndedRequest {});
        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::DeviceEarlyBootEnded(_)) => Ok(()),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("earlyBootEnded failed in VmKeyMintDevice"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for earlyBootEnded"),
            )),
        }
    }

    fn convertStorageKeyToEphemeral(&self, storage_key_blob: &[u8]) -> binder::Result<Vec<u8>> {
        let req =
            PerformOpReq::DeviceConvertStorageKeyToEphemeral(ConvertStorageKeyToEphemeralRequest {
                storage_key_blob: storage_key_blob.to_vec(),
            });
        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::DeviceConvertStorageKeyToEphemeral(result)) => Ok(result.ret),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("convertStorageKeyToEphemeral failed in VmKeyMintDevice"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for convertStorageKeyToEphemeral"),
            )),
        }
    }

    fn getKeyCharacteristics(
        &self,
        key_blob: &[u8],
        app_id: &[u8],
        app_data: &[u8],
    ) -> binder::Result<Vec<KeyCharacteristics>> {
        let req = PerformOpReq::DeviceGetKeyCharacteristics(GetKeyCharacteristicsRequest {
            key_blob: key_blob.to_vec(),
            app_id: app_id.to_vec(),
            app_data: app_data.to_vec(),
        });

        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::DeviceGetKeyCharacteristics(result)) => Ok(result.ret.innto()),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("getKeyCharacteristics failed in VmKeyMintDevice"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for getKeyCharacteristics"),
            )),
        }
    }

    fn getRootOfTrustChallenge(&self) -> binder::Result<[u8; 16]> {
        let req = PerformOpReq::GetRootOfTrustChallenge(GetRootOfTrustChallengeRequest {});
        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::GetRootOfTrustChallenge(result)) => Ok(result.ret),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("getRootOfTrustChallenge failed in VmKeyMintDevice"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for getRootOfTrustChallenge"),
            )),
        }
    }

    fn getRootOfTrust(&self, challenge: &[u8; 16]) -> binder::Result<Vec<u8>> {
        let req = PerformOpReq::GetRootOfTrust(GetRootOfTrustRequest { challenge: *challenge });
        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::GetRootOfTrust(result)) => Ok(result.ret),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("getRootOfTrust failed in VmKeyMintDevice"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for getRootOfTrust"),
            )),
        }
    }

    fn sendRootOfTrust(&self, root_of_trust: &[u8]) -> binder::Result<()> {
        let req = PerformOpReq::SendRootOfTrust(SendRootOfTrustRequest {
            root_of_trust: root_of_trust.to_vec(),
        });
        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::SendRootOfTrust(_)) => Ok(()),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("sendRootOfTrust failed in VmKeyMintDevice"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for sendRootOfTrust"),
            )),
        }
    }

    fn setAdditionalAttestationInfo(&self, info: &[KeyParameter]) -> binder::Result<()> {
        let wire_info = aidl_to_wire_key_params(info)?;

        let req = PerformOpReq::SetAdditionalAttestationInfo(SetAdditionalAttestationInfoRequest {
            info: wire_info,
        });
        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::SetAdditionalAttestationInfo(_)) => Ok(()),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("setAdditionalAttestationInfo failed in VmKeyMintDevice"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for setAdditionalAttestationInfo"),
            )),
        }
    }
}
