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

//! Provides the `IKeyMintOperation` binder implementation for the KeyMint TA

use alloc::{rc::Rc, vec::Vec};
use android_hardware_security_keymint::aidl::android::hardware::security::keymint::{
    HardwareAuthToken::HardwareAuthToken,
    IKeyMintOperation::{BnKeyMintOperation, IKeyMintOperation},
};
use android_hardware_security_secureclock::aidl::android::hardware::security::secureclock::TimeStampToken::TimeStampToken;
use android_hardware_security_keymint::binder::{self, ExceptionCode, Status};
use core::cell::RefCell;
use fragile::Fragile;
use kmr_hal_conversions::{failed_conversion, Innto, TryInnto};
use kmr_ta::KeyMintTa;
use kmr_wire::types::{
    AbortRequest, FinishRequest, PerformOpReq, PerformOpResponse, PerformOpRsp, UpdateAadRequest,
    UpdateRequest,
};
use kmr_wire::AsCborValue;

/// Implementation of the `IKeyMintOperation` binder for KeyMint.
pub(super) struct VmKeyMintOperation {
    km_ta: Fragile<Rc<RefCell<KeyMintTa>>>,
    op_handle: i64,
}

impl binder::Interface for VmKeyMintOperation {}

impl VmKeyMintOperation {
    /// Creates a new `IKeyMintOperation` binder service.
    pub(super) fn new_binder(
        km_ta: Fragile<Rc<RefCell<KeyMintTa>>>,
        op_handle: i64,
    ) -> binder::Strong<dyn IKeyMintOperation> {
        let service = Self { km_ta, op_handle };
        BnKeyMintOperation::new_binder(service, binder::BinderFeatures::default())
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

impl IKeyMintOperation for VmKeyMintOperation {
    fn updateAad(
        &self,
        input: &[u8],
        auth_token: Option<&HardwareAuthToken>,
        timestamp_token: Option<&TimeStampToken>,
    ) -> binder::Result<()> {
        let wire_auth_token =
            auth_token.cloned().map(|at| at.try_innto()).transpose().map_err(failed_conversion)?;

        let wire_timestamp_token = timestamp_token.map(|tt| tt.clone().innto());

        let req = PerformOpReq::OperationUpdateAad(UpdateAadRequest {
            op_handle: self.op_handle,
            input: input.to_vec(),
            auth_token: wire_auth_token,
            timestamp_token: wire_timestamp_token,
        });

        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::OperationUpdateAad(_)) => Ok(()),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("updateAad failed in VmKeyMintOperation"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for updateAad"),
            )),
        }
    }

    fn update(
        &self,
        input: &[u8],
        auth_token: Option<&HardwareAuthToken>,
        timestamp_token: Option<&TimeStampToken>,
    ) -> binder::Result<Vec<u8>> {
        let wire_auth_token =
            auth_token.cloned().map(|at| at.try_innto()).transpose().map_err(failed_conversion)?;

        let wire_timestamp_token = timestamp_token.map(|tt| tt.clone().innto());

        let req = PerformOpReq::OperationUpdate(UpdateRequest {
            op_handle: self.op_handle,
            input: input.to_vec(),
            auth_token: wire_auth_token,
            timestamp_token: wire_timestamp_token,
        });

        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::OperationUpdate(result)) => Ok(result.ret),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("update failed in VmKeyMintOperation"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for update"),
            )),
        }
    }

    fn finish(
        &self,
        input: Option<&[u8]>,
        signature: Option<&[u8]>,
        auth_token: Option<&HardwareAuthToken>,
        timestamp_token: Option<&TimeStampToken>,
        confirmation_token: Option<&[u8]>,
    ) -> binder::Result<Vec<u8>> {
        let wire_auth_token =
            auth_token.cloned().map(|at| at.try_innto()).transpose().map_err(failed_conversion)?;

        let wire_timestamp_token = timestamp_token.map(|tt| tt.clone().innto());

        let req = PerformOpReq::OperationFinish(FinishRequest {
            op_handle: self.op_handle,
            input: input.map(|v| v.to_vec()),
            signature: signature.map(|v| v.to_vec()),
            auth_token: wire_auth_token,
            timestamp_token: wire_timestamp_token,
            confirmation_token: confirmation_token.map(|v| v.to_vec()),
        });

        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::OperationFinish(result)) => Ok(result.ret),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("finish failed in VmKeyMintOperation"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for finish"),
            )),
        }
    }

    fn abort(&self) -> binder::Result<()> {
        let req = PerformOpReq::OperationAbort(AbortRequest { op_handle: self.op_handle });

        let response = self.execute_req(req)?;

        match response.rsp {
            Some(PerformOpRsp::OperationAbort(_)) => Ok(()),
            None => Err(Status::new_service_specific_error_str(
                response.error_code,
                Some("abort failed in VmKeyMintOperation"),
            )),
            _ => Err(Status::new_exception_str(
                ExceptionCode::ILLEGAL_STATE,
                Some("unexpected response from Keymint TA for abort"),
            )),
        }
    }
}
