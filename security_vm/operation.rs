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
    ErrorCode::ErrorCode,
};
use android_hardware_security_secureclock::aidl::android::hardware::security::secureclock::TimeStampToken::TimeStampToken;
use android_hardware_security_keymint::binder::{self, Status};
use core::cell::{RefCell, RefMut};
use fragile::Fragile;
use kmr_hal_conversions::{failed_conversion, Innto, TryInnto};
use kmr_ta::KeyMintTa;
use kmr_ta::operation::OpHandle;
use std::sync::Mutex;
use super::common::km_error_to_binder_status;

/// Implementation of the `IKeyMintOperation` binder for KeyMint.
pub(super) struct VmKeyMintOperation {
    km_ta: Fragile<Rc<RefCell<KeyMintTa>>>,
    op_handle: Mutex<Option<OpHandle>>,
}

impl binder::Interface for VmKeyMintOperation {}

impl VmKeyMintOperation {
    /// Creates a new `IKeyMintOperation` binder service.
    pub(super) fn new_binder(
        km_ta: Fragile<Rc<RefCell<KeyMintTa>>>,
        op_handle: i64,
    ) -> binder::Strong<dyn IKeyMintOperation> {
        let service = Self { km_ta, op_handle: Mutex::new(Some(OpHandle(op_handle))) };
        BnKeyMintOperation::new_binder(service, binder::BinderFeatures::default())
    }

    fn try_borrow_ta(&self) -> binder::Result<RefMut<'_, KeyMintTa>> {
        self.km_ta.get().try_borrow_mut().map_err(|_| {
            Status::new_exception_str(
                binder::ExceptionCode::TRANSACTION_FAILED,
                Some("KeyMintTa TA is already borrowed; re-entrant call detected!"),
            )
        })
    }

    fn check_handle(&self) -> binder::Result<OpHandle> {
        (*self.op_handle.lock().unwrap()).ok_or_else(|| {
            Status::new_service_specific_error_str(
                ErrorCode::INVALID_OPERATION_HANDLE.0,
                Some("op_handle is no longer valid"),
            )
        })
    }

    fn take_handle(&self) -> binder::Result<OpHandle> {
        self.op_handle.lock().unwrap().take().ok_or_else(|| {
            Status::new_service_specific_error_str(
                ErrorCode::INVALID_OPERATION_HANDLE.0,
                Some("op_handle is no longer valid"),
            )
        })
    }

    fn invalidate_handle(&self) {
        *self.op_handle.lock().unwrap() = None;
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

        let mut ta = self.try_borrow_ta()?;

        ta.op_update_aad(self.check_handle()?, input, wire_auth_token, wire_timestamp_token)
            .map_err(|e| {
                self.invalidate_handle();
                km_error_to_binder_status(e, "VmKeyMintOperation::updateAad")
            })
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

        let mut ta = self.try_borrow_ta()?;

        ta.op_update(self.check_handle()?, input, wire_auth_token, wire_timestamp_token).map_err(
            |e| {
                self.invalidate_handle();
                km_error_to_binder_status(e, "VmKeyMintOperation::update")
            },
        )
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

        let mut ta = self.try_borrow_ta()?;

        ta.op_finish(
            self.take_handle()?,
            input,
            signature,
            wire_auth_token,
            wire_timestamp_token,
            confirmation_token,
        )
        .map_err(|e| km_error_to_binder_status(e, "VmKeyMintOperation::finish"))
    }

    fn abort(&self) -> binder::Result<()> {
        let mut ta = self.try_borrow_ta()?;

        ta.op_abort(self.take_handle()?)
            .map_err(|e| km_error_to_binder_status(e, "VmKeyMintOperation::abort"))
    }
}
