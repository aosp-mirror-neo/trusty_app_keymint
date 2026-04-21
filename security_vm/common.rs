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

//! Provides common utility functions for error handling and type conversion.

use core::debug_assert;
use core::fmt::{Debug, Display};
use kmr_common::{km_err, Error, ErrorKind};
use kmr_wire::keymint::ErrorCode;
use log::{error, warn};
use kmr_wire::rpc::ErrorCode as RpcErrorCode;
use android_hardware_security_rkp::aidl::android::hardware::security::keymint::IRemotelyProvisionedComponent::{
    STATUS_FAILED, STATUS_INVALID_MAC, STATUS_REMOVED,
};
use android_hardware_security_rkp::binder::Status;

/// A convenient type alias for `Result<T, kmr_common::Error>`.
pub type KmResult<T> = Result<T, Error>;

/// A helper trait to add contextual information to an error, reducing boilerplate.
pub(super) trait Context<T> {
    /// Prepends context to a `Result`'s error, converting the error type if necessary.
    ///
    /// The context is evaluated lazily.
    fn with_context<C, F>(self, context: F) -> KmResult<T>
    where
        C: Display,
        F: FnOnce() -> C;

    /// Prepends static context to a `Result`'s error.
    fn context<C>(self, context: C) -> KmResult<T>
    where
        C: Display,
        Self: Sized, // Required to call another method on the same trait.
    {
        self.with_context(|| context)
    }
}

// Generic implementation for any Result whose error type implements `Debug`.
impl<T, E> Context<T> for Result<T, E>
where
    E: Debug,
{
    fn with_context<C, F>(self, context: F) -> KmResult<T>
    where
        C: Display,
        F: FnOnce() -> C,
    {
        self.map_err(|e| km_err!(SecureHwCommunicationFailed, "{}: {:?}", context(), e))
    }
}

/// Retries a fallible operation up to a definite number of times.
pub(super) fn retry_definite<F, T, E>(
    total_attempts: usize,
    mut operation: F,
    context: &str,
) -> Result<T, E>
where
    F: FnMut() -> Result<T, E>,
    E: Debug,
{
    debug_assert!(
        total_attempts > 0,
        "retry_definite must be called with at least one attempt: {total_attempts}"
    );
    for i in 1..total_attempts {
        match operation() {
            Ok(result) => return Ok(result),
            Err(e) => {
                warn!("Attempt {i}/{total_attempts} to '{context}' failed: {e:?}. Retrying...");
            }
        }
    }
    operation()
}

/// Retries a fallible operation indefinitely until it succeeds.
pub(super) fn retry_indefinite<F, T, E>(mut operation: F, context: &str) -> Result<T, E>
where
    F: FnMut() -> Result<T, E>,
    E: Debug,
{
    loop {
        match operation() {
            Ok(result) => return Ok(result),
            Err(e) => warn!("Attempt to '{context}' failed: {e:?}. Retrying indefinitely..."),
        }
    }
}

pub(super) fn km_error_to_binder_status(e: Error, context: &str) -> Status {
    error!("failed in {}: {:?}", context, e);

    let error_code = match e.kind() {
        ErrorKind::Hal(code, _) => *code as i32,
        ErrorKind::Alloc(_) => ErrorCode::MemoryAllocationFailed as i32,
        ErrorKind::Cbor(_) | ErrorKind::Der(_) => ErrorCode::InvalidArgument as i32,
        ErrorKind::Rpc(RpcErrorCode::InvalidMac, _) => STATUS_INVALID_MAC,
        ErrorKind::Rpc(RpcErrorCode::Removed, _) => STATUS_REMOVED,
        _ => STATUS_FAILED,
    };

    Status::new_service_specific_error_str(error_code, Some(context))
}
