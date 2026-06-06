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

//! Error handling for the hwcrypto_thal crate.
use android_hardware_security_see_hwcrypto::aidl::android::hardware::security::see::hwcrypto::types::HalErrorCode::{
    ALLOCATION_ERROR, BAD_PARAMETER, BAD_STATE, GENERIC_ERROR, INVALID_KEY,
    SERIALIZATION_ERROR, UNAUTHORIZED, UNSUPPORTED,
};
use android_hardware_security_see_hwcrypto::binder;
use core::num::TryFromIntError;
use thiserror::Error;

/// Error types for the `hwcrypto_thal` wrapper.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum Error {
    /// An error occurred in the binder transaction.
    #[error("Binder transaction failed: {status}")]
    Binder {
        /// The underlying binder status.
        status: binder::Status,
    },

    /// A generic, unspecified error occurred.
    #[error("A generic error occurred.")]
    Generic,

    /// The service was in a bad state.
    #[error("The service was in a bad state.")]
    BadState,

    /// The requested operation is unsupported.
    #[error("The requested operation is unsupported.")]
    Unsupported,

    /// An error occurred during serialization or deserialization.
    #[error("A serialization or deserialization error occurred.")]
    Serialization,

    /// A memory allocation failed.
    #[error("A memory allocation failed.")]
    Allocation,

    /// An invalid key was provided.
    #[error("An invalid key was provided.")]
    InvalidKey,

    /// A bad parameter was provided.
    #[error("A bad parameter was provided.")]
    BadParameter,

    /// The caller is not authorized to perform the operation.
    #[error("The caller is not authorized to perform the operation.")]
    Unauthorized,

    /// A vector conversion resulted in an unexpected size.
    #[error(
        "A vector conversion resulted in an unexpected size. Expected {expected}, got {actual}."
    )]
    VecConversion {
        /// The expected size of the vector.
        expected: usize,
        /// The actual size of the vector.
        actual: usize,
    },

    /// An unexpected error occurred.
    #[error("An unexpected error occurred: {0}")]
    Unexpected(alloc::string::String),

    /// An error occurred during integer conversion.
    #[error(transparent)]
    IntConversion(#[from] TryFromIntError),
}

/// A `Result` type for the `hwcrypto_thal` wrapper.
pub type Result<T> = core::result::Result<T, Error>;

impl From<binder::Status> for Error {
    fn from(status: binder::Status) -> Self {
        match status.service_specific_error() {
            GENERIC_ERROR => Error::Generic,
            BAD_STATE => Error::BadState,
            UNSUPPORTED => Error::Unsupported,
            SERIALIZATION_ERROR => Error::Serialization,
            ALLOCATION_ERROR => Error::Allocation,
            INVALID_KEY => Error::InvalidKey,
            BAD_PARAMETER => Error::BadParameter,
            UNAUTHORIZED => Error::Unauthorized,
            _ => Error::Binder { status },
        }
    }
}

impl From<binder::StatusCode> for Error {
    fn from(status_code: binder::StatusCode) -> Self {
        binder::Status::from(status_code).into()
    }
}
