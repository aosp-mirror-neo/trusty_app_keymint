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

//! An implementation of the `StorageSession` trait using Trusted HAL.

use super::common::KmResult;
use super::trusted_hal::{new_early_persistent_fs_session, new_secure_storage};
use crate::secure_storage_manager::StorageSession;
use alloc::boxed::Box;
use kmr_common::km_err;
use secure_storage_aidl_wrapper::{Session, OPEN_READ_WRITE};

/// A storage session that uses the `ISecureStorage` Trusted HAL.
pub(crate) struct VmStorageSession {
    session: Session,
}

impl VmStorageSession {
    pub(crate) fn new() -> KmResult<Self> {
        let storage = new_secure_storage()?;
        Ok(Self { session: new_early_persistent_fs_session(&storage)? })
    }
}

impl StorageSession for VmStorageSession {
    fn read_all(&self, path: &str) -> KmResult<Option<Vec<u8>>> {
        self.session.read_file(path).map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))
    }

    fn write_all(&self, path: &str, data: &[u8]) -> KmResult<()> {
        self.session
            .write_file(path, data, &OPEN_READ_WRITE)
            .map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))
    }

    fn delete_file(&self, path: &str) -> KmResult<()> {
        self.session.delete_file(path).map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))
    }

    fn commit(self: Box<Self>) -> KmResult<()> {
        self.session.close().map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))
    }
}
