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

//! An implementation of the `StorageSession` trait using the legacy Trusty storage APIs.

use super::StorageSession;
use crate::SS_PORT;
use alloc::vec::Vec;
use kmr_common::{km_err, vec_try, Error};
use log::info;
use storage::{OpenMode, Session};

/// A concrete implementation for secure storage on Trusty.
pub(super) struct TrustyStorageSession;

impl StorageSession for TrustyStorageSession {
    fn read_all(&self, path: &str) -> Result<Option<Vec<u8>>, Error> {
        let mut session = Session::new(SS_PORT, true).map_err(|e| {
            km_err!(SecureHwCommunicationFailed, "failed to connect to storage port: {:?}", e)
        })?;

        // Distinguishing between file not found and other errors, so we can match c++ behavior
        // when retrieving attestation IDs on unprovisioned devices.
        let file = match session.open_file(path, OpenMode::Open) {
            Ok(file) => file,
            Err(storage::Error::Code(trusty_sys::Error::NotFound)) => {
                info!("{path:?} NotFound");
                return Ok(None);
            }
            Err(e) => {
                return Err(km_err!(
                    SecureHwCommunicationFailed,
                    "failed to open '{}': {:?}",
                    path,
                    e
                ));
            }
        };

        let size = session.get_size(&file).map_err(|e| {
            km_err!(SecureHwCommunicationFailed, "failed to get size for '{}': {:?}", path, e)
        })?;
        let mut buffer = vec_try![0; size]?;
        let content = session.read_all(&file, buffer.as_mut_slice()).map_err(|e| {
            km_err!(SecureHwCommunicationFailed, "failed to read '{}': {:?}", path, e)
        })?;
        let total_size = content.len();
        buffer.resize(total_size, 0);
        Ok(Some(buffer))
    }

    fn write_all(&self, path: &str, data: &[u8]) -> Result<(), Error> {
        let mut session = Session::new(SS_PORT, true).map_err(|e| {
            km_err!(SecureHwCommunicationFailed, "failed to connect to storage port: {:?}", e)
        })?;
        let mut transaction = session.begin_transaction();

        let mut secure_file = transaction.open_file(path, OpenMode::Create).map_err(|e| {
            km_err!(SecureHwCommunicationFailed, "couldn't create file {}: {:?}", path, e)
        })?;
        transaction.write_all(&mut secure_file, data).map_err(|e| {
            km_err!(SecureHwCommunicationFailed, "failed to write data; received error: {:?}", e)
        })?;
        transaction.commit().map_err(|e| {
            km_err!(
                SecureHwCommunicationFailed,
                "failed to commit changes; received error: {:?}",
                e
            )
        })
    }

    fn delete_file(&self, path: &str) -> Result<(), Error> {
        let mut session = Session::new(SS_PORT, true).map_err(|e| {
            km_err!(SecureHwCommunicationFailed, "failed to connect to storage port: {:?}", e)
        })?;

        session.remove(path).map_err(|e| {
            km_err!(SecureHwCommunicationFailed, "failed to delete file '{path}': {:?}", e)
        })
    }
}
