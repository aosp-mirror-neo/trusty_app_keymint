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

//! Low-level file operations for secure deletion secret storage.
//!
//! This module provides `SecretFile`, a high-level wrapper around `trusted_hal::storage::File`
//! that understands the layout of the secure deletion secret file.

use super::common::KmResult;
use super::trusted_hal::{new_early_persistent_fs_session, new_secure_storage};
use crate::consts::secure_deletion_secret::{
    max_secret_file_size, BLOCK_SIZE, FACTORY_RESET_SECRET_POS, FACTORY_RESET_SECRET_SIZE,
    IN_USE_FLAG, SECRET_SIZE, SECURE_DELETION_SECRET_FILENAME,
};
use core::cmp;
use core::debug_assert;
use kmr_common::{crypto, keyblob::SecureDeletionSlot, km_err};
use log::{debug, error, warn};
use secure_storage_aidl_wrapper::{File, Session, OPEN_EXISTING_FOR_READ_ONLY, OPEN_READ_WRITE};
use zeroize::Zeroizing;

/// The factory reset secret occupies the first two slots, so the first
/// available slot for a per-key secret is slot 2.
const FIRST_SECURE_DELETION_SECRET_SLOT: SecureDeletionSlot = SecureDeletionSlot(2);

pub(super) type FactoryResetSecret = Zeroizing<[u8; FACTORY_RESET_SECRET_SIZE]>;
pub(super) type SecureDeletionSecret = Zeroizing<[u8; SECRET_SIZE]>;

/// Creates a new, random secret and marks it as "in-use".
pub(super) fn create_and_mark_secret(rng: &mut dyn crypto::Rng) -> SecureDeletionSecret {
    let mut secret = SecureDeletionSecret::default();
    rng.fill_bytes(secret.as_mut());
    secret[0] |= IN_USE_FLAG;
    secret
}

/// A high-level wrapper around a `secure_storage_aidl_wrapper::file::File` for secure storage
/// operations.
pub(super) struct SecretFile<'a>(File<'a>);

impl<'a> SecretFile<'a> {
    /// Opens or creates the secret file for writing, creating it if it doesn't exist.
    pub(super) fn open_write(session: &'a Session) -> KmResult<Self> {
        session
            .open_file(SECURE_DELETION_SECRET_FILENAME, &OPEN_READ_WRITE)
            .map_err(|e| {
                km_err!(
                    SecureHwCommunicationFailed,
                    "failed to open or create secret file for read and write: {e:?}"
                )
            })
            .map(Self)
    }

    /// Opens the secret file for reading. Fails if it doesn't exist.
    pub(super) fn open_read(session: &'a Session) -> KmResult<Self> {
        session
            .open_file(SECURE_DELETION_SECRET_FILENAME, &OPEN_EXISTING_FOR_READ_ONLY)
            .map_err(|e| {
                km_err!(SecureHwCommunicationFailed, "failed to open secret file for read: {e:?}")
            })
            .map(Self)
    }

    pub(super) fn is_empty(&self) -> KmResult<bool> {
        self.0.is_empty().map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))
    }

    pub(super) fn read_factory_reset_secret(&self) -> KmResult<FactoryResetSecret> {
        let arr: [u8; FACTORY_RESET_SECRET_SIZE] =
            self.0.read_array_at(FACTORY_RESET_SECRET_POS).map_err(|e| {
                km_err!(SecureHwCommunicationFailed, "failed to read factory reset secret: {e:?}")
            })?;
        Ok(arr.into())
    }

    pub(super) fn write_factory_reset_secret(&self, secret: &FactoryResetSecret) -> KmResult<()> {
        self.0.write_all_at(FACTORY_RESET_SECRET_POS, secret.as_ref()).map_err(|e| {
            km_err!(SecureHwCommunicationFailed, "failed to write factory reset secret: {e:?}")
        })
    }

    pub(super) fn read_secret(&self, slot: SecureDeletionSlot) -> KmResult<SecureDeletionSecret> {
        let pos = to_secret_pos(slot)?;
        let arr: [u8; SECRET_SIZE] = self
            .0
            .read_array_at(pos)
            .map_err(|e| km_err!(SecureHwCommunicationFailed, "failed to read secret: {e:?}"))?;
        Ok(arr.into())
    }

    pub(super) fn write_secret(
        &self,
        slot: SecureDeletionSlot,
        secret: &SecureDeletionSecret,
    ) -> KmResult<()> {
        let pos = to_secret_pos(slot)?;
        self.0.write_all_at(pos, secret.as_slice()).map_err(|e| {
            km_err!(SecureHwCommunicationFailed, "failed to write secret to file: {e:?}")
        })
    }

    /// Finds an empty secret slot or creates one by extending the file.
    pub(super) fn find_or_create_empty_slot(
        &self,
        is_upgrade: bool,
    ) -> KmResult<SecureDeletionSlot> {
        let max_file_size = max_secret_file_size(is_upgrade);
        let current_file_size =
            self.0.get_size().map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))?;
        let scan_limit = cmp::min(max_file_size, current_file_size);

        // 1. Try to find an existing empty slot first.
        if let Some(slot) = self.find_empty_slot_within(scan_limit)? {
            return Ok(slot);
        }

        // 2. If no slot was found, expand the file. We grow by a full block
        //    to optimize and reduce the number of expensive resize operations.
        if current_file_size >= max_file_size {
            return Err(km_err!(UnknownError, "no empty slots and file cannot be grown"));
        }
        let required_size = current_file_size + SECRET_SIZE;
        // Round the required size up to the next multiple of BLOCK_SIZE.
        let new_size = required_size.div_ceil(BLOCK_SIZE) * BLOCK_SIZE;
        if new_size > max_file_size {
            return Err(km_err!(
                UnknownError,
                "cannot grow file to '{new_size}' without exceeding max size {max_file_size}"
            ));
        }
        debug!(
            "No empty slots found; resizing secrets file from {current_file_size} to {new_size}"
        );
        self.0.set_size(new_size).map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))?;

        // The new slot is the one at the start of the newly allocated space.
        let new_slot_index = current_file_size / SECRET_SIZE;
        Ok(SecureDeletionSlot(new_slot_index.try_into()?))
    }

    /// Finds the first available secret slot up to a given byte limit.
    fn find_empty_slot_within(&self, scan_limit: usize) -> KmResult<Option<SecureDeletionSlot>> {
        // To optimize I/O, we read the file in `BLOCK_SIZE` chunks.
        for block_offset in (0..scan_limit).step_by(BLOCK_SIZE) {
            let read_size = cmp::min(BLOCK_SIZE, scan_limit - block_offset);
            let block = self.0.read_all_at(block_offset, read_size).map_err(|e| {
                km_err!(
                    SecureHwCommunicationFailed,
                    "read failed at off {block_offset} (len {read_size}, limit {scan_limit}): {e:?}"
                )
            })?;
            if let Some(slot) = Self::scan_block_for_empty_slot(&block, block_offset)? {
                return Ok(Some(slot));
            }
        }
        Ok(None)
    }

    /// Scans a single block of data for an empty secret slot.
    fn scan_block_for_empty_slot(
        block: &[u8],
        block_offset: usize,
    ) -> KmResult<Option<SecureDeletionSlot>> {
        let start_offset_in_block = if block_offset == 0 {
            // For the very first block of the file, we must skip the FRS area.
            to_secret_pos(FIRST_SECURE_DELETION_SECRET_SLOT)?
        } else {
            0
        };
        debug_assert!(start_offset_in_block < block.len());
        let slice_to_scan = &block[start_offset_in_block..];
        let base_slot_index = (block_offset + start_offset_in_block) / SECRET_SIZE;
        Ok(Self::scan_slice_for_empty_slot(slice_to_scan, base_slot_index))
    }

    /// Scans a slice of data for an empty slot.
    fn scan_slice_for_empty_slot(
        slice: &[u8],
        base_slot_index: usize,
    ) -> Option<SecureDeletionSlot> {
        slice.chunks_exact(SECRET_SIZE).enumerate().find_map(|(i, secret)| {
            let is_slot_empty = (secret[0] & IN_USE_FLAG) == 0;
            if is_slot_empty {
                u32::try_from(base_slot_index + i).ok().map(SecureDeletionSlot)
            } else {
                None
            }
        })
    }
}

/// Converts a `SecureDeletionSlot` to the byte position of the secret in the file.
fn to_secret_pos(slot: SecureDeletionSlot) -> KmResult<usize> {
    if slot < FIRST_SECURE_DELETION_SECRET_SLOT {
        warn!("Invalid attempt to access reserved {slot:?}");
        Err(km_err!(InvalidArgument, "{slot:?} does not contain a per-key secret"))
    } else {
        let slot_index: usize = slot.0.try_into()?;
        slot_index.checked_mul(SECRET_SIZE).ok_or_else(|| {
            error!("Overflow calculating secret position for {slot:?}");
            km_err!(InvalidArgument, "secret slot index '{slot_index}' too large")
        })
    }
}

/// Deletes a secret at a given slot by zeroizing it.
pub(super) fn delete_secret(slot: SecureDeletionSlot) -> KmResult<()> {
    let storage = new_secure_storage()?;
    let session = new_early_persistent_fs_session(&storage)?;
    let file = SecretFile::open_write(&session)?;
    let zeroed_secret = SecureDeletionSecret::default();
    file.write_secret(slot, &zeroed_secret)?;
    session.close().map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))
}

/// Deletes the entire secret file.
pub(super) fn delete_all() -> KmResult<()> {
    let storage = new_secure_storage()?;
    let session = new_early_persistent_fs_session(&storage)?;
    session
        .delete_file(SECURE_DELETION_SECRET_FILENAME)
        .map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))?;
    session.close().map_err(|e| km_err!(SecureHwCommunicationFailed, "{:?}", e))
}
