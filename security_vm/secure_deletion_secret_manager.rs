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

//! Implementation of `SecureDeletionSecretManager` trait for the KeyMint Security VM.

use super::common::{retry_definite, retry_indefinite, KmResult};
use super::secret_file::{self, FactoryResetSecret, SecretFile, SecureDeletionSecret};
use super::trusted_hal::{new_early_persistent_fs_session, new_secure_storage};
use core::cell::RefCell;
use kmr_common::{
    crypto,
    keyblob::{SecureDeletionData, SecureDeletionSecretManager, SecureDeletionSlot, SlotPurpose},
    km_err,
};
use log::{debug, error, info};

/// An implementation of `SecureDeletionSecretManager` that persists secrets
/// in a Trusted HAL-based secure storage system.
///
/// This manager caches the factory reset secret (FRS) in memory after the first read
/// to optimize performance.
#[derive(Clone, Debug, Default)]
pub(super) struct VmSecureDeletionSecretManager {
    factory_reset_secret: RefCell<Option<FactoryResetSecret>>,
}

impl VmSecureDeletionSecretManager {
    /// Reads the FRS from `file`, or creates a new one and writes it to `file` if it doesn't exist.
    fn get_or_create_frs_in_session(
        rng: &mut dyn crypto::Rng,
        file: &SecretFile,
    ) -> KmResult<FactoryResetSecret> {
        if file.is_empty()? {
            info!("File is empty; creating new FRS.");
            let mut frs = FactoryResetSecret::default();
            rng.fill_bytes(frs.as_mut());
            file.write_factory_reset_secret(&frs)?;
            Ok(frs)
        } else {
            debug!("Reading existing FRS from storage.");
            file.read_factory_reset_secret()
        }
    }

    /// Gets the FRS from the cache. If the cache is empty, it executes the provided
    /// `initializer` closure to fetch or create the secret.
    ///
    /// On success, the result is stored in the cache for future calls.
    fn get_or_init_frs_cache<F>(&self, initializer: F) -> KmResult<FactoryResetSecret>
    where
        F: FnOnce() -> KmResult<FactoryResetSecret>,
    {
        if let Some(frs) = &*self.factory_reset_secret.borrow() {
            debug!("Returning cached FRS.");
            return Ok(frs.clone());
        }
        let frs = initializer()?;
        self.factory_reset_secret.borrow_mut().replace(frs.clone());
        info!("Successfully populated FRS cache.");
        Ok(frs)
    }
}

impl SecureDeletionSecretManager for VmSecureDeletionSecretManager {
    fn get_or_create_factory_reset_secret(
        &mut self,
        rng: &mut dyn crypto::Rng,
    ) -> KmResult<SecureDeletionData> {
        let frs = self.get_or_init_frs_cache(|| {
            info!("FRS not cached; creating transactionally.");
            let storage = new_secure_storage()?;
            let session = new_early_persistent_fs_session(&storage)?;
            let file = SecretFile::open_write(&session)?;
            let frs = Self::get_or_create_frs_in_session(rng, &file)?;
            session.close().map_err(|e| {
                km_err!(SecureHwCommunicationFailed, "failed to commit new FRS: {e:?}")
            })?;
            info!("Successfully created new FRS and committed to storage.");
            Ok(frs)
        })?;

        Ok(new_secure_deletion_data(&frs, &SecureDeletionSecret::default()))
    }

    fn get_factory_reset_secret(&self) -> KmResult<SecureDeletionData> {
        let frs = self.get_or_init_frs_cache(|| {
            info!("FRS not cached; reading from storage.");
            let storage = new_secure_storage()?;
            let session = new_early_persistent_fs_session(&storage)?;
            let file = SecretFile::open_read(&session)?;
            file.read_factory_reset_secret()
        })?;

        Ok(new_secure_deletion_data(&frs, &SecureDeletionSecret::default()))
    }

    fn new_secret(
        &mut self,
        rng: &mut dyn crypto::Rng,
        purpose: SlotPurpose,
    ) -> KmResult<(SecureDeletionSlot, SecureDeletionData)> {
        // This entire method is a single, efficient transaction.
        let storage = new_secure_storage()?;
        let session = new_early_persistent_fs_session(&storage)?;
        let file = SecretFile::open_write(&session)?;

        // 1. Create a new secret and write it to an available slot.
        let new_secret = secret_file::create_and_mark_secret(rng);
        let is_upgrade = purpose == SlotPurpose::KeyUpgrade;
        let slot = file.find_or_create_empty_slot(is_upgrade)?;
        debug!("Writing new deletion secret to {slot:?}");
        file.write_secret(slot, &new_secret)?;

        // 2. Get the FRS, reading/creating it if not cached.
        let frs = self.get_or_init_frs_cache(|| {
            info!("FRS not cached; creating/reading in current session.");
            Self::get_or_create_frs_in_session(rng, &file)
        })?;

        // 3. Commit the transaction. If it fails, invalidate the FRS cache to prevent a
        //    stale state where the cache holds an FRS that was never persisted.
        session.close().map_err(|e| {
            self.factory_reset_secret.borrow_mut().take();
            km_err!(SecureHwCommunicationFailed, "failed to commit new secret: {e:?}")
        })?;
        info!("Successfully wrote new deletion secret to {slot:?}");

        // 4. Construct the data to be returned.
        let secure_deletion_data = new_secure_deletion_data(&frs, &new_secret);
        Ok((slot, secure_deletion_data))
    }

    fn get_secret(&self, slot: SecureDeletionSlot) -> KmResult<SecureDeletionData> {
        const MAX_ATTEMPTS: usize = 5;

        retry_definite::<_, _, kmr_common::Error>(
            MAX_ATTEMPTS,
            || {
                let storage = new_secure_storage()?;
                let session = new_early_persistent_fs_session(&storage)?;
                let file = SecretFile::open_read(&session)?;

                let frs = self.get_or_init_frs_cache(|| file.read_factory_reset_secret())?;
                let secret = file.read_secret(slot)?;
                Ok(new_secure_deletion_data(&frs, &secret))
            },
            "get both secrets for slot",
        )
        .map_err(|e| {
            km_err!(
                SecureHwCommunicationFailed,
                "{MAX_ATTEMPTS} attempts to read secrets for {slot:?}: {e:?}"
            )
        })
    }

    fn delete_secret(&mut self, slot: SecureDeletionSlot) -> KmResult<()> {
        debug!("Deleting secret at {slot:?}");
        // NOTE: This retries indefinitely to match the behavior of the C++
        //       implementation and ensure eventual consistency.
        retry_indefinite(|| secret_file::delete_secret(slot), "delete secret").inspect_err(
            |e| {
                error!("Failed to delete secret at {slot:?} with indefinite retries: {e:?}");
            },
        )?;
        info!("Successfully deleted secret at {slot:?}");
        Ok(())
    }

    fn delete_all(&mut self) {
        info!("Deleting all secrets.");
        self.factory_reset_secret.borrow_mut().take();
        // NOTE: This retries indefinitely to match the behavior of the C++
        //       implementation and ensure eventual consistency.
        if let Err(e) = retry_indefinite(secret_file::delete_all, "delete all") {
            error!("Failed to delete all secrets with indefinite retries: {e:?}");
        } else {
            info!("Successfully deleted all secrets.");
        }
    }
}

/// NOTE: This function copies secret material from `Zeroizing` wrappers into the plain
/// `SecureDeletionData` struct provided by `kmr_common`. This transition effectively
/// loses the zero-on-drop guarantee for the returned data.
///
/// We can't avoid this until the `kmr_common::keyblob::SecureDeletionData` type and all
/// its clients get updated to use `Zeroizing` fields, which would ensure end-to-end
/// protection against secrets remaining in memory.
fn new_secure_deletion_data(
    frs: &FactoryResetSecret,
    sds: &SecureDeletionSecret,
) -> SecureDeletionData {
    SecureDeletionData { factory_reset_secret: **frs, secure_deletion_secret: **sds }
}
