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

//! Constants used in KeyMint TA

/// Constants related to `SecureDeletionSecretManager` implementation.
pub mod secure_deletion_secret {
    /// Maximum number of attempts to perform a secure storage transaction to read or
    /// delete a secure deletion secret.  Because the storageproxy may be restarted
    /// while this code is running, it may be necessary to retry.  But because it's
    /// unclear exactly what error codes may be returned when the proxy is shut down,
    /// we conservatively retry all unexpected errors.  To avoid an infinite loop, we
    /// set a limit on the number of retries (though hitting the limit and returning
    /// an error will likely break the boot anyway).  Ideally, we should never need
    /// more than one retry.  We allow three.
    pub(crate) const MAX_TRIES: usize = 3;

    /// Each secret is 16 bytes.
    pub(crate) const SECRET_SIZE: usize = 16;
    /// The factory reset secret is composed of two secrets, so 32 bytes, and it is
    /// stored at offset 0. After this position (offset 32), all the secrets are
    /// stored one after the other. On each secret a single bit on the first byte is
    /// set to indicate that the secret is valid (mask 0x80). Any unused secret/newly
    /// allocated space on the file is set to 0
    pub(crate) const FACTORY_RESET_SECRET_SIZE: usize = SECRET_SIZE * 2;
    pub(crate) const FACTORY_RESET_SECRET_POS: usize = 0;
    pub(crate) const FACTORY_FIRST_SECURE_DELETION_SECRET_POS: usize =
        FACTORY_RESET_SECRET_POS + FACTORY_RESET_SECRET_SIZE;

    /// We read secrets in blocks of 32, so 512 bytes.
    pub(crate) const BLOCK_SIZE: usize = SECRET_SIZE * 32;

    /// We set a bit in the first byte of each slot to indicate that the slot is in
    /// use. This reduces the maximum entropy of each slot to 127 bits.
    pub(crate) const IN_USE_FLAG: u8 = 0x80;

    // Limit file size to 16 KiB (except for key upgrades, see
    // MAX_SECRET_FILE_SIZE_FOR_UPGRADES).
    pub(crate) const MAX_SECRET_FILE_SIZE: usize = BLOCK_SIZE * 32;

    // This is a higher file size limit, with the space above MAX_SECRET_FILE_SIZE
    // usable only for key IDs that need to be written as part of a key upgrade.
    // This is to reduce the probability that keys are degraded as a result of
    // upgrading.
    pub(crate) const MAX_SECRET_FILE_SIZE_FOR_UPGRADES: usize =
        MAX_SECRET_FILE_SIZE + 8 * BLOCK_SIZE;

    /// Name of the file to store secrets. The "_1" suffix is to allow for new file
    /// formats/versions in the future.
    pub(crate) const SECURE_DELETION_SECRET_FILENAME: &str = "SecureDeletionSecrets_1";

    // TODO: Add crate static_assertions to trusty to replace these with static_assert!
    const _: () = assert!(
        BLOCK_SIZE >= FACTORY_RESET_SECRET_SIZE,
        "BLOCK_SIZE should be bigger than FACTORY_RESET_SECRET_SIZE"
    );
    const _: () =
        assert!(BLOCK_SIZE.is_multiple_of(SECRET_SIZE), "Broke find_empty_slot assumption");
    const _: () = assert!(
        FACTORY_RESET_SECRET_SIZE.is_multiple_of(SECRET_SIZE),
        "Broke find_empty_slot assumption"
    );

    /// Returns the max secret file size in bytes.
    pub(crate) const fn max_secret_file_size(is_upgrade: bool) -> usize {
        match is_upgrade {
            true => MAX_SECRET_FILE_SIZE_FOR_UPGRADES,
            false => MAX_SECRET_FILE_SIZE,
        }
    }
}

/// Constants related to `RetrieveKeyMaterial` implementation.
pub mod keys {
    /// Size of a key wrapping key in bytes.
    #[cfg(feature = "root_kek_size_32")]
    pub(crate) const TRUSTY_KM_WRAPPING_KEY_SIZE: usize = 32;
    #[cfg(not(feature = "root_kek_size_32"))]
    pub(crate) const TRUSTY_KM_WRAPPING_KEY_SIZE: usize = 16;
}
