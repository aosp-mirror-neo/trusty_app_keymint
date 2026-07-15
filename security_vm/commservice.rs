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

//! Provides the `ICommService` binder implementation for the KeyMint TA.
//!
//! When KeyMint runs in a VM, it communicates with the host (e.g., KeyMint HAL)
//! via binder. This module implements the `ICommService` AIDL interface.
//!
//! The core `KeyMintTa` logic is single-threaded and consequently `!Send` (it
//! uses `Rc` or other non-thread-safe types). The `rpcbinder` runtime, however,
//! is designed for multi-threaded use cases and requires all services to be
//! `Send + Sync`.
//!
//! Although the Trusty TA environment is single-threaded (meaning no concurrent
//! calls will *actually* happen), we must satisfy these trait bounds at compile time.
//! This module bridges the gap by wrapping the `KeyMintTa` instance in a
//! `fragile::Fragile` wrapper. `Fragile` provides the `Send + Sync`
//! implementation, satisfying the binder's trait bounds.

use alloc::rc::Rc;
use android_trusty_commservice::aidl::android::trusty::commservice::ICommService::{
    BnCommService, ICommService,
};
use android_trusty_commservice::binder;
use core::cell::RefCell;
use fragile::Fragile;
use kmr_ta::KeyMintTa;

/// Implementation of the `ICommService` binder for KeyMint.
///
/// This struct holds the binder-compatible wrapper for the `KeyMintTa`.
/// The struct is `Send + Sync` because its only field, `Fragile<...>`,
/// implements `Send + Sync`.
pub(super) struct VmCommService {
    km_ta: Fragile<Rc<RefCell<KeyMintTa>>>,
}

impl binder::Interface for VmCommService {}

impl VmCommService {
    /// Creates a new `ICommService` binder service by wrapping the `KeyMintTa` instance.
    pub(super) fn new_binder(
        km_ta: Fragile<Rc<RefCell<KeyMintTa>>>,
    ) -> binder::Strong<dyn ICommService> {
        let comm_service = Self { km_ta };
        BnCommService::new_binder(comm_service, binder::BinderFeatures::default())
    }
}

impl ICommService for VmCommService {
    /// Executes a single KeyMint transaction.
    ///
    /// This method mutably borrows the inner `KeyMintTa` to process the
    /// transaction.
    ///
    /// # Panics
    ///
    /// This method will **panic** if a re-entrant call is detected (i.e.,
    /// if `km_ta` is already mutably borrowed). This is by design, as
    /// re-entrancy indicates a critical logic bug in the single-threaded TA.
    /// Panicking provides an immediate and clear crash report, which is
    /// easier for debugging than returning a binder error.
    fn execute_transact(&self, req_data: &[u8]) -> binder::Result<Vec<u8>> {
        let mut ta = self
            .km_ta
            .get()
            .try_borrow_mut()
            .expect("KeyMint TA is already borrowed; re-entrant call detected!");

        Ok(ta.process(req_data))
    }

    fn echo(&self, payload: &[u8]) -> binder::Result<Vec<u8>> {
        Ok(payload.to_vec())
    }
}
