/*
 * Copyright (C) 2022 The Android Open Source Project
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

//! This library implements the functionality used by the KeyMint Trusty
//! application.

mod attestation_ids;
mod consts;
mod ffi_bindings;
mod ipc_manager_common;
#[cfg(feature = "desktop_trusty")]
mod ipc_manager_desktop;
#[cfg(not(feature = "desktop_trusty"))]
mod ipc_manager_tee;
mod key_wrapper;
mod keybox;
// Trusty should not lint generated code
#[allow(warnings)]
mod keymaster_attributes;
mod keys;
mod monotonic_clock;
mod rng;
mod rpc;
mod secure_deletion_secret_manager;
mod secure_storage_manager;
#[cfg(feature = "security_vm_km_w_trusted_hal")]
pub mod security_vm;

#[cfg(feature = "desktop_trusty")]
pub use ipc_manager_desktop::handle_port_connections;
#[cfg(not(feature = "desktop_trusty"))]
pub use ipc_manager_tee::handle_port_connections;

pub use key_wrapper::{TrustyAes, TrustyStorageKeyWrapper};
pub use keys::TrustyKeys;
pub use keys::legacy::TrustyLegacyKeyBlobHandler;
pub use monotonic_clock::TrustyMonotonicClock;
pub use rng::TrustyRng;
pub use rpc::{RequireUdsCertificates, TrustyRpc};
pub use secure_deletion_secret_manager::{SharedSddManager, TrustySecureDeletionSecretManager};
pub use secure_storage_manager::{AttestationIds, AttestationIdsNonEmpty, CertSignInfo};

pub use attestation_ids::VariantAgnosticAttestIds;

use storage::Port;
const SS_PORT: Port =
    if cfg!(feature = "ss_use_tdp") { Port::TamperDetectPersist } else { Port::TamperProof };

/// Implementation of bootloader status indication for Trusty.
// TODO: maintain the bootloader status and update it as the bootloader informs
// Trusty when it is done.
pub struct TrustyBootLoaderStatus;
impl kmr_ta::device::BootloaderStatus for TrustyBootLoaderStatus {}

#[cfg(test)]
mod tests {
    test::init!();
}
