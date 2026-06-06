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

//! Provides the `IProvisioning` binder implementation for the KeyMint TA.

use super::rpc::VmTrustyRpc;
use super::trusted_hal;
use crate::{attestation_ids, secure_storage_manager};
use alloc::rc::Rc;
use alloc::sync::Arc;
use android_trusty_provisioning::aidl::android::trusty::provisioning::IProvisioning::{
    BnProvisioning, IProvisioning, SigningAlgorithm::SigningAlgorithm,
};
use android_trusty_provisioning::binder;
use core::cell::RefCell;
use fragile::Fragile;
use kmr_ta::{device, KeyMintTa};

// Re-export the AttestationIds from the module for other parts of the crate.
pub(crate) use android_trusty_provisioning::aidl::android::trusty::provisioning::IProvisioning::AttestationIds::AttestationIds;

/// Implementation of the `IProvisioning` binder for KeyMint.
pub(super) struct VmProvisioning {
    km_ta: Fragile<Rc<RefCell<KeyMintTa>>>,
    rpc: Arc<VmTrustyRpc>,
}

impl binder::Interface for VmProvisioning {}

impl VmProvisioning {
    /// Creates a new `IProvisioning` binder service.
    pub(super) fn new_binder(
        km_ta: Fragile<Rc<RefCell<KeyMintTa>>>,
        rpc: Arc<VmTrustyRpc>,
    ) -> binder::Strong<dyn IProvisioning> {
        let service = Self { km_ta, rpc };
        BnProvisioning::new_binder(service, binder::BinderFeatures::default())
    }

    /// Destroys the cached attestation IDs in the shared KeyMintTa instance.
    ///
    /// # Panics
    ///
    /// This method will **panic** if a re-entrant call is detected (i.e.,
    /// if `km_ta` is already mutably borrowed). This is by design, as
    /// re-entrancy indicates a critical logic bug in the single-threaded TA.
    /// Panicking provides an immediate and clear crash report, which is
    /// easier for debugging than returning a binder error.
    fn destroy_attestation_ids_cache(&self) -> binder::Result<()> {
        let mut ta = self
            .km_ta
            .get()
            .try_borrow_mut()
            .expect("KeyMint TA is already borrowed; re-entrant call detected!");

        ta.destroy_attestation_ids().map_err(|e| {
            binder::Status::new_exception_str(
                binder::ExceptionCode::TRANSACTION_FAILED,
                Some(format!("failed to destroy attestation ids: {e:?}")),
            )
        })
    }
}

fn check_provisioning_is_allowed() -> binder::Result<()> {
    let device_state = trusted_hal::new_device_state()?;
    if device_state.provisioningAllowed()? {
        Ok(())
    } else {
        Err(binder::Status::new_exception_str(
            binder::ExceptionCode::ILLEGAL_STATE,
            Some("provisioning is not allowed!"),
        ))
    }
}

impl IProvisioning for VmProvisioning {
    fn provisionAttestationIds(&self, attest_ids: &AttestationIds) -> binder::Result<()> {
        check_provisioning_is_allowed()?;

        // Step 1: Invalidate the TA's cache first. This ensures that even if the storage
        // write in step 2 fails, the TA is in a consistent state (it will reload the old
        // keys from storage next time).
        self.destroy_attestation_ids_cache()?;

        // Step 2: Write the new attestation IDs to secure storage.
        secure_storage_manager::provision_attestation_ids(attest_ids.into()).map_err(|e| {
            binder::Status::new_exception_str(
                binder::ExceptionCode::TRANSACTION_FAILED,
                Some(format!("failed to provision attestation ids: {e:?}")),
            )
        })
    }

    fn getAttestationIds(&self) -> binder::Result<AttestationIds> {
        let wrapper: attestation_ids::AttestationIdsWrapper =
            secure_storage_manager::read_attestation_ids()
                .map_err(|e| {
                    binder::Status::new_exception_str(
                        binder::ExceptionCode::TRANSACTION_FAILED,
                        Some(format!("failed to fetch attestation IDs from secure storage: {e:?}")),
                    )
                })?
                .into();
        Ok(wrapper.into())
    }

    fn provisionAttestationKey(&self, algo: SigningAlgorithm, key: &[u8]) -> binder::Result<()> {
        check_provisioning_is_allowed()?;

        let km_algo = to_km_signing_algorithm(algo)?;
        secure_storage_manager::provision_attestation_key_file(km_algo, key).map_err(|e| {
            binder::Status::new_exception_str(
                binder::ExceptionCode::TRANSACTION_FAILED,
                Some(format!("failed to provision attestation key: {e:?}")),
            )
        })
    }

    fn appendAttestationCertChain(
        &self,
        algo: SigningAlgorithm,
        cert: &[u8],
    ) -> binder::Result<()> {
        check_provisioning_is_allowed()?;
        let km_algo = to_km_signing_algorithm(algo)?;
        secure_storage_manager::append_attestation_cert_chain(km_algo, cert).map_err(|e| {
            binder::Status::new_exception_str(
                binder::ExceptionCode::TRANSACTION_FAILED,
                Some(format!("failed to append certificate to cert chain: {e:?}")),
            )
        })
    }
    fn setUdsCerts(&self, uds_certs: &[u8]) -> binder::Result<()> {
        self.rpc.set_uds_certs(uds_certs.to_vec());
        Ok(())
    }
}

fn to_km_signing_algorithm(algo: SigningAlgorithm) -> binder::Result<device::SigningAlgorithm> {
    match algo {
        SigningAlgorithm::RSA => Ok(device::SigningAlgorithm::Rsa),
        SigningAlgorithm::EC => Ok(device::SigningAlgorithm::Ec),
        _ => Err(binder::Status::new_exception_str(
            binder::ExceptionCode::ILLEGAL_ARGUMENT,
            Some(format!("Unsupported signing algorithm: {algo:?}")),
        )),
    }
}
