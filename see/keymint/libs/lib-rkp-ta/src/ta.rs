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

//! Implements the IVmAttestation Binder interface.

use alloc::sync::Arc;
use alloc::vec::Vec;
use android_trusty_vm_attestation::aidl::android::trusty::vm_attestation::IVmAttestation::{
    BnVmAttestation, IVmAttestation, MacedPublicKey::MacedPublicKey,
    RemotelyProvisionedKey::RemotelyProvisionedKey,
};
use android_trusty_vm_attestation::binder::{self, BinderFeatures, Interface, Status, Strong};
use avf_attestation::{
    AttestationOps, ClientVmAttestationParams, GenerateCertificateRequestParams,
    generate_certificate_request, generate_ecdsa_p256_key_pair, request_attestation,
};
use log::trace;

/// Service implementing the IVmAttestation AIDL interface.
pub(crate) struct VmAttestation<T: AttestationOps + 'static> {
    ops: Arc<T>,
}

impl<T: AttestationOps + 'static> VmAttestation<T> {
    /// Creates a new `IVmAttestation` binder.
    pub fn new_binder(ops: T) -> Strong<dyn IVmAttestation> {
        BnVmAttestation::new_binder(Self { ops: Arc::new(ops) }, BinderFeatures::default())
    }
}

impl<T: AttestationOps + 'static> Interface for VmAttestation<T> {}

impl<T: AttestationOps + 'static> IVmAttestation for VmAttestation<T> {
    fn generateEcdsaP256KeyPair(&self) -> binder::Result<RemotelyProvisionedKey> {
        trace!("IVmAttestation: generateEcdsaP256KeyPair called");

        let key_pair = generate_ecdsa_p256_key_pair(&*self.ops).map_err(|e| {
            Status::new_service_specific_error_str(
                1,
                Some(format!("generateEcdsaP256KeyPair failed: {e:?}")),
            )
        })?;

        Ok(RemotelyProvisionedKey {
            macedPublicKey: key_pair.maced_public_key,
            keyBlob: key_pair.key_blob,
        })
    }

    fn generateCertificateRequest(
        &self,
        challenge: &[u8],
        keys_to_sign: &[MacedPublicKey],
    ) -> binder::Result<Vec<u8>> {
        trace!("IVmAttestation: generateCertificateRequest called");

        let csr = generate_certificate_request(
            GenerateCertificateRequestParams {
                keys_to_sign: keys_to_sign.iter().map(|k| k.macedPublicKey.to_vec()).collect(),
                challenge: challenge.to_vec(),
                uds_certs: None,
            },
            &*self.ops,
        )
        .map_err(|e| {
            Status::new_service_specific_error_str(
                e.to_rkp_service_specific_error_code(),
                Some(format!("generateCertificateRequest failed: {e:?}")),
            )
        })?;

        Ok(csr)
    }

    fn requestAttestation(
        &self,
        csr: &[u8],
        remotely_provisioned_key_blob: &[u8],
        remotely_provisioned_cert: &[u8],
    ) -> binder::Result<Vec<u8>> {
        trace!("IVmAggttestation: requestAttestation called");

        let cert = request_attestation(
            ClientVmAttestationParams {
                csr: csr.to_vec(),
                remotely_provisioned_key_blob: remotely_provisioned_key_blob.to_vec(),
                remotely_provisioned_cert: remotely_provisioned_cert.to_vec(),
            },
            &*self.ops,
        )
        .map_err(|e| {
            Status::new_service_specific_error_str(
                1,
                Some(format!("requestAttestation failed: {e:?}")),
            )
        })?;

        Ok(cert)
    }
}
