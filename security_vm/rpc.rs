/*
 * Copyright (C) 2026 The Android Open Source Project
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
//! Implementation of the `RetrieveRpcArtifacts` trait for the KeyMint Security VM.

use super::common::KmResult;
use crate::{RequireUdsCertificates, TrustyRpc};
use alloc::sync::Arc;
use hwbcc::{get_bcc, HwBccMode, HWBCC_MAX_RESP_PAYLOAD_LENGTH};
use kmr_common::{crypto, rpc_err};
use kmr_ta::device::{
    CsrSigningAlgorithm, DiceInfo, PubDiceArtifacts, RetrieveRpcArtifacts, RpcV2Req,
};
use kmr_wire::rpc;
use std::sync::Mutex;

/// A wrapper around `TrustyRpc` for use in a VM environment.
pub(super) struct VmTrustyRpc {
    /// The underlying `TrustyRpc` instance that handles HMAC and signing.
    inner: TrustyRpc,
    /// Buffer for UDS certificates.
    uds_certs: Mutex<Vec<u8>>,
}

impl VmTrustyRpc {
    /// Create a new `VmTrustyRpc`.
    pub(super) fn new(rng: &mut dyn crypto::Rng) -> Self {
        Self {
            // TODO(b/498740406): Decouple VmTrustyRpc from TrustyRpc
            inner: TrustyRpc::new_with_signer_name(
                rng,
                "placeholder_ignored",
                RequireUdsCertificates(false),
            ),
            uds_certs: Mutex::new(Vec::new()),
        }
    }

    /// Sets the CBOR-encoded UDS certificates
    pub(super) fn set_uds_certs(&self, certs: Vec<u8>) {
        let mut lock = self.uds_certs.lock().expect("Mutex poisoned");
        *lock = certs;
    }
}

pub(super) struct SharedVmTrustyRpc(pub Arc<VmTrustyRpc>);

impl RetrieveRpcArtifacts for SharedVmTrustyRpc {
    fn derive_bytes_from_hbk(
        &self,
        hkdf: &dyn crypto::Hkdf,
        context: &[u8],
        output_len: usize,
    ) -> KmResult<Vec<u8>> {
        self.0.inner.derive_bytes_from_hbk(hkdf, context, output_len)
    }

    fn compute_hmac_sha256(
        &self,
        hmac: &dyn crypto::Hmac,
        hkdf: &dyn crypto::Hkdf,
        input: &[u8],
    ) -> KmResult<Vec<u8>> {
        self.0.inner.compute_hmac_sha256(hmac, hkdf, input)
    }

    fn get_dice_info<'a>(&self, _test_mode: rpc::TestMode) -> KmResult<DiceInfo> {
        let mut bcc_buf = [0u8; HWBCC_MAX_RESP_PAYLOAD_LENGTH];
        // Note: Test mode is ignored as this currently supports only IRPC V3.
        let bcc = get_bcc(HwBccMode::Release, &mut bcc_buf)
            .map_err(|e| rpc_err!(Failed, "failed to get DICE Info: {:?}", e))?;

        let lock = self.0.uds_certs.lock().expect("Mutex poisoned");

        // Ensure uds_certs is valid CBOR. If the internal buffer is empty,
        // we must return a serialized empty CBOR map to satisfy protocol requirements.
        let uds_certs_data = if lock.is_empty() {
            kmr_ta::rkp::serialize_cbor(&ciborium::Value::Map(vec![]))
                .map_err(|e| rpc_err!(Failed, "failed to serialize empty UDS certs: {:?}", e))?
        } else {
            lock.clone()
        };

        let pub_dice_artifacts =
            PubDiceArtifacts { uds_certs: uds_certs_data, dice_cert_chain: bcc.to_vec() };
        let dice_info = DiceInfo {
            pub_dice_artifacts,
            signing_algorithm: CsrSigningAlgorithm::EdDSA,
            rpc_v2_test_cdi_priv: None,
        };
        Ok(dice_info)
    }

    fn sign_data(
        &self,
        ec: &dyn crypto::Ec,
        data: &[u8],
        rpc_v2: Option<RpcV2Req>,
    ) -> KmResult<Vec<u8>> {
        self.0.inner.sign_data(ec, data, rpc_v2)
    }

    fn sign_data_in_cose_sign1(
        &self,
        ec: &dyn crypto::Ec,
        signing_algorithm: &CsrSigningAlgorithm,
        payload: &[u8],
        aad: &[u8],
        rpc_v2: Option<RpcV2Req>,
    ) -> KmResult<Vec<u8>> {
        self.0.inner.sign_data_in_cose_sign1(ec, signing_algorithm, payload, aad, rpc_v2)
    }
}
