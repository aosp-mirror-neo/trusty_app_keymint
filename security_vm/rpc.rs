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
use alloc::sync::Arc;
use dice_aidl::aidl::android::trusty::dice::IDice::IDice;
use dice_aidl::binder;
use kmr_common::{crypto, rpc_err};
use kmr_ta::device::{
    CsrSigningAlgorithm, DiceInfo, PubDiceArtifacts, RetrieveRpcArtifacts, RpcV2Req,
};
use kmr_wire::rpc;
use rpcbinder::RpcSession;
use std::sync::Mutex;

/// Establishes a new connection to the DICE service.
fn get_dice_service() -> binder::Result<binder::Strong<dyn IDice>> {
    RpcSession::new().setup_trusty_client(c"com.android.trusty.dice").map_err(binder::Status::from)
}

/// Implementation of RPC artifact retrieval for the Security VM environment.
pub(super) struct VmTrustyRpc {
    /// Ephemeral key for HMAC operations.
    /// This key is generated once per-boot to ensure VM-bound security for RKP.
    hmac_key: [u8; 32],
    /// Buffer for UDS certificates.
    uds_certs: Mutex<Vec<u8>>,
    /// Cached connection to the DICE service.
    dice_service: Mutex<Option<binder::Strong<dyn IDice>>>,
}

impl VmTrustyRpc {
    pub(super) fn new(rng: &mut dyn crypto::Rng) -> Self {
        let mut hmac_key = [0u8; 32];
        rng.fill_bytes(&mut hmac_key);
        Self { hmac_key, uds_certs: Mutex::new(Vec::new()), dice_service: Mutex::new(None) }
    }

    /// Sets the CBOR-encoded UDS certificates
    pub(super) fn set_uds_certs(&self, certs: Vec<u8>) {
        let mut lock = self.uds_certs.lock().expect("Mutex poisoned");
        *lock = certs;
    }

    /// Gets the cached DICE service connection, establishing it if necessary.
    fn get_dice_service(&self) -> binder::Result<binder::Strong<dyn IDice>> {
        let mut lock = self.dice_service.lock().expect("Mutex poisoned");
        if lock.is_none() {
            *lock = Some(get_dice_service()?);
        }
        Ok(lock.as_ref().unwrap().clone())
    }
}

pub(super) struct SharedVmTrustyRpc(pub Arc<VmTrustyRpc>);

impl RetrieveRpcArtifacts for SharedVmTrustyRpc {
    fn derive_bytes_from_hbk(
        &self,
        _hkdf: &dyn crypto::Hkdf,
        _context: &[u8],
        _output_len: usize,
    ) -> KmResult<Vec<u8>> {
        Err(rpc_err!(
            Failed,
            "HBK is not needed for KeyMint; See [b/450507881](https://b.corp.google.com/450507881) \
             for more details."
        ))
    }

    fn compute_hmac_sha256(
        &self,
        hmac: &dyn crypto::Hmac,
        _hkdf: &dyn crypto::Hkdf,
        input: &[u8],
    ) -> KmResult<Vec<u8>> {
        crypto::hmac_sha256(hmac, &self.0.hmac_key, input)
    }

    fn get_dice_info<'a>(&self, _test_mode: rpc::TestMode) -> KmResult<DiceInfo> {
        let dice_service = self
            .0
            .get_dice_service()
            .map_err(|e| rpc_err!(Failed, "failed to connect to DICE service: {:?}", e))?;

        let dice_cert_chain = dice_service
            .getDiceChain()
            .map_err(|e| rpc_err!(Failed, "failed to get DICE chain: {:?}", e))?;

        if dice_cert_chain.is_empty() {
            return Err(rpc_err!(Failed, "Empty DICE chain"));
        }

        let lock = self.0.uds_certs.lock().expect("Mutex poisoned");

        // Ensure uds_certs is valid CBOR. If the internal buffer is empty,
        // we must return a serialized empty CBOR map to satisfy protocol requirements.
        let uds_certs_data = if lock.is_empty() {
            kmr_ta::rkp::serialize_cbor(&ciborium::Value::Map(vec![]))
                .map_err(|e| rpc_err!(Failed, "failed to serialize empty UDS certs: {:?}", e))?
        } else {
            lock.clone()
        };

        let pub_dice_artifacts = PubDiceArtifacts { uds_certs: uds_certs_data, dice_cert_chain };
        let dice_info = DiceInfo {
            pub_dice_artifacts,
            signing_algorithm: CsrSigningAlgorithm::EdDSA,
            rpc_v2_test_cdi_priv: None,
        };
        Ok(dice_info)
    }

    fn sign_data(
        &self,
        _ec: &dyn crypto::Ec,
        _data: &[u8],
        _rpc_v2: Option<RpcV2Req>,
    ) -> KmResult<Vec<u8>> {
        // This is marked unimplemented because we override `sign_data_in_cose_sign1` below.
        Err(rpc_err!(Failed, "unimplemented"))
    }

    fn sign_data_in_cose_sign1(
        &self,
        _ec: &dyn crypto::Ec,
        signing_algorithm: &CsrSigningAlgorithm,
        payload: &[u8],
        aad: &[u8],
        _rpc_v2: Option<RpcV2Req>,
    ) -> KmResult<Vec<u8>> {
        match signing_algorithm {
            CsrSigningAlgorithm::EdDSA => {}
            _ => {
                return Err(rpc_err!(
                    Failed,
                    "requested signing algorithm: {:?}, but only ED25519 is supported.",
                    signing_algorithm
                ));
            }
        }

        let dice_service = self
            .0
            .get_dice_service()
            .map_err(|e| rpc_err!(Failed, "failed to connect to DICE service: {:?}", e))?;

        let cose_sign1 = dice_service
            .sign(payload, aad)
            .map_err(|e| rpc_err!(Failed, "failed to sign data: {:?}", e))?;

        if cose_sign1.is_empty() {
            return Err(rpc_err!(Failed, "Empty signature"));
        }
        Ok(cose_sign1)
    }
}
