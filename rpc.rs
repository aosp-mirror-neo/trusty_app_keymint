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
//! Trusty implementation of `RetrieveRpcArtifacts`. Currently, this supports
//! only IRPC V3.

use crate::secure_storage_manager;
use hwbcc::{get_bcc, sign_data, HwBccMode, SigningAlgorithm, HWBCC_MAX_RESP_PAYLOAD_LENGTH};
use kmr_common::{crypto, rpc_err, Error};
use kmr_ta::device::{
    CsrSigningAlgorithm, DiceInfo, PubDiceArtifacts, RetrieveRpcArtifacts, RpcV2Req,
};
use kmr_ta::rkp::serialize_cbor;
use kmr_wire::{cbor::value::Value, rpc};

/// Wrapper for UDS certificate requirements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequireUdsCertificates(pub bool);

pub struct TrustyRpc {
    /// A randomly generated, ephemeral key for HMAC operations.
    /// When KeyMint is running in a VM, this key is generated once upon instantiation
    /// (usually once per-boot).
    ephemeral_hmac_key: [u8; 32],
    /// SignerName is a string identifier that indicates both the signing
    /// authority as well as the format of the UdsCertChain.
    uds_signer_name: &'static str,
    /// Return errors if UDS certificates are not configured.
    require_uds_certificates: RequireUdsCertificates,
}

impl TrustyRpc {
    /// Create a new `TrustyRpc` with the default `GSMIRkpSecp384r1` UDS signer
    /// name.
    pub fn new(rng: &mut dyn crypto::Rng) -> Self {
        Self::new_with_signer_name(rng, "GSMIRkpSecp384r1", RequireUdsCertificates(false))
    }

    /// Create a new `TrustyRpc` with the provided `uds_signer_name`.
    pub fn new_with_signer_name(
        rng: &mut dyn crypto::Rng,
        uds_signer_name: &'static str,
        require_uds_certificates: RequireUdsCertificates,
    ) -> Self {
        let mut ephemeral_hmac_key = [0u8; 32];
        rng.fill_bytes(&mut ephemeral_hmac_key);
        Self { ephemeral_hmac_key, uds_signer_name, require_uds_certificates }
    }
}

impl RetrieveRpcArtifacts for TrustyRpc {
    fn derive_bytes_from_hbk(
        &self,
        _hkdf: &dyn crypto::Hkdf,
        _context: &[u8],
        _output_len: usize,
    ) -> Result<Vec<u8>, Error> {
        Err(rpc_err!(Failed, "HBK is not needed for KeyMint; See b/450507881 for more details."))
    }

    fn compute_hmac_sha256(
        &self,
        hmac: &dyn crypto::Hmac,
        _hkdf: &dyn crypto::Hkdf,
        input: &[u8],
    ) -> Result<Vec<u8>, Error> {
        crypto::hmac_sha256(hmac, &self.ephemeral_hmac_key, input)
    }

    fn get_dice_info<'a>(&self, _test_mode: rpc::TestMode) -> Result<DiceInfo, Error> {
        let mut bcc_buf = [0u8; HWBCC_MAX_RESP_PAYLOAD_LENGTH];
        // Note: Test mode is ignored as this currently supports only IRPC V3.
        let bcc = get_bcc(HwBccMode::Release, &mut bcc_buf)
            .map_err(|e| rpc_err!(Failed, "failed to get DICE Info: {:?}", e))?;
        // Construct `UdsCerts` as an empty CBOR map if not exist
        let uds_certs_data = match secure_storage_manager::read_uds_cert() {
            Ok(uds_certs) => {
                let encoded_certs = uds_certs
                    .into_iter()
                    .map(|cert| Value::Bytes(cert.encoded_certificate))
                    .collect::<Vec<_>>();
                serialize_cbor(&Value::Map(vec![(
                    Value::Text(self.uds_signer_name.to_string()),
                    Value::Array(encoded_certs),
                )]))
            }
            Err(err) => {
                log::warn!("Failed to read UDS certificates: {err:?}");
                if self.require_uds_certificates.0 {
                    Err(rpc_err!(Failed, "Failed to read UDS certificates {:?}", err))
                } else {
                    serialize_cbor(&Value::Map(Vec::new()))
                }
            }
        }?;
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
        _ec: &dyn crypto::Ec,
        _data: &[u8],
        _rpc_v2: Option<RpcV2Req>,
    ) -> Result<Vec<u8>, Error> {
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
    ) -> Result<Vec<u8>, Error> {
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

        let mut cose_sign1_buf = [0u8; HWBCC_MAX_RESP_PAYLOAD_LENGTH];
        // Note: Test mode is ignored as this currently supports only IRPC V3.
        let cose_sign1 = sign_data(
            HwBccMode::Release,
            SigningAlgorithm::ED25519,
            payload,
            aad,
            &mut cose_sign1_buf,
        )
        .map_err(|e| rpc_err!(Failed, "failed to get signed data: {:?}", e))?;
        Ok(cose_sign1.to_vec())
    }
}
