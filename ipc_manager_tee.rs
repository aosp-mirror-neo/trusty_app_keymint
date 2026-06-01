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

//! Trusty handler for TEE-specific IPC connections.
use crate::ipc_manager_common::{
    KEYMINT_MAX_BUFFER_LENGTH, KM_NS_LEGACY_TIPC_SRV_PORT, KM_NS_TIPC_SRV_PORT,
    KM_SEC_TIPC_SRV_PORT, KMLegacyService, KMSecureService, KMService,
};
use alloc::rc::Rc;
use core::cell::RefCell;
use keymint_access_policy::KEYMINT_ACCESSIBLE_UUIDS;
use kmr_common::{Error, crypto, km_err};
use kmr_ta::{HardwareInfo, KeyMintTa, RpcInfo};
use tipc::{Manager, PortCfg, service_dispatcher};

/// Maximum connection count for this TA:
/// - Gatekeeper
/// - Fingerprint
/// - FaceAuth
/// - Widevine
/// - Non-secure world.
const MAX_CONNECTION_COUNT: usize = 5;
const PORT_COUNT: usize = 3;

service_dispatcher! {
    enum KMServiceDispatcher {
        KMService,
        KMSecureService,
        KMLegacyService,
    }
}

fn keymint_ta(
    hw_info: HardwareInfo,
    rpc_info: RpcInfo,
    imp: crypto::Implementation,
    dev: kmr_ta::device::Implementation,
) -> KeyMintTa {
    let mut config = kmr_ta::Config::default();
    config.allowed_aidl_versions =
        vec![kmr_ta::KeyMintHalVersion::V4, kmr_ta::KeyMintHalVersion::V5];
    KeyMintTa::new_with_config(hw_info, rpc_info, imp, dev, config)
}

/// Main loop handler for the TEE KeyMint TA.
pub fn handle_port_connections(
    hw_info: HardwareInfo,
    rpc_info: RpcInfo,
    imp: crypto::Implementation,
    dev: kmr_ta::device::Implementation,
) -> Result<(), Error> {
    let ta = keymint_ta(hw_info, rpc_info, imp, dev);
    let km_ta = Rc::new(RefCell::new(ta));
    let ns_service = KMService::new(Rc::clone(&km_ta));
    let legacy_service = KMLegacyService::new(Rc::clone(&km_ta));
    let sec_service = KMSecureService::new(Rc::clone(&km_ta));

    let mut dispatcher = KMServiceDispatcher::<PORT_COUNT>::new()
        .map_err(|e| km_err!(UnknownError, "could not create multi-service dispatcher: {:?}", e))?;
    let cfg = PortCfg::new(KM_NS_TIPC_SRV_PORT).map_err(|e| {
        km_err!(UnknownError, "could not create port config for {}: {:?}", KM_NS_TIPC_SRV_PORT, e)
    })?;
    let cfg = cfg.allow_ta_connect().allow_ns_connect();
    dispatcher.add_service(Rc::new(ns_service), cfg).map_err(|e| {
        km_err!(
            UnknownError,
            "could not add service to dispatcher on port {}: {:?}",
            KM_NS_TIPC_SRV_PORT,
            e
        )
    })?;

    let cfg = PortCfg::new(KM_SEC_TIPC_SRV_PORT).map_err(|e| {
        km_err!(UnknownError, "could not create port config for {}: {:?}", KM_SEC_TIPC_SRV_PORT, e)
    })?;
    let cfg = cfg.allow_ta_connect().allowed_uuids(&KEYMINT_ACCESSIBLE_UUIDS);
    dispatcher.add_service(Rc::new(sec_service), cfg).map_err(|e| {
        km_err!(
            UnknownError,
            "could not add service to dispatcher on port {}: {:?}",
            KM_SEC_TIPC_SRV_PORT,
            e
        )
    })?;

    let cfg = PortCfg::new(KM_NS_LEGACY_TIPC_SRV_PORT).map_err(|e| {
        km_err!(
            UnknownError,
            "could not create port config for {}: {:?}",
            KM_NS_LEGACY_TIPC_SRV_PORT,
            e
        )
    })?;
    let cfg = cfg.allow_ta_connect().allow_ns_connect();
    dispatcher.add_service(Rc::new(legacy_service), cfg).map_err(|e| {
        km_err!(
            UnknownError,
            "could not add service to dispatcher on port {}: {:?}",
            KM_NS_LEGACY_TIPC_SRV_PORT,
            e
        )
    })?;
    let buffer = [0u8; KEYMINT_MAX_BUFFER_LENGTH];
    let manager =
        Manager::<_, _, PORT_COUNT, MAX_CONNECTION_COUNT>::new_with_dispatcher(dispatcher, buffer)
            .map_err(|e| km_err!(UnknownError, "could not create service manager: {:?}", e))?;
    manager
        .run_event_loop()
        .map_err(|e| km_err!(UnknownError, "service manager received error: {:?}", e))?;
    Err(km_err!(SecureHwCommunicationFailed, "KeyMint TA handler terminated unexpectedly."))
}
