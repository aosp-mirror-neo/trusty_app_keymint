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

//! Handles the IPC infrastructure.

use crate::ta::VmAttestation;
use alloc::rc::Rc;
use anyhow::{anyhow, Result};
use avf_attestation::AttestationOps;
use log::info;
use rpcbinder::RpcServer;
use tipc::{service_dispatcher, wrap_service, Manager, PortCfg};

wrap_service!(VmAttestationService(RpcServer: UnbufferedService));

service_dispatcher! {
    enum RkpTaServices {
        VmAttestationService,
    }
}

/// The main entry point for the library.
///
/// This blocks indefinitely, handling incoming requests.
///
/// # Arguments
/// * `attestation_ops` - The platform-specific implementation of AttestationOps.
/// * `port_name` - The TIPC port name to listen on.
pub fn main_event_loop<T: AttestationOps + 'static>(
    attestation_ops: T,
    port_name: &str,
) -> Result<()> {
    info!("Hello from Portable RKP TA on port: {port_name}");

    let service = VmAttestation::new_binder(attestation_ops);
    let direct_rpc_server = RpcServer::new(service.as_binder());
    let direct = VmAttestationService(direct_rpc_server);

    // Configure the TIPC port
    // Note: This config allows both TA-to-TA and NS (Non-Secure/Host) connections.
    let cfg = PortCfg::new(port_name)
        .map_err(|_| anyhow!("Failed to create port config"))?
        .allow_ta_connect()
        .allow_ns_connect();

    let mut dispatcher =
        RkpTaServices::<1>::new().map_err(|_| anyhow!("Dispatcher creation failed"))?;

    dispatcher
        .add_service(Rc::new(direct), cfg)
        .map_err(|_| anyhow!("Failed to add IVmAttestation service"))?;

    Manager::<_, _, 1, 1>::new_with_dispatcher(dispatcher, [])
        .map_err(|e| anyhow!("Manager creation failed: {:?}", e))?
        .run_event_loop()
        .map_err(|e| anyhow!("Event loop exited with error: {:?}", e))
}
