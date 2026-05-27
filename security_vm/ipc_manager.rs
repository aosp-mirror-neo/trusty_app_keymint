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

//! Main event loop for the KeyMint TA running in a VM.

use super::common::KmResult;
use super::commservice::VmCommService;
use super::hmac::VmDeviceHmac;
use super::keymint_device::VmKeyMintDevice;
use super::provisioning::VmProvisioning;
use super::remotely_provisioned_component::VmRemotelyProvisionedComponent;
use super::retrieve_key_material::VmRetrieveKeyMaterial;
use super::rpc::{SharedVmTrustyRpc, VmTrustyRpc};
use super::secure_deletion_secret_manager::VmSecureDeletionSecretManager;
use super::secureclock::VmSecureClock;
use super::trusted_hal;
use crate::{
    CertSignInfo, SharedSddManager, TrustyKeys, TrustyLegacyKeyBlobHandler, TrustyMonotonicClock,
    TrustyRng,
};
use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::sync::Arc;
use android_firmware::AndroidFirmwareInfo;
use core::cell::RefCell;
use core::ffi::CStr;
use fragile::Fragile;
use hwcrypto_thal::HwCryptoKey;
use kmr_common::{km_err, vec_try};
use kmr_crypto_boring::{aes::BoringAes, hmac::BoringHmac};
use kmr_ta::{HardwareInfo, KeyMintTa, RpcInfo, RpcInfoV3, device};
use kmr_wire::keymint::{BootInfo, VerifiedBootState};
use rpcbinder::RpcServer;
use tipc::{Manager, PortCfg, service_dispatcher, wrap_service};
use vmm_obj::get_vmm_obj;
use zerocopy::FromBytes;

const MAX_CONNECTION_COUNT: usize = 5;
const PORT_COUNT: usize = 5;
const COMMSERVICE_PORT: &str = "com.android.trusty.keymint.commservice";
const KEYMINT_DEVICE_PORT: &str = "android.hardware.security.keymint.IKeyMintDevice/default";
const PROVISIONING_PORT: &str = "android.trusty.provisioning.IProvisioning/security_vm_keymint";
const REMOTELY_PROVISIONED_COMPONENT_PORT: &str = "IRemotelyProvisionedComponent/default";
const SECURECLOCK_PORT: &str = "android.hardware.security.secureclock.ISecureClock/default";

fn get_field<'a>(
    res: Result<Option<&'a CStr>, android_firmware::Error>,
    name: &str,
) -> KmResult<&'a CStr> {
    res.map_err(|e| km_err!(SecureHwCommunicationFailed, "Error reading {}: {:?}", name, e))?
        .ok_or_else(|| km_err!(SecureHwCommunicationFailed, "Missing mandatory field: {}", name))
}

fn boot_info_from_dt() -> KmResult<BootInfo> {
    let android_firmware_data = get_vmm_obj(c"android,firmware").map_err(|e| {
        km_err!(SecureHwCommunicationFailed, "Should be able get android firmware data: {:?}", e)
    })?;

    let af = AndroidFirmwareInfo::ref_from_bytes(&android_firmware_data).map_err(|e| {
        km_err!(SecureHwCommunicationFailed, "Failed to create AndroidFirmwareInfo: {:?}", e)
    })?;

    let device_state_cstr = get_field(af.device_state(), "device_state")?;
    let device_boot_locked = match device_state_cstr.to_bytes() {
        b"locked" => true,
        b"unlocked" => false,
        _ => {
            return Err(km_err!(
                SecureHwCommunicationFailed,
                "Unknown device_state value: {:?}",
                device_state_cstr
            ));
        }
    };

    let vb_state_cstr = get_field(af.verified_boot_state(), "verified_boot_state")?;
    let verified_boot_state = match vb_state_cstr.to_bytes() {
        b"green" => VerifiedBootState::Verified,
        b"yellow" => VerifiedBootState::SelfSigned,
        b"orange" => VerifiedBootState::Unverified,
        b"red" => VerifiedBootState::Failed,
        _ => {
            return Err(km_err!(
                SecureHwCommunicationFailed,
                "Unknown verified_boot_state value: {:?}",
                vb_state_cstr
            ));
        }
    };

    let vb_hash_cstr = get_field(af.vbmeta_digest(), "vbmeta_digest")?;
    let verified_boot_hash = parse_hex_cstr(vb_hash_cstr, "vbmeta_digest")?;

    let vb_key_cstr = get_field(af.vbmeta_public_key_digest(), "vbmeta_public_key_digest")?;
    let verified_boot_key = parse_hex_cstr(vb_key_cstr, "vbmeta_public_key_digest")?;

    // Note: The AndroidFirmwareInfo struct provided does NOT expose a patchlevel field.
    // TODO(b/461481417): Investigate and ensure a valid boot_patchlevel is provided to meet
    // Keymint requirements
    let boot_patchlevel = 20201010;

    Ok(BootInfo {
        verified_boot_key,
        device_boot_locked,
        verified_boot_state,
        verified_boot_hash,
        boot_patchlevel,
    })
}

fn parse_hex_cstr(cstr: &CStr, name: &str) -> KmResult<Vec<u8>> {
    let hex_str = cstr
        .to_str()
        .map_err(|e| km_err!(InvalidArgument, "{name}: Hex string is not valid UTF-8: {e}"))?;

    if hex_str.len() % 2 != 0 {
        return Err(km_err!(
            InvalidArgument,
            "{name}: Hex string has odd length: {}",
            hex_str.len()
        ));
    }
    let mut bytes = vec_try![0u8; hex_str.len() / 2]?;
    hex::decode_to_slice(hex_str, &mut bytes)
        .map_err(|e| km_err!(InvalidArgument, "{name} has invalid hex string: {e}"))?;
    Ok(bytes)
}

fn device_impl(rpc: Arc<VmTrustyRpc>, hw_crypto_key: HwCryptoKey) -> device::Implementation {
    let sdd_mgr = VmSecureDeletionSecretManager::default();
    let shared_sdd_mgr = SharedSddManager::new(sdd_mgr);
    let legacy_sdd_mgr = shared_sdd_mgr.clone();
    let legacy_key = TrustyLegacyKeyBlobHandler {
        aes: Box::new(BoringAes),
        hkdf: Box::new(BoringHmac),
        sdd_mgr: Some(Box::new(legacy_sdd_mgr)),
        keys: Box::new(TrustyKeys),
    };

    device::Implementation {
        keys: Box::new(VmRetrieveKeyMaterial::new(hw_crypto_key)),
        // Using CertSignInfo to provide a software-based non-Google key for signing
        // attestations in RKP-only environments as a fallback when the RKP server is unreachable.
        // This is required because the Security VM running on QEMU currently lacks
        // internet connectivity, which prevents RKP provisioning.
        sign_info: Some(Box::new(CertSignInfo)),
        #[cfg(feature = "vm_provisioning_via_hal")]
        attest_ids: None,
        #[cfg(not(feature = "vm_provisioning_via_hal"))]
        attest_ids: Some(Box::new(crate::AttestationIds)),
        sdd_mgr: Some(Box::new(shared_sdd_mgr)),
        bootloader: Box::new(device::BootloaderDone),
        sk_wrapper: None,
        tup: Box::new(device::TrustedPresenceUnsupported),
        legacy_key: Some(Box::new(legacy_key)),
        rpc: Box::new(SharedVmTrustyRpc(rpc)),
    }
}

fn keymint_ta(rpc: Arc<VmTrustyRpc>) -> KmResult<KeyMintTa> {
    let hw_info = HardwareInfo {
        version_number: 3,
        security_level: kmr_common::wire::keymint::SecurityLevel::TrustedEnvironment,
        impl_name: "VM KeyMint in Rust",
        author_name: "Google",
        unique_id: "VM KeyMint TA",
    };

    let rpc_info_v3 = RpcInfoV3 {
        author_name: "Google",
        unique_id: "VM KeyMint TA",
        fused: false,
        supported_num_of_keys_in_csr: kmr_wire::rpc::MINIMUM_SUPPORTED_KEYS_IN_CSR,
    };

    let imp =
        kmr_crypto_boring::implementation(Box::new(TrustyRng), Box::new(TrustyMonotonicClock));
    let hw_crypto_key = trusted_hal::new_hw_crypto_key()?;
    let dev = device_impl(rpc, hw_crypto_key.clone());
    let mut ta = KeyMintTa::new(hw_info, RpcInfo::V3(rpc_info_v3), imp, dev);
    ta.set_device_hmac(Box::new(VmDeviceHmac::new(hw_crypto_key)?));

    // TODO(b/496466715): Make Root of Trust parsing optional until KeyMint RoT forwarding
    // via device tree is supported for pixel devices.
    boot_info_from_dt()
        .and_then(|info| ta.set_boot_info(info))
        .inspect_err(|e| log::warn!("failed to set boot info: {e:?}"))
        .ok();

    Ok(ta)
}

service_dispatcher! {
    enum KmServiceDispatcher {
        KmCommService,
        KmDeviceService,
        KmProvisioningService,
        KmRemotelyProvisionedComponentService,
        KmSecureClockService,
    }
}

wrap_service!(KmCommService(RpcServer: UnbufferedService));
wrap_service!(KmDeviceService(RpcServer: UnbufferedService));
wrap_service!(KmProvisioningService(RpcServer: UnbufferedService));
wrap_service!(KmRemotelyProvisionedComponentService(RpcServer: UnbufferedService));
wrap_service!(KmSecureClockService(RpcServer: UnbufferedService));

fn register_service_on_port<T>(
    dispatcher: &mut KmServiceDispatcher<PORT_COUNT>,
    port_name: &str,
    service: Rc<T>,
) -> KmResult<()>
where
    ServiceKind: From<Rc<T>>,
{
    let cfg = PortCfg::new(port_name)
        .map_err(|e| {
            km_err!(UnknownError, "could not create port config for {}: {:?}", port_name, e)
        })?
        .allow_ta_connect()
        .allow_ns_connect();

    dispatcher.add_service(service, cfg).map_err(|e| {
        km_err!(UnknownError, "could not add security vm service to dispatcher: {:?}", e)
    })
}

/// Initializes and starts the main event loop for the KeyMint TA in a VM environment.
///
/// This function sets up the KeyMint TA instance, creates and registers the necessary
/// binder services (`ICommService`, `IProvisioning`, `ISecureClock`), and then enters
/// the main event loop to process incoming IPC requests.
pub fn start_keymint_ta() -> KmResult<()> {
    let rpc = Arc::new(VmTrustyRpc::new(&mut TrustyRng));
    let ta = keymint_ta(rpc.clone())?;
    let shared_ta = Fragile::new(Rc::new(RefCell::new(ta)));

    let vm_comm_service = VmCommService::new_binder(shared_ta.clone());
    let comm_service_rpc_server = RpcServer::new(vm_comm_service.as_binder());
    let km_comm_service = KmCommService(comm_service_rpc_server);

    let vm_keymint_device = VmKeyMintDevice::new_binder(shared_ta.clone());
    let keymint_device_rpc_server = RpcServer::new(vm_keymint_device.as_binder());
    let km_device = KmDeviceService(keymint_device_rpc_server);

    let vm_provisioning = VmProvisioning::new_binder(shared_ta.clone(), rpc);
    let provisioning_rpc_server = RpcServer::new(vm_provisioning.as_binder());
    let km_provisioning = KmProvisioningService(provisioning_rpc_server);

    let vm_remotely_provisioned_component =
        VmRemotelyProvisionedComponent::new_binder(shared_ta.clone());
    let remotely_provisioned_component_rpc_server =
        RpcServer::new(vm_remotely_provisioned_component.as_binder());
    let km_remotely_provisioned_component =
        KmRemotelyProvisionedComponentService(remotely_provisioned_component_rpc_server);

    let vm_secureclock = VmSecureClock::new_binder(shared_ta);
    let secureclock_rpc_server = RpcServer::new(vm_secureclock.as_binder());
    let km_secureclock = KmSecureClockService(secureclock_rpc_server);

    let mut dispatcher = KmServiceDispatcher::<PORT_COUNT>::new()
        .map_err(|e| km_err!(UnknownError, "could not create multi-service dispatcher: {:?}", e))?;

    register_service_on_port::<KmCommService>(
        &mut dispatcher,
        COMMSERVICE_PORT,
        Rc::new(km_comm_service),
    )?;
    register_service_on_port::<KmDeviceService>(
        &mut dispatcher,
        KEYMINT_DEVICE_PORT,
        Rc::new(km_device),
    )?;
    register_service_on_port::<KmProvisioningService>(
        &mut dispatcher,
        PROVISIONING_PORT,
        Rc::new(km_provisioning),
    )?;
    register_service_on_port::<KmRemotelyProvisionedComponentService>(
        &mut dispatcher,
        REMOTELY_PROVISIONED_COMPONENT_PORT,
        Rc::new(km_remotely_provisioned_component),
    )?;
    register_service_on_port::<KmSecureClockService>(
        &mut dispatcher,
        SECURECLOCK_PORT,
        Rc::new(km_secureclock),
    )?;

    Manager::<_, _, PORT_COUNT, MAX_CONNECTION_COUNT>::new_with_dispatcher(dispatcher, [])
        .map_err(|e| km_err!(UnknownError, "could not create service manager: {:?}", e))?
        .run_event_loop()
        .map_err(|e| km_err!(UnknownError, "service manager received error: {:?}", e))
}
