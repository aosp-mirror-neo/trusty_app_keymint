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

//! This module groups the ICommService binder, exposed within the KeyMint VM,
//! which serves as the communication channel between the KeyMint VM and the
//! host.

use alloc::{rc::Rc, vec::Vec};
use android_trusty_commservice::aidl::android::trusty::commservice::ICommService::{
    BnCommService, ICommService,
};
use android_trusty_commservice::binder;
use core::ffi::CStr;
use log::info;
use rpcbinder::RpcServer;
use tipc::{Deserialize, Handle, Manager, PortCfg, TipcError, service_dispatcher, wrap_service};
use trusty_std::alloc::TryAllocFrom;

const KEYMINT_COMMSERVICE_PORT: &str = "com.android.trusty.keymint.commservice";
const KEYMINT_PORT: &CStr = c"com.android.trusty.keymint";

/// Constants to indicate whether or not to include/expect more messages when splitting and then
/// assembling the large responses sent from the TA to the HAL.
const NEXT_MESSAGE_SIGNAL_TRUE: u8 = 0b00000001u8;

const MAX_MSG_SIZE: usize = 4096;

struct Response(Vec<u8>);

impl Deserialize for Response {
    type Error = TipcError;

    const MAX_SERIALIZED_SIZE: usize = MAX_MSG_SIZE;

    fn deserialize(bytes: &[u8], _handles: &mut [Option<Handle>]) -> Result<Self, TipcError> {
        Ok(Response(Vec::try_alloc_from(bytes)?))
    }
}

/// KeyMint ICommService binder.
pub struct KeymintTrustyComm;

impl binder::Interface for KeymintTrustyComm {}

impl KeymintTrustyComm {
    /// Creates a new KeymintTrustyComm binder.
    pub fn new_binder() -> binder::Strong<dyn ICommService> {
        let keymint_comm = KeymintTrustyComm;
        BnCommService::new_binder(keymint_comm, binder::BinderFeatures::default())
    }
}

impl ICommService for KeymintTrustyComm {
    #[allow(dependency_on_unit_never_type_fallback)]
    fn execute_transact(&self, req_data: &[u8]) -> binder::Result<Vec<u8>> {
        let handle = tipc::Handle::connect(KEYMINT_PORT).map_err(|e| {
            binder::Status::new_exception_str(
                binder::ExceptionCode::TRANSACTION_FAILED,
                Some(format!("failed to connect to Trusty port: {KEYMINT_PORT:?}. {e:?}")),
            )
        })?;
        handle.send(&req_data).map_err(|e| {
            binder::Status::new_exception_str(
                binder::ExceptionCode::TRANSACTION_FAILED,
                Some(format!("failed to send the request via tipc channel:{e:?}")),
            )
        })?;
        let mut expect_more_msgs = true;
        let mut full_rsp = Vec::new();
        let mut recv_buf = [0u8; MAX_MSG_SIZE];
        while expect_more_msgs {
            recv_buf.fill(0);
            let received: Response = handle.recv(&mut recv_buf).map_err(|e| {
                binder::Status::new_exception_str(
                    binder::ExceptionCode::TRANSACTION_FAILED,
                    Some(format!("failed to receive the response via tipc channel: {e:?}")),
                )
            })?;
            let current_rsp_content;
            (expect_more_msgs, current_rsp_content) = extract_rsp(&received.0)?;
            full_rsp.try_reserve(current_rsp_content.len()).map_err(|_| {
                binder::Status::new_exception_str(
                    binder::ExceptionCode::TRANSACTION_FAILED,
                    Some(format!("failed to reserve memory for the response")),
                )
            })?;
            full_rsp.extend_from_slice(current_rsp_content);
        }
        Ok(full_rsp)
    }

    fn echo(&self, _payload: &[u8]) -> binder::Result<Vec<u8>> {
        info!("echo method not implemented for KeymintTrustyComm");
        Err(binder::Status::new_exception_str(
            binder::ExceptionCode::UNSUPPORTED_OPERATION,
            Some("echo method not implemented"),
        ))
    }
}

wrap_service!(CommService(RpcServer: UnbufferedService));

service_dispatcher! {
    enum KmCommServices {
        CommService,
    }
}

const PORT_COUNT: usize = 1;
const MAX_CONNECTION_COUNT: usize = 2;

pub fn main_loop() -> Result<(), TipcError> {
    info!("Hello from KeyMint CommService TA!");
    let service = KeymintTrustyComm::new_binder();
    let direct_rpc_server = RpcServer::new(service.as_binder());
    let direct = CommService(direct_rpc_server);

    let cfg = PortCfg::new(KEYMINT_COMMSERVICE_PORT)
        .expect("failed to create port config")
        .allow_ta_connect()
        .allow_ns_connect();

    let mut dispatcher = KmCommServices::<1>::new().expect("dispatcher creation failed");
    dispatcher
        .add_service(Rc::new(direct), cfg)
        .expect("failed to add direct KeymintCommService to dispatcher");
    Manager::<_, _, PORT_COUNT, MAX_CONNECTION_COUNT>::new_with_dispatcher(dispatcher, [])
        .expect("Manager could not be created")
        .run_event_loop()
}

/// A helper method to be used in the [`execute`] method above, in order to handle
/// responses received from the TA, especially those which are larger than the capacity of the
/// channel between the HAL and the TA.
/// This inspects the message, checks the first byte to see if the response arrives in multiple
/// messages. A boolean indicating whether or not to wait for the next message and the
/// response content (with the first byte stripped off) are returned to
/// the HAL service . Implementation of this method must be in sync with its counterpart
/// in the `kmr-ta` crate.
///
/// TODO(b/376340041): Remove duplication of this method in host.
fn extract_rsp(rsp: &[u8]) -> binder::Result<(bool, &[u8])> {
    if rsp.len() < 2 {
        return Err(binder::Status::new_exception_str(
            binder::ExceptionCode::ILLEGAL_ARGUMENT,
            Some("message is too small to extract the response data".to_string()),
        ));
    }
    Ok((rsp[0] == NEXT_MESSAGE_SIGNAL_TRUE, &rsp[1..]))
}
