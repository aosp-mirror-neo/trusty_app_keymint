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

//! Provides the `ISecureClock` binder implementation for the KeyMint TA.

use alloc::rc::Rc;
use android_hardware_security_secureclock::aidl::android::hardware::security::secureclock::ISecureClock::{
    BnSecureClock, ISecureClock
};
use android_hardware_security_secureclock::aidl::android::hardware::security::secureclock::{Timestamp, TimeStampToken};
use android_hardware_security_secureclock::binder;
use core::cell::RefCell;
use fragile::Fragile;
use kmr_ta::KeyMintTa;

/// Implementation of the `ISecureClock` binder for KeyMint.
pub(super) struct VmSecureClock {
    km_ta: Fragile<Rc<RefCell<KeyMintTa>>>,
}

impl binder::Interface for VmSecureClock {}

impl VmSecureClock {
    /// Creates a new `ISecureClock` binder service.
    pub(super) fn new_binder(
        km_ta: Fragile<Rc<RefCell<KeyMintTa>>>,
    ) -> binder::Strong<dyn ISecureClock> {
        let service = Self { km_ta };
        BnSecureClock::new_binder(service, binder::BinderFeatures::default())
    }
}

impl ISecureClock for VmSecureClock {
    fn generateTimeStamp(&self, challenge: i64) -> binder::Result<TimeStampToken::TimeStampToken> {
        let ta = self
            .km_ta
            .get()
            .try_borrow()
            .expect("KeyMintTa TA is already borrowed; re-entrant call detected!");
        let response = ta.generate_timestamp(challenge).map_err(|e| {
            binder::Status::new_exception_str(
                binder::ExceptionCode::TRANSACTION_FAILED,
                Some(format!("failed to generate timestamp: {e:?}")),
            )
        })?;

        Ok(TimeStampToken::TimeStampToken {
            challenge: response.challenge,
            timestamp: Timestamp::Timestamp { milliSeconds: response.timestamp.milliseconds },
            mac: response.mac,
        })
    }
}
