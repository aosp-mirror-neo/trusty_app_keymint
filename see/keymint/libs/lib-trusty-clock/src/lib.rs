// Copyright 2025, The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Provides a monotonic clock implementation for Trusty.

use log::error;

/// Milliseconds since an arbitrary epoch.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MillisecondsSinceEpoch(i64);

impl From<i64> for MillisecondsSinceEpoch {
    fn from(value: i64) -> Self {
        Self(value)
    }
}

impl From<MillisecondsSinceEpoch> for i64 {
    fn from(value: MillisecondsSinceEpoch) -> Self {
        value.0
    }
}

/// Returns the current time from the Trusty kernel.
pub fn now() -> MillisecondsSinceEpoch {
    let mut secure_time_ns = 0;
    // Safety: external syscall gets valid raw pointer to a `u64`.
    let rc = unsafe { trusty_sys::gettime(0, 0, &mut secure_time_ns) };
    if rc < 0 {
        // Couldn't get time; original behavior is to return here `u64::MAX` scaled to ms and
        // log an error
        error!("Error calling trusty_gettime: {rc:#x}");
        ((u64::MAX / 1_000_000) as i64).into()
    } else {
        ((secure_time_ns / 1_000_000) as i64).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test::{expect, expect_ne};
    test::init!();

    #[test]
    fn get_milliseconds_since_boot_test() {
        let time1 = now();
        let time2 = now();
        // Because we cannot sleep between calls and granularity is in milliseconds,
        // time1 and 2 might be the same
        expect!(time1 <= time2, "Time should not decrement.");
        expect!(time1 > MillisecondsSinceEpoch(0), "time1 should be greater than 0");
        let time_max: MillisecondsSinceEpoch = ((u64::MAX / 1_000_000) as i64).into();
        expect_ne!(time1, time_max, "time1 shouldn't indicate an error");
        expect_ne!(time2, time_max, "time2 shouldn't indicate an error");
    }
}
