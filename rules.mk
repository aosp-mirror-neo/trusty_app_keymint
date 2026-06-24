# Copyright (C) 2022 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

LOCAL_DIR := $(GET_LOCAL_DIR)

MODULE := $(LOCAL_DIR)

MANIFEST := $(LOCAL_DIR)/manifest.json

MODULE_SRCS += \
	$(LOCAL_DIR)/lib.rs \

MODULE_RUST_EDITION := 2021
MODULE_CRATE_NAME := keymint

MODULE_LIBRARY_DEPS += \
	trusty/user/app/keymint/see/keymint/libs/lib-trusty-clock \
	trusty/user/base/interface/keybox \
	trusty/user/base/lib/hwbcc/rust \
	trusty/user/base/lib/hwkey/rust \
	trusty/user/base/lib/hwwsk/rust \
	trusty/user/base/lib/keymint-rust/boringssl \
	trusty/user/base/lib/keymint-rust/common \
	trusty/user/base/lib/keymint-rust/ta \
	$(call FIND_CRATE,log) \
	$(call FIND_CRATE,protobuf) \
	trusty/user/base/lib/storage/rust \
	trusty/user/base/lib/tipc/rust \
	trusty/user/base/lib/system_state/rust \
	trusty/user/base/lib/trusty-log \
	trusty/user/base/lib/trusty-std \

ifdef TRUSTY_KM_RUST_ACCESS_POLICY
    MODULE_LIBRARY_DEPS+= $(TRUSTY_KM_RUST_ACCESS_POLICY)
else
    MODULE_LIBRARY_DEPS+= trusty/user/app/keymint/generic_access_policy
endif

MODULE_RUSTFLAGS += \
	--cfg 'feature="soft_attestation_fallback"' \
	--cfg 'feature="auto_second_imei"' \

ifeq (true,$(call TOBOOL,$(KEYMINT_PROVISIONING_VIA_HAL)))
MODULE_RUSTFLAGS += \
	--cfg 'feature="vm_provisioning_via_hal"'
endif

MODULE_RUST_TESTS := true

# The port tests are built and installed regardless of whether the KeyMint Rust TA
# is enabled, so set a config value to allow tests that involve the TA to be skipped.
ifeq (rust,$(TRUSTY_KEYMINT_IMPL))
     MODULE_RUSTFLAGS += --cfg 'kmr_enabled'
endif

ifeq (true,$(call TOBOOL,$(KEYMINT_WITH_TRUSTED_HAL)))
MODULE_RUSTFLAGS += \
	--cfg 'feature="security_vm_km_w_trusted_hal"'

ifeq (true,$(call TOBOOL,$(WITH_IN_MEMORY_STORAGE_MOCK)))
MODULE_RUSTFLAGS += \
	--cfg 'feature="use_in_memory_storage_mock"'

MODULE_LIBRARY_DEPS += \
	trusty/user/base/lib/secure-storage-mock-rust
endif

MODULE_LIBRARY_DEPS += \
	frameworks/native/libs/binder/trusty/rust/rpcbinder \
	hardware/interfaces/security/keymint/aidl \
	hardware/interfaces/security/rkp/aidl \
	hardware/interfaces/security/see/devicestate/aidl \
	hardware/interfaces/security/secureclock/aidl \
	system/keymint/hal/conversions \
	trusty/kernel/lib/shared/android_firmware \
	trusty/user/app/keymint/see/keymint/libs/lib-hwcrypto-thal \
	trusty/user/base/interface/commservice/aidl \
	trusty/user/base/interface/dice/aidl \
	trusty/user/base/interface/provisioning/aidl \
	trusty/user/base/lib/secure-storage-aidl-wrapper-rust \
	trusty/user/base/lib/service_manager/client \
	trusty/user/base/lib/vmm_obj/rust \
	$(call FIND_CRATE,ciborium) \
	$(call FIND_CRATE,fragile) \
	$(call FIND_CRATE,hex) \
	$(call FIND_CRATE,once_cell) \
	$(call FIND_CRATE,serde) \
	$(call FIND_CRATE,thiserror) \
	$(call FIND_CRATE,zerocopy) \

endif

ifeq (true,$(call TOBOOL,$(KEYMINT_DESKTOP_TRUSTY)))
MODULE_RUSTFLAGS += \
	--cfg 'feature="desktop_trusty"'

MODULE_LIBRARY_DEPS += \
	frameworks/native/libs/binder/trusty/rust/rpcbinder \
	trusty/user/desktop/lib/keymint_ta
endif

ifeq (true,$(call TOBOOL,$(SECURE_STORAGE_USE_TDP)))
     MODULE_RUSTFLAGS += --cfg 'feature="ss_use_tdp"'
endif

ifdef TRUSTY_KM_WRAPPING_KEY_SIZE
ifeq (32, $(TRUSTY_KM_WRAPPING_KEY_SIZE))
    # The Rust implementation allows the size of the root KEK to be changed
    # from 16 to 32 by enabling the root_kek_size_32 feature.  This could
    # be done here with:
    #
    #   MODULE_RUSTFLAGS += --cfg 'feature="root_kek_size_32"'
    #
    # However, to ensure that this change doesn't get enabled by accident,
    # instead:
    $(warning Setting TRUSTY_KM_WRAPPING_KEY_SIZE=32 currently has no effect - change rules.mk to support)
else ifneq (16, $(TRUSTY_KM_WRAPPING_KEY_SIZE))
    $(error Unsupported value $(TRUSTY_KM_WRAPPING_KEY_SIZE) for TRUSTY_KM_WRAPPING_KEY_SIZE)
endif
endif

MODULE_BINDGEN_ALLOW_TYPES := \
	keybox.* \

MODULE_BINDGEN_ALLOW_FUNCTIONS := \
	trusty_rng_.* \

MODULE_BINDGEN_ALLOW_VARS := \
	KEYBOX.* \

MODULE_BINDGEN_SRC_HEADER := $(LOCAL_DIR)/bindings.h

MODULE_RUST_USE_CLIPPY := true

include make/library.mk
