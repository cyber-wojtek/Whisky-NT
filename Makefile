obj-m += whisky_ntmm.o
whisky_ntmm-objs := whisky_ntmm_core.o whisky_seh.o whisky_seh_callback.o whisky_pool_frontend.o whisky_guard_dispatch.o whisky_xstate_test.o whisky_nofault.o whisky_x86_decoder.o whisky_gs_window.o

BUGCHECK_PANIC ?= 1
WHISKY_SEH_GS_PREFIX ?= 0x65

KDIR ?= /lib/modules/$(shell uname -r)/build

.PHONY: pci-bridge-semantic-test

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

.PHONY: working-set-contract-test
working-set-contract-test:
	python3 -B scripts/test_working_set_contract.py $(if $(WORKING_SET_KERNEL),"$(WORKING_SET_KERNEL)") --cc "$(CC)"

.PHONY: quota-contract-test
quota-contract-test:
	python3 -B scripts/test_quota_contract.py $(if $(QUOTA_KERNEL),"$(QUOTA_KERNEL)") --cc "$(CC)"

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean

.PHONY: all clean probe-test nt-dispatch-test kuser-alias-test pe-loader-test provider-graph-test module-import-semantic-test secure-kernel-semantic-test driver-graph-test pci-handoff-test pci-config-semantic-test avl-semantic-test dispatcher-semantic-test dispatcher-graph-test mdl-semantic-test irp-semantic-test irp-completion-semantic-test pool-semantic-test pool-priority-policy-test registry-semantic-test rtl-string-semantic-test etw-semantic-test activity-trace-semantic-test io-create-arc-name-semantic-test pnp-semantic-test pnp-target-relation-test seh-semantic-test rtl-bitmap-semantic-test timer2-semantic-test guarded-mutex-semantic-test driver-object-extension-semantic-test remove-lock-semantic-test slist-semantic-test interlocked-list-semantic-test feature-buffer-test feature-configuration-semantic-test xstate-extended-feature-semantic-test directory-object-semantic-test ex-work-item-semantic-test error-log-allocation-semantic-test efi-environment-semantic-test

probe-test:
	$(CC) -O2 -Wall -Wextra -I. probe_test.c -o probe_test

nt-dispatch-test:
	$(CC) -O2 -Wall -Wextra -pthread -I. nt_dispatch_test.c -o nt_dispatch_test

kuser-alias-test:
	$(CC) -O2 -Wall -Wextra -I. kuser_alias_test.c -o kuser_alias_test

pe-loader-test:
	$(CC) -O2 -Wall -Wextra -I. pe_loader_test.c -o pe_loader_test

efi-environment-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fno-builtin -c efi_environment_semantic_test.c -o efi-available.obj
	llvm-lib /def:ntoskrnl_efi_environment_test.def /machine:x64 /out:efi_environment_semantic_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no efi-available.obj efi_environment_semantic_test.lib /out:efi-available.sys
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fno-builtin -DWHISKY_EFI_TEST_UNAVAILABLE -c efi_environment_semantic_test.c -o efi-unavailable.obj
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no efi-unavailable.obj efi_environment_semantic_test.lib /out:efi-unavailable.sys

.PHONY: io-completion-semantic-test
io-completion-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c io_completion_semantic_test.c -o io_completion_semantic_test.obj
	llvm-lib /def:ntoskrnl_io_completion_test.def /machine:x64 /out:ntoskrnl_io_completion_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no io_completion_semantic_test.obj ntoskrnl_io_completion_test.lib /out:io_completion_semantic_test.sys

.PHONY: wnf-query-semantic-test
wnf-query-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c wnf_query_semantic_test.c -o wnf_query_semantic_test.obj
	llvm-lib /def:ntoskrnl_wnf_query_test.def /machine:x64 /out:ntoskrnl_wnf_query_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no wnf_query_semantic_test.obj ntoskrnl_wnf_query_test.lib /out:wnf_query_semantic_test.sys

.PHONY: wnf-registered-semantic-test
wnf-registered-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -DWHISKY_WNF_REGISTERED -c wnf_query_semantic_test.c -o wnf_registered_semantic_test.obj
	llvm-lib /def:ntoskrnl_wnf_query_test.def /machine:x64 /out:ntoskrnl_wnf_query_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no wnf_registered_semantic_test.obj ntoskrnl_wnf_query_test.lib /out:wnf_registered_semantic_test.sys

.PHONY: alpc-section-semantic-test
alpc-section-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c alpc_section_semantic_test.c -o alpc_section_semantic_test.obj
	llvm-lib /def:ntoskrnl_alpc_section_test.def /machine:x64 /out:ntoskrnl_alpc_section_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no alpc_section_semantic_test.obj ntoskrnl_alpc_section_test.lib /out:alpc_section_semantic_test.sys

.PHONY: alpc-connection-semantic-test
alpc-connection-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c alpc_connection_semantic_test.c -o alpc_connection_semantic_test.obj
	llvm-lib /def:ntoskrnl_alpc_connection_test.def /machine:x64 /out:ntoskrnl_alpc_connection_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no alpc_connection_semantic_test.obj ntoskrnl_alpc_connection_test.lib /out:alpc_connection_semantic_test.sys

.PHONY: registry-snapshot-semantic-test
registry-snapshot-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c registry_snapshot_semantic_test.c -o registry_snapshot_semantic_test.obj
	llvm-lib /def:ntoskrnl_registry_snapshot_test.def /machine:x64 /out:ntoskrnl_registry_snapshot_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no registry_snapshot_semantic_test.obj ntoskrnl_registry_snapshot_test.lib /out:registry_snapshot_semantic_test.sys

.PHONY: token-query-semantic-test
token-query-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c token_query_semantic_test.c -o token_query_semantic_test.obj
	llvm-lib /def:ntoskrnl_token_query_test.def /machine:x64 /out:ntoskrnl_token_query_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no token_query_semantic_test.obj ntoskrnl_token_query_test.lib /out:token_query_semantic_test.sys

.PHONY: token-identity-semantic-test
token-identity-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c token_identity_semantic_test.c -o token_identity_semantic_test.obj
	llvm-lib /def:ntoskrnl_token_identity_test.def /machine:x64 /out:ntoskrnl_token_identity_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no token_identity_semantic_test.obj ntoskrnl_token_identity_test.lib /out:token_identity_semantic_test.sys

.PHONY: unicode-bounds-semantic-test
unicode-bounds-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c unicode_bounds_semantic_test.c -o unicode_bounds_semantic_test.obj
	llvm-lib /def:ntoskrnl_unicode_bounds_test.def /machine:x64 /out:ntoskrnl_unicode_bounds_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no unicode_bounds_semantic_test.obj ntoskrnl_unicode_bounds_test.lib /out:unicode_bounds_semantic_test.sys

.PHONY: storage-executive-semantic-test
storage-executive-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c storage_executive_semantic_test.c -o storage_executive_semantic_test.obj
	llvm-lib /def:ntoskrnl_storage_executive_test.def /machine:x64 /out:ntoskrnl_storage_executive_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no storage_executive_semantic_test.obj ntoskrnl_storage_executive_test.lib /out:storage_executive_semantic_test.sys

.PHONY: storage-irp-semantic-test
storage-irp-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c storage_irp_semantic_test.c -o storage_irp_semantic_test.obj
	llvm-lib /def:ntoskrnl_storage_irp_test.def /machine:x64 /out:ntoskrnl_storage_irp_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no storage_irp_semantic_test.obj ntoskrnl_storage_irp_test.lib /out:storage_irp_semantic_test.sys

.PHONY: rtl-contract-semantic-test
rtl-contract-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch $(RTL_CONTRACT_CFLAGS) -c rtl_contract_semantic_test.c -o rtl_contract_semantic_test.obj
	llvm-lib /def:ntoskrnl_rtl_contract_test.def /machine:x64 /out:ntoskrnl_rtl_contract_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no rtl_contract_semantic_test.obj ntoskrnl_rtl_contract_test.lib /out:rtl_contract_semantic_test.sys

.PHONY: storage-packet-semantic-test
storage-packet-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c storage_packet_semantic_test.c -o storage_packet_semantic_test.obj
	llvm-lib /def:ntoskrnl_storage_packet_test.def /machine:x64 /out:ntoskrnl_storage_packet_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no storage_packet_semantic_test.obj ntoskrnl_storage_packet_test.lib /out:storage_packet_semantic_test.sys

.PHONY: storage-configuration-semantic-test
storage-configuration-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c storage_configuration_semantic_test.c -o storage_configuration_semantic_test.obj
	llvm-lib /def:ntoskrnl_storage_configuration_test.def /machine:x64 /out:ntoskrnl_storage_configuration_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no storage_configuration_semantic_test.obj ntoskrnl_storage_configuration_test.lib /out:storage_configuration_semantic_test.sys

.PHONY: storage-layout-semantic-test
storage-layout-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c storage_layout_semantic_test.c -o storage_layout_semantic_test.obj
	llvm-lib /def:ntoskrnl_storage_layout_test.def /machine:x64 /out:ntoskrnl_storage_layout_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no storage_layout_semantic_test.obj ntoskrnl_storage_layout_test.lib /out:storage_layout_semantic_test.sys

.PHONY: storage-lifecycle-semantic-test
storage-lifecycle-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c storage_lifecycle_semantic_test.c -o storage_lifecycle_semantic_test.obj
	llvm-lib /def:ntoskrnl_storage_lifecycle_test.def /machine:x64 /out:ntoskrnl_storage_lifecycle_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no storage_lifecycle_semantic_test.obj ntoskrnl_storage_lifecycle_test.lib /out:storage_lifecycle_semantic_test.sys

.PHONY: process-attach-semantic-test
process-attach-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c process_attach_semantic_test.c -o process_attach_semantic_test.obj
	llvm-lib /def:ntoskrnl_process_attach_test.def /machine:x64 /out:ntoskrnl_process_attach_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no process_attach_semantic_test.obj ntoskrnl_process_attach_test.lib /out:process_attach_semantic_test.sys

.PHONY: gs-standalone-semantic-test
gs-standalone-semantic-test:
	clang -target x86_64-pc-windows-msvc -c gs_standalone_semantic_test.S -o gs_standalone_semantic_test.obj
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 gs_standalone_semantic_test.obj /out:gs_standalone_semantic_test.sys
	clang -target x86_64-pc-windows-msvc -DWHISKY_TEST_UNDISCOVERED_GS -c gs_standalone_semantic_test.S -o gs_undiscovered_semantic_test.obj
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 gs_undiscovered_semantic_test.obj /out:gs_undiscovered_semantic_test.sys
	clang -target x86_64-pc-windows-msvc -DWHISKY_TEST_UNIMPLEMENTED_IMPORT -c gs_standalone_semantic_test.S -o gs_unimplemented_import_test.obj
	llvm-lib /def:ntoskrnl_incomplete_import_test.def /machine:x64 /out:ntoskrnl_incomplete_import_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 gs_unimplemented_import_test.obj ntoskrnl_incomplete_import_test.lib /out:gs_unimplemented_import_test.sys

provider-graph-test:
	$(CC) -O2 -Wall -Wextra -I. provider_graph_test.c -o provider_graph_test

# Keep the provider's import identity and GuardCF metadata identical in
# both builds. The second fixture needs Windows-style entries without ENDBR.
define link_import_provider
	lld-link /dll /noentry /subsystem:native /nodefaultlib /machine:x64 /guard:cf /export:ProviderSelect,@20 /export:KeGetCurrentIrql,@7 /export:ProviderOrdinal,@19,noname /implib:$(1)module_import_provider_test.lib /out:$(1)module_import_provider_test.dll $(1)module_import_provider_test.obj module_import_cfg.obj
endef

module-import-semantic-test:
	clang -target x86_64-pc-windows-msvc -c pdc_power_cfg_fixture.S -o module_import_cfg.obj
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -Xclang -cfguard -c module_import_provider_test.c -o module_import_provider_test.obj
	$(call link_import_provider,)
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -Xclang -cfguard -c module_import_semantic_test.c -o module_import_semantic_test.obj
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /guard:cf module_import_cfg.obj module_import_semantic_test.obj module_import_provider_test.lib /out:module_import_semantic_test.sys

.PHONY: module-import-ibt-test
module-import-ibt-test: module-import-semantic-test provider-graph-test
	mkdir -p no-endbr
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -Xclang -cfguard -c module_import_provider_test.c -o no-endbr/module_import_provider_test.obj
	$(call link_import_provider,no-endbr/)

.PHONY: security-acl-test security-acl-semantic-test
.PHONY: object-security-semantic-test
object-security-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c object_security_semantic_test.c -o object_security_semantic_test.obj
	llvm-lib /def:ntoskrnl_object_security_test.def /machine:x64 /out:ntoskrnl_object_security_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 object_security_semantic_test.obj ntoskrnl_object_security_test.lib /out:object_security_semantic_test.sys

security-acl-test:
	$(CC) -O2 -Wall -Wextra -Werror security_acl_semantic_test.c -o /tmp/whisky-security-acl-test
	/tmp/whisky-security-acl-test

security-acl-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-builtin -fno-stack-protector -fcf-protection=branch -c security_acl_semantic_test.c -o security_acl_semantic_test.obj
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 security_acl_semantic_test.obj /out:security_acl_semantic_test.sys

secure-kernel-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c secure_kernel_state_semantic_test.c -o secure_kernel_state_semantic_test.obj
	llvm-lib /def:ntoskrnl_secure_kernel_test.def /machine:x64 /out:ntoskrnl_secure_kernel_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no secure_kernel_state_semantic_test.obj ntoskrnl_secure_kernel_test.lib /out:secure_kernel_state_semantic_test.sys

driver-graph-test:
	$(CC) -O2 -Wall -Wextra -I. driver_graph_test.c -o driver_graph_test

.PHONY: wmi-semantic-test
wmi-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c wmi_semantic_test.c -o wmi_semantic_test.obj
	llvm-lib /def:ntoskrnl_wmi_test.def /machine:x64 /out:ntoskrnl_wmi_test.lib
	llvm-lib /def:wmilib_test.def /machine:x64 /out:wmilib_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 wmi_semantic_test.obj ntoskrnl_wmi_test.lib wmilib_test.lib /out:wmi_semantic_test.sys

feature-buffer-test:
	$(CC) -O2 -Wall -Wextra -Werror -I. feature_buffer_test.c -o feature_buffer_test
	./feature_buffer_test

feature-configuration-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c feature_configuration_semantic_test.c -o feature_configuration_semantic_test.obj
	llvm-lib /def:ntoskrnl_feature_configuration_test.def /machine:x64 /out:ntoskrnl_feature_configuration_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 feature_configuration_semantic_test.obj ntoskrnl_feature_configuration_test.lib /out:feature_configuration_semantic_test.sys

xstate-extended-feature-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c xstate_extended_feature_semantic_test.c -o xstate_extended_feature_semantic_test.obj
	llvm-lib /def:ntoskrnl_xstate_extended_feature_test.def /machine:x64 /out:ntoskrnl_xstate_extended_feature_test.lib
	clang -target x86_64-pc-windows-msvc -c xstate_extended_save_fixture.S -o xstate_extended_save_fixture.obj
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no xstate_extended_feature_semantic_test.obj xstate_extended_save_fixture.obj ntoskrnl_xstate_extended_feature_test.lib /out:xstate_extended_feature_semantic_test.sys

pci-handoff-test:
	$(CC) -O2 -Wall -Wextra -I. pci_handoff_test.c -o pci_handoff_test

pci-bridge-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c pci_bridge_semantic_test.c -o pci_bridge_semantic_test.obj
	llvm-lib /def:ntoskrnl_pci_bridge_test.def /machine:x64 /out:ntoskrnl_pci_bridge_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 pci_bridge_semantic_test.obj ntoskrnl_pci_bridge_test.lib /out:pci_bridge_semantic_test.sys

root-device-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c root_device_semantic_test.c -o root_device_semantic_test.obj
	llvm-lib /def:ntoskrnl_root_device_test.def /machine:x64 /out:ntoskrnl_root_device_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 root_device_semantic_test.obj ntoskrnl_root_device_test.lib /out:root_device_semantic_test.sys

poset-power-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c poset_power_semantic_test.c -o poset_power_semantic_test.obj
	llvm-lib /def:ntoskrnl_poset_power_test.def /machine:x64 /out:ntoskrnl_poset_power_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no poset_power_semantic_test.obj ntoskrnl_poset_power_test.lib /out:poset_power_semantic_test.sys

pci-config-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c pci_config_semantic_test.c -o pci_config_semantic_test.obj
	llvm-lib /def:ntoskrnl_pci_config_test.def /machine:x64 /out:ntoskrnl_pci_config_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no pci_config_semantic_test.obj ntoskrnl_pci_config_test.lib /out:pci_config_semantic_test.sys

ipi-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c ipi_semantic_test.c -o ipi_semantic_test.obj
	llvm-lib /def:ntoskrnl_ipi_test.def /machine:x64 /out:ntoskrnl_ipi_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 ipi_semantic_test.obj ntoskrnl_ipi_test.lib /out:ipi_semantic_test.sys

precise-time-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c precise_time_semantic_test.c -o precise_time_semantic_test.obj
	llvm-lib /def:ntoskrnl_precise_time_test.def /machine:x64 /out:ntoskrnl_precise_time_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 precise_time_semantic_test.obj ntoskrnl_precise_time_test.lib /out:precise_time_semantic_test.sys

.PHONY: coalescable-timer-semantic-test
coalescable-timer-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c coalescable_timer_semantic_test.c -o coalescable_timer_semantic_test.obj
	llvm-lib /def:ntoskrnl_coalescable_timer_test.def /machine:x64 /out:ntoskrnl_coalescable_timer_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 coalescable_timer_semantic_test.obj ntoskrnl_coalescable_timer_test.lib /out:coalescable_timer_semantic_test.sys

.PHONY: power-setting-semantic-test
power-setting-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c power_setting_semantic_test.c -o power_setting_semantic_test.obj
	llvm-lib /def:ntoskrnl_power_setting_test.def /machine:x64 /out:ntoskrnl_power_setting_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 power_setting_semantic_test.obj ntoskrnl_power_setting_test.lib /out:power_setting_semantic_test.sys

.PHONY: sid-conversion-semantic-test
sid-conversion-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c sid_conversion_semantic_test.c -o sid_conversion_semantic_test.obj
	llvm-lib /def:ntoskrnl_sid_conversion_test.def /machine:x64 /out:ntoskrnl_sid_conversion_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 sid_conversion_semantic_test.obj ntoskrnl_sid_conversion_test.lib /out:sid_conversion_semantic_test.sys

.PHONY: alpc-message-attribute-semantic-test
alpc-message-attribute-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c alpc_message_attribute_semantic_test.c -o alpc_message_attribute_semantic_test.obj
	llvm-lib /def:ntoskrnl_alpc_message_attribute_test.def /machine:x64 /out:ntoskrnl_alpc_message_attribute_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no alpc_message_attribute_semantic_test.obj ntoskrnl_alpc_message_attribute_test.lib /out:alpc_message_attribute_semantic_test.sys

process-identity-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c process_identity_semantic_test.c -o process_identity_semantic_test.obj
	llvm-lib /def:ntoskrnl_process_identity_test.def /machine:x64 /out:ntoskrnl_process_identity_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 process_identity_semantic_test.obj ntoskrnl_process_identity_test.lib /out:process_identity_semantic_test.sys

pofx-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c pofx_semantic_test.c -o pofx_semantic_test.obj
	llvm-lib /def:ntoskrnl_pofx_test.def /machine:x64 /out:ntoskrnl_pofx_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 pofx_semantic_test.obj ntoskrnl_pofx_test.lib /out:pofx_semantic_test.sys

resource-codec-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c resource_codec_semantic_test.c -o resource_codec_semantic_test.obj
	llvm-lib /def:ntoskrnl_resource_codec_test.def /machine:x64 /out:ntoskrnl_resource_codec_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 resource_codec_semantic_test.obj ntoskrnl_resource_codec_test.lib /out:resource_codec_semantic_test.sys

registry-delete-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c registry_delete_semantic_test.c -o registry_delete_semantic_test.obj
	llvm-lib /def:ntoskrnl_registry_delete_test.def /machine:x64 /out:ntoskrnl_registry_delete_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 registry_delete_semantic_test.obj ntoskrnl_registry_delete_test.lib /out:registry_delete_semantic_test.sys

dpc-snapshot-test:
	$(CC) -O2 -Wall -Wextra -pthread -I. dpc_snapshot_test.c -o dpc_snapshot_test
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c dpc_snapshot_semantic_test.c -o dpc_snapshot_semantic_test.obj
	llvm-lib /def:ntoskrnl_dpc_snapshot_test.def /machine:x64 /out:ntoskrnl_dpc_snapshot_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 dpc_snapshot_semantic_test.obj ntoskrnl_dpc_snapshot_test.lib /out:dpc_snapshot_semantic_test.sys

pci-root-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c pci_root_semantic_test.c -o pci_root_semantic_test.obj
	llvm-lib /def:ntoskrnl_pci_root_test.def /machine:x64 /out:ntoskrnl_pci_root_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 pci_root_semantic_test.obj ntoskrnl_pci_root_test.lib /out:pci_root_semantic_test.sys
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -DWHISKY_RESOURCE_FILTER_FAIL -c pci_root_semantic_test.c -o pci_root_filter_failure_test.obj
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 pci_root_filter_failure_test.obj ntoskrnl_pci_root_test.lib /out:pci_root_filter_failure_test.sys

pnp-bus-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c pnp_bus_semantic_test.c -o pnp_bus_semantic_test.obj
	llvm-lib /def:ntoskrnl_pnp_bus_test.def /machine:x64 /out:ntoskrnl_pnp_bus_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 pnp_bus_semantic_test.obj ntoskrnl_pnp_bus_test.lib /out:pnp_bus_semantic_test.sys
	for mode in 1 2 3; do clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -DWHISKY_PNP_ID_MODE=$$mode -c pnp_bus_semantic_test.c -o pnp_identity_$$mode.obj && lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 pnp_identity_$$mode.obj ntoskrnl_pnp_bus_test.lib /out:pnp_identity_$$mode.sys || exit 1; done

.PHONY: pnp-eject-semantic-test
pnp-eject-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -DWHISKY_PNP_EJECT_TEST=1 -c pnp_bus_semantic_test.c -o pnp_eject_semantic_test.obj
	llvm-lib /def:ntoskrnl_pnp_bus_test.def /machine:x64 /out:ntoskrnl_pnp_bus_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 pnp_eject_semantic_test.obj ntoskrnl_pnp_bus_test.lib /out:pnp_eject_semantic_test.sys

.PHONY: thread-affinity-semantic-test
thread-affinity-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c thread_affinity_semantic_test.c -o thread_affinity_semantic_test.obj
	llvm-lib /def:ntoskrnl_thread_affinity_test.def /machine:x64 /out:ntoskrnl_thread_affinity_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no thread_affinity_semantic_test.obj ntoskrnl_thread_affinity_test.lib /out:thread_affinity_semantic_test.sys

.PHONY: rtl-pc-to-file-name-semantic-test
rtl-pc-to-file-name-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c rtl_pc_to_file_name_semantic_test.c -o rtl_pc_to_file_name_semantic_test.obj
	llvm-lib /def:ntoskrnl_rtl_pc_to_file_name_test.def /machine:x64 /out:ntoskrnl_rtl_pc_to_file_name_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 rtl_pc_to_file_name_semantic_test.obj ntoskrnl_rtl_pc_to_file_name_test.lib /out:rtl_pc_to_file_name_semantic_test.sys

error-log-allocation-semantic-test:
	llvm-lib /def:ntoskrnl_error_log_test.def /machine:x64 /out:ntoskrnl_error_log_test.lib
	for state in enabled disabled missing extended; do \
	  case $$state in enabled) expected=0 ;; disabled|extended) expected=1 ;; missing) expected=2 ;; esac; \
	  clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -DWHISKY_ERROR_LOG_EXPECTED_STATE=$$expected -c error_log_allocation_semantic_test.c -o error_log_$$state\_semantic_test.obj || exit 1; \
	  lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no error_log_$$state\_semantic_test.obj ntoskrnl_error_log_test.lib /out:error_log_$$state\_semantic_test.sys || exit 1; \
	done

.PHONY: pdc-power-semantic-test
pdc-power-semantic-test:
	clang -target x86_64-pc-windows-msvc -c pdc_power_cfg_fixture.S -o pdc_power_cfg_fixture.obj
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -Xclang -cfguard -c pdc_power_semantic_test.c -o pdc_power_semantic_test.obj
	llvm-lib /def:ntoskrnl_pdc_power_test.def /machine:x64 /out:ntoskrnl_pdc_power_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /guard:cf pdc_power_semantic_test.obj pdc_power_cfg_fixture.obj ntoskrnl_pdc_power_test.lib /out:pdc_power_semantic_test.sys

hal-query-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c hal_query_semantic_test.c -o hal_query_semantic_test.obj
	llvm-lib /def:ntoskrnl_hal_query_test.def /machine:x64 /out:ntoskrnl_hal_query_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 hal_query_semantic_test.obj ntoskrnl_hal_query_test.lib /out:hal_query_semantic_test.sys
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -DWHISKY_POWER_SHORT_OUTPUT_TEST -c hal_query_semantic_test.c -o power_registration_semantic_test.obj
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 power_registration_semantic_test.obj ntoskrnl_hal_query_test.lib /out:power_registration_semantic_test.sys

.PHONY: hal-preinit-semantic-test
hal-preinit-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -DWHISKY_HAL_PREINIT_TEST -c hal_query_semantic_test.c -o hal_preinit_semantic_test.obj
	llvm-lib /def:ntoskrnl_hal_query_test.def /machine:x64 /out:ntoskrnl_hal_preinit_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 hal_preinit_semantic_test.obj ntoskrnl_hal_preinit_test.lib /out:hal_preinit_semantic_test.sys

avl-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -c avl_semantic_test.c -o avl_semantic_test.obj
	llvm-lib /def:ntoskrnl_avl_test.def /machine:x64 /out:ntoskrnl_avl_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 avl_semantic_test.obj ntoskrnl_avl_test.lib /out:avl_semantic_test.sys

dispatcher-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c dispatcher_semantic_test.c -o dispatcher_semantic_test.obj
	llvm-lib /def:ntoskrnl_dispatch_test.def /machine:x64 /out:ntoskrnl_dispatch_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 dispatcher_semantic_test.obj ntoskrnl_dispatch_test.lib /out:dispatcher_semantic_test.sys

dispatcher-graph-test:
	$(CC) -O2 -Wall -Wextra -pthread -I. dispatcher_graph_test.c -o dispatcher_graph_test

mdl-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -c mdl_semantic_test.c -o mdl_semantic_test.obj
	llvm-lib /def:ntoskrnl_mdl_test.def /machine:x64 /out:ntoskrnl_mdl_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 mdl_semantic_test.obj ntoskrnl_mdl_test.lib /out:mdl_semantic_test.sys

irp-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -c irp_semantic_test.c -o irp_semantic_test.obj
	llvm-lib /def:ntoskrnl_irp_test.def /machine:x64 /out:ntoskrnl_irp_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 irp_semantic_test.obj ntoskrnl_irp_test.lib /out:irp_semantic_test.sys

irp-completion-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -c irp_completion_semantic_test.c -o irp_completion_semantic_test.obj
	llvm-lib /def:ntoskrnl_irp_completion_test.def /machine:x64 /out:ntoskrnl_irp_completion_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 irp_completion_semantic_test.obj ntoskrnl_irp_completion_test.lib /out:irp_completion_semantic_test.sys

pool-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -c pool_semantic_test.c -o pool_semantic_test.obj
	llvm-lib /def:ntoskrnl_pool_test.def /machine:x64 /out:ntoskrnl_pool_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 pool_semantic_test.obj ntoskrnl_pool_test.lib /out:pool_semantic_test.sys

pool-priority-policy-test:
	$(CC) -O2 -Wall -Wextra -Werror -I. pool_priority_policy_test.c -o pool_priority_policy_test
	./pool_priority_policy_test

registry-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -c registry_semantic_test.c -o registry_semantic_test.obj
	llvm-lib /def:ntoskrnl_registry_test.def /machine:x64 /out:ntoskrnl_registry_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 registry_semantic_test.obj ntoskrnl_registry_test.lib /out:registry_semantic_test.sys

.PHONY: driver-registry-key-semantic-test
driver-registry-key-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c driver_registry_key_semantic_test.c -o driver_registry_key_semantic_test.obj
	llvm-lib /def:ntoskrnl_driver_registry_key_test.def /machine:x64 /out:ntoskrnl_driver_registry_key_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 driver_registry_key_semantic_test.obj ntoskrnl_driver_registry_key_test.lib /out:driver_registry_key_semantic_test.sys

.PHONY: shutdown-notification-semantic-test
shutdown-notification-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c shutdown_notification_semantic_test.c -o shutdown_notification_semantic_test.obj
	llvm-lib /def:ntoskrnl_shutdown_notification_test.def /machine:x64 /out:ntoskrnl_shutdown_notification_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 shutdown_notification_semantic_test.obj ntoskrnl_shutdown_notification_test.lib /out:shutdown_notification_semantic_test.sys

.PHONY: dma-interface-semantic-test
dma-interface-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c dma_interface_semantic_test.c -o dma_interface_semantic_test.obj
	llvm-lib /def:ntoskrnl_dma_interface_test.def /machine:x64 /out:ntoskrnl_dma_interface_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 dma_interface_semantic_test.obj ntoskrnl_dma_interface_test.lib /out:dma_interface_semantic_test.sys

rtl-string-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c rtl_string_semantic_test.c -o rtl_string_semantic_test.obj
	llvm-lib /def:ntoskrnl_registry_test.def /machine:x64 /out:ntoskrnl_registry_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 rtl_string_semantic_test.obj ntoskrnl_registry_test.lib /out:rtl_string_semantic_test.sys

.PHONY: etw-capture-host-test
etw-capture-host-test:
	$(CC) -std=c11 -Wall -Wextra -Werror $(CFLAGS) etw_capture_host_test.c -o etw_capture_host_test
	./etw_capture_host_test

etw-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -c etw_semantic_test.c -o etw_semantic_test.obj
	llvm-lib /def:ntoskrnl_etw_test.def /machine:x64 /out:ntoskrnl_etw_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 etw_semantic_test.obj ntoskrnl_etw_test.lib /out:etw_semantic_test.sys

.PHONY: etw-observer-semantic-test
etw-observer-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -DWHISKY_ETW_OBSERVER_TEST -c etw_semantic_test.c -o etw_observer_semantic_test.obj
	llvm-lib /def:ntoskrnl_etw_test.def /machine:x64 /out:ntoskrnl_etw_observer_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 etw_observer_semantic_test.obj ntoskrnl_etw_observer_test.lib /out:etw_observer_semantic_test.sys

activity-trace-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -c activity_trace_semantic_test.c -o activity_trace_semantic_test.obj
	llvm-lib /def:ntoskrnl_etw_test.def /machine:x64 /out:ntoskrnl_etw_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no activity_trace_semantic_test.obj ntoskrnl_etw_test.lib /out:activity_trace_semantic_test.sys

io-create-arc-name-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -c io_create_arc_name_semantic_test.c -o io_create_arc_name_semantic_test.obj
	llvm-lib /def:ntoskrnl_arc_test.def /machine:x64 /out:ntoskrnl_arc_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no io_create_arc_name_semantic_test.obj ntoskrnl_arc_test.lib /out:io_create_arc_name_semantic_test.sys

pnp-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fno-jump-tables -c pnp_semantic_test.c -o pnp_semantic_test.obj
	llvm-lib /def:ntoskrnl_pnp_test.def /machine:x64 /out:ntoskrnl_pnp_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 pnp_semantic_test.obj ntoskrnl_pnp_test.lib /out:pnp_semantic_test.sys

.PHONY: pnp-unregister-ex-semantic-test delay-semantic-test
pnp-unregister-ex-semantic-test: pnp-semantic-test
	clang -target x86_64-pc-windows-msvc -DWHISKY_PNP_TEST_UNREGISTER_EX -ffreestanding -fno-stack-protector -fcf-protection=branch -fno-jump-tables -c pnp_semantic_test.c -o pnp_unregister_ex_semantic_test.obj
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 pnp_unregister_ex_semantic_test.obj ntoskrnl_pnp_test.lib /out:pnp_unregister_ex_semantic_test.sys

delay-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c delay_semantic_test.c -o delay_semantic_test.obj
	llvm-lib /def:ntoskrnl_delay_test.def /machine:x64 /out:ntoskrnl_delay_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 delay_semantic_test.obj ntoskrnl_delay_test.lib /out:delay_semantic_test.sys

pnp-target-relation-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c pnp_target_relation_test.c -o pnp_target_relation_test.obj
	llvm-lib /def:ntoskrnl_pnp_test.def /machine:x64 /out:ntoskrnl_pnp_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 pnp_target_relation_test.obj ntoskrnl_pnp_test.lib /out:pnp_target_relation_test.sys

.PHONY: local-unwind-semantic-test chkstk-semantic-test audit-parameter-semantic-test driver-unload-semantic-test
.PHONY: stack-capture-semantic-test
.PHONY: rtl-crc32-semantic-test
.PHONY: rundown-semantic-test queued-spin-lock-semantic-test
queued-spin-lock-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c queued_spin_lock_semantic_test.c -o queued_spin_lock_semantic_test.obj
	llvm-lib /def:ntoskrnl_queued_spin_lock_test.def /machine:x64 /out:ntoskrnl_queued_spin_lock_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 queued_spin_lock_semantic_test.obj ntoskrnl_queued_spin_lock_test.lib /out:queued_spin_lock_semantic_test.sys

rundown-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c rundown_semantic_test.c -o rundown_semantic_test.obj
	llvm-lib /def:ntoskrnl_rundown_test.def /machine:x64 /out:ntoskrnl_rundown_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 rundown_semantic_test.obj ntoskrnl_rundown_test.lib /out:rundown_semantic_test.sys

rtl-crc32-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c rtl_crc32_semantic_test.c -o rtl_crc32_semantic_test.obj
	llvm-lib /def:ntoskrnl_rtl_crc32_test.def /machine:x64 /out:ntoskrnl_rtl_crc32_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 rtl_crc32_semantic_test.obj ntoskrnl_rtl_crc32_test.lib /out:rtl_crc32_semantic_test.sys

stack-capture-semantic-test:
	clang -target x86_64-pc-windows-msvc -c stack_capture_semantic_test.S -o stack_capture_semantic_test.obj
	llvm-lib /def:ntoskrnl_stack_capture_test.def /machine:x64 /out:ntoskrnl_stack_capture_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 stack_capture_semantic_test.obj ntoskrnl_stack_capture_test.lib /out:stack_capture_semantic_test.sys

local-unwind-semantic-test:
	clang -target x86_64-pc-windows-msvc -c local_unwind_semantic_test.S -o local_unwind_semantic_test.obj
	llvm-lib /def:ntoskrnl_local_unwind_test.def /machine:x64 /out:ntoskrnl_local_unwind_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 local_unwind_semantic_test.obj ntoskrnl_local_unwind_test.lib /out:local_unwind_semantic_test.sys

chkstk-semantic-test:
	clang -target x86_64-pc-windows-msvc -c chkstk_semantic_test.S -o chkstk_semantic_test.obj
	llvm-lib /def:ntoskrnl_chkstk_test.def /machine:x64 /out:ntoskrnl_chkstk_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 chkstk_semantic_test.obj ntoskrnl_chkstk_test.lib /out:chkstk_semantic_test.sys

audit-parameter-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -c audit_parameter_semantic_test.c -o audit_parameter_semantic_test.obj
	llvm-lib /def:ntoskrnl_audit_parameter_test.def /machine:x64 /out:ntoskrnl_audit_parameter_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 audit_parameter_semantic_test.obj ntoskrnl_audit_parameter_test.lib /out:audit_parameter_semantic_test.sys

driver-unload-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -c driver_unload_semantic_test.c -o driver_unload_semantic_test.obj
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -DWHISKY_UNLOAD_TEST_PNP -c driver_unload_semantic_test.c -o driver_unload_pnp_fixture.obj
	llvm-lib /def:ntoskrnl_driver_unload_test.def /machine:x64 /out:ntoskrnl_driver_unload_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 driver_unload_semantic_test.obj ntoskrnl_driver_unload_test.lib /out:driver_unload_semantic_test.sys
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 driver_unload_pnp_fixture.obj /out:driver_unload_pnp_fixture.sys

.PHONY: breakpoint-semantic-test
breakpoint-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fasync-exceptions -fno-stack-protector -fcf-protection=branch -c breakpoint_semantic_test.c -o breakpoint_semantic_test.obj
	llvm-lib /def:ntoskrnl_breakpoint_test.def /machine:x64 /out:ntoskrnl_breakpoint_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 breakpoint_semantic_test.obj ntoskrnl_breakpoint_test.lib /out:breakpoint_semantic_test.sys

.PHONY: power-irp-semantic-test
power-irp-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c power_irp_semantic_test.c -o power_irp_semantic_test.obj
	llvm-lib /def:ntoskrnl_power_irp_test.def /machine:x64 /out:ntoskrnl_power_irp_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 power_irp_semantic_test.obj ntoskrnl_power_irp_test.lib /out:power_irp_semantic_test.sys

.PHONY: secure-printf-semantic-test
secure-printf-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c secure_printf_semantic_test.c -o secure_printf_semantic_test.obj
	llvm-lib /def:ntoskrnl_secure_printf_test.def /machine:x64 /out:ntoskrnl_secure_printf_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 secure_printf_semantic_test.obj ntoskrnl_secure_printf_test.lib /out:secure_printf_semantic_test.sys

seh-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fexceptions -fno-builtin -fno-stack-protector -fcf-protection=branch -c seh_semantic_test.c -o seh_semantic_test.obj
	clang -target x86_64-pc-windows-msvc -ffreestanding -fms-extensions -fexceptions -fasync-exceptions -fno-builtin -fno-stack-protector -fcf-protection=branch -O0 -c seh_compiler_scope.c -o seh_compiler_scope.obj
	clang -target x86_64-pc-windows-msvc -c seh_restore_fixture.S -o seh_restore_fixture.obj
	clang -target x86_64-pc-windows-msvc -c seh_raise_fixture.S -o seh_raise_fixture.obj
	clang -target x86_64-pc-windows-msvc -c seh_hardware_fixture.S -o seh_hardware_fixture.obj
	clang -target x86_64-pc-windows-msvc -c seh_collided_fixture.S -o seh_collided_fixture.obj
	clang -target x86_64-pc-windows-msvc -DWHISKY_SEH_GS_PREFIX=$(WHISKY_SEH_GS_PREFIX) -c seh_gs_context_fixture.S -o seh_gs_context_fixture.obj
	llvm-lib /def:ntoskrnl_seh_test.def /machine:x64 /out:ntoskrnl_seh_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 seh_semantic_test.obj seh_compiler_scope.obj seh_restore_fixture.obj seh_raise_fixture.obj seh_hardware_fixture.obj seh_collided_fixture.obj seh_gs_context_fixture.obj ntoskrnl_seh_test.lib /out:seh_semantic_test.sys

rtl-bitmap-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c rtl_bitmap_semantic_test.c -o rtl_bitmap_semantic_test.obj
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c rtl_hash_semantic_test.c -o rtl_hash_semantic_test.obj
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c rtl_debug_print_semantic_test.c -o rtl_debug_print_semantic_test.obj
	llvm-lib /def:ntoskrnl_rtl_bitmap_test.def /machine:x64 /out:ntoskrnl_rtl_bitmap_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 rtl_bitmap_semantic_test.obj rtl_hash_semantic_test.obj rtl_debug_print_semantic_test.obj ntoskrnl_rtl_bitmap_test.lib /out:rtl_bitmap_semantic_test.sys

timer2-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c timer2_semantic_test.c -o timer2_semantic_test.obj
	llvm-lib /def:ntoskrnl_timer2_test.def /machine:x64 /out:ntoskrnl_timer2_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 timer2_semantic_test.obj ntoskrnl_timer2_test.lib /out:timer2_semantic_test.sys

guarded-mutex-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c guarded_mutex_semantic_test.c -o guarded_mutex_semantic_test.obj
	llvm-lib /def:ntoskrnl_guarded_mutex_test.def /machine:x64 /out:ntoskrnl_guarded_mutex_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 guarded_mutex_semantic_test.obj ntoskrnl_guarded_mutex_test.lib /out:guarded_mutex_semantic_test.sys

driver-object-extension-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c driver_object_extension_semantic_test.c -o driver_object_extension_semantic_test.obj
	llvm-lib /def:ntoskrnl_driver_object_extension_test.def /machine:x64 /out:ntoskrnl_driver_object_extension_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no driver_object_extension_semantic_test.obj ntoskrnl_driver_object_extension_test.lib /out:driver_object_extension_semantic_test.sys

remove-lock-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c remove_lock_semantic_test.c -o remove_lock_semantic_test.obj
	llvm-lib /def:ntoskrnl_remove_lock_test.def /machine:x64 /out:ntoskrnl_remove_lock_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no remove_lock_semantic_test.obj ntoskrnl_remove_lock_test.lib /out:remove_lock_semantic_test.sys

slist-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c slist_semantic_test.c -o slist_semantic_test.obj
	clang -target x86_64-pc-windows-msvc -c slist_native.S -o slist_native.obj
	llvm-lib /def:ntoskrnl_slist_test.def /machine:x64 /out:ntoskrnl_slist_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no slist_semantic_test.obj slist_native.obj ntoskrnl_slist_test.lib /out:slist_semantic_test.sys

interlocked-list-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c interlocked_list_semantic_test.c -o interlocked_list_semantic_test.obj
	llvm-lib /def:ntoskrnl_interlocked_list_test.def /machine:x64 /out:ntoskrnl_interlocked_list_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no interlocked_list_semantic_test.obj ntoskrnl_interlocked_list_test.lib /out:interlocked_list_semantic_test.sys

directory-object-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -c directory_object_semantic_test.c -o directory_object_semantic_test.obj
	llvm-lib /def:ntoskrnl_directory_object_test.def /machine:x64 /out:ntoskrnl_directory_object_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 directory_object_semantic_test.obj ntoskrnl_directory_object_test.lib /out:directory_object_semantic_test.sys

.PHONY: silo-semantic-test
silo-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -c silo_semantic_test.c -o silo_semantic_test.obj
	llvm-lib /def:ntoskrnl_silo_test.def /machine:x64 /out:ntoskrnl_silo_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 silo_semantic_test.obj ntoskrnl_silo_test.lib /out:silo_semantic_test.sys

.PHONY: rtl-append-unicode-semantic-test
rtl-append-unicode-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -c rtl_append_unicode_semantic_test.c -o rtl_append_unicode_semantic_test.obj
	llvm-lib /def:ntoskrnl_rtl_append_unicode_test.def /machine:x64 /out:ntoskrnl_rtl_append_unicode_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 rtl_append_unicode_semantic_test.obj ntoskrnl_rtl_append_unicode_test.lib /out:rtl_append_unicode_semantic_test.sys

.PHONY: rtl-guid-semantic-test
rtl-guid-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -c rtl_guid_from_string_semantic_test.c -o rtl_guid_from_string_semantic_test.obj
	llvm-lib /def:ntoskrnl_rtl_guid_test.def /machine:x64 /out:ntoskrnl_rtl_guid_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 rtl_guid_from_string_semantic_test.obj ntoskrnl_rtl_guid_test.lib /out:rtl_guid_from_string_semantic_test.sys

.PHONY: audit-queue-semantic-test
audit-queue-semantic-test:
	$(MAKE) -C $(KDIR) M=$(CURDIR) WHISKY_AUDIT_QUEUE_TEST=1 whisky_audit_queue_test.ko

.PHONY: wmi-trace-message-semantic-test
wmi-trace-message-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c wmi_trace_message_semantic_test.c -o wmi_trace_message_semantic_test.obj
	llvm-lib /def:ntoskrnl_wmi_trace_message_test.def /machine:x64 /out:ntoskrnl_wmi_trace_message_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no wmi_trace_message_semantic_test.obj ntoskrnl_wmi_trace_message_test.lib /out:wmi_trace_message_semantic_test.sys

.PHONY: wer-capture-semantic-test
wer-capture-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c wer_capture_semantic_test.c -o wer_capture_semantic_test.obj
	llvm-lib /def:ntoskrnl_wer_capture_test.def /machine:x64 /out:ntoskrnl_wer_capture_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no wer_capture_semantic_test.obj ntoskrnl_wer_capture_test.lib /out:wer_capture_semantic_test.sys

.PHONY: wdf-base-semantic-test
wdf-base-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c wdf_base_semantic_test.c -o wdf_base_semantic_test.obj
	llvm-lib /def:ntoskrnl_wdf_base_test.def /machine:x64 /out:ntoskrnl_wdf_base_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no wdf_base_semantic_test.obj ntoskrnl_wdf_base_test.lib /out:wdf_base_semantic_test.sys

.PHONY: etw-activity-id-semantic-test
etw-activity-id-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c etw_activity_id_semantic_test.c -o etw_activity_id_semantic_test.obj
	llvm-lib /def:ntoskrnl_etw_activity_id_test.def /machine:x64 /out:ntoskrnl_etw_activity_id_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no etw_activity_id_semantic_test.obj ntoskrnl_etw_activity_id_test.lib /out:etw_activity_id_semantic_test.sys

.PHONY: activity-teb-test
activity-teb-test: etw-activity-id-semantic-test irp-extension-semantic-test
	$(CC) -O2 -Wall -Wextra -I. activity_teb_test.c -o activity_teb_test
	clang -DWHISKY_TEST_ACTIVITY_TEB -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c etw_activity_id_semantic_test.c -o etw_activity_id_teb_semantic_test.obj
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no etw_activity_id_teb_semantic_test.obj ntoskrnl_etw_activity_id_test.lib /out:etw_activity_id_teb_semantic_test.sys
	clang -DWHISKY_TEST_ACTIVITY_TEB -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fms-extensions -fexceptions -fasync-exceptions -fno-builtin -c irp_extension_semantic_test.c -o irp_extension_teb_semantic_test.obj
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no irp_extension_teb_semantic_test.obj ntoskrnl_irp_extension_test.lib /out:irp_extension_teb_semantic_test.sys

.PHONY: irp-activity-semantic-test
irp-activity-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c irp_activity_semantic_test.c -o irp_activity_semantic_test.obj
	llvm-lib /def:ntoskrnl_irp_activity_test.def /machine:x64 /out:ntoskrnl_irp_activity_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no irp_activity_semantic_test.obj ntoskrnl_irp_activity_test.lib /out:irp_activity_semantic_test.sys

.PHONY: fast-mutex-semantic-test
fast-mutex-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c fast_mutex_semantic_test.c -o fast_mutex_semantic_test.obj
	llvm-lib /def:ntoskrnl_fast_mutex_test.def /machine:x64 /out:ntoskrnl_fast_mutex_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no fast_mutex_semantic_test.obj ntoskrnl_fast_mutex_test.lib /out:fast_mutex_semantic_test.sys

.PHONY: power-legacy-semantic-test
power-legacy-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c power_legacy_semantic_test.c -o power_legacy_semantic_test.obj
	llvm-lib /def:ntoskrnl_power_legacy_test.def /machine:x64 /out:ntoskrnl_power_legacy_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no power_legacy_semantic_test.obj ntoskrnl_power_legacy_test.lib /out:power_legacy_semantic_test.sys

.PHONY: interrupt-admission-semantic-test
interrupt-admission-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c interrupt_admission_semantic_test.c -o interrupt_admission_semantic_test.obj
	llvm-lib /def:ntoskrnl_interrupt_admission_test.def /machine:x64 /out:ntoskrnl_interrupt_admission_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no interrupt_admission_semantic_test.obj ntoskrnl_interrupt_admission_test.lib /out:interrupt_admission_semantic_test.sys

.PHONY: interrupt-synchronization-semantic-test
interrupt-synchronization-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c interrupt_synchronization_semantic_test.c -o interrupt_synchronization_semantic_test.obj
	llvm-lib /def:ntoskrnl_interrupt_synchronization_test.def /machine:x64 /out:ntoskrnl_interrupt_synchronization_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no interrupt_synchronization_semantic_test.obj ntoskrnl_interrupt_synchronization_test.lib /out:interrupt_synchronization_semantic_test.sys

.PHONY: crt-string-semantic-test
crt-string-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fms-extensions -fexceptions -fasync-exceptions -fno-builtin -c crt_string_semantic_test.c -o crt_string_semantic_test.obj
	llvm-lib /def:ntoskrnl_crt_string_test.def /machine:x64 /out:ntoskrnl_crt_string_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no crt_string_semantic_test.obj ntoskrnl_crt_string_test.lib /out:crt_string_semantic_test.sys

.PHONY: hypervisor-semantic-test
hypervisor-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fms-extensions -fexceptions -fasync-exceptions -fno-builtin -c hypervisor_semantic_test.c -o hypervisor_semantic_test.obj
	llvm-lib /def:ntoskrnl_hypervisor_test.def /machine:x64 /out:ntoskrnl_hypervisor_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no hypervisor_semantic_test.obj ntoskrnl_hypervisor_test.lib /out:hypervisor_semantic_test.sys

.PHONY: stall-semantic-test
stall-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c stall_semantic_test.c -o stall_semantic_test.obj
	llvm-lib /def:ntoskrnl_stall_test.def /machine:x64 /out:ntoskrnl_stall_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no stall_semantic_test.obj ntoskrnl_stall_test.lib /out:stall_semantic_test.sys

.PHONY: calendar-semantic-test
calendar-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fms-extensions -fexceptions -fasync-exceptions -fno-builtin -c calendar_semantic_test.c -o calendar_semantic_test.obj
	llvm-lib /def:ntoskrnl_calendar_test.def /machine:x64 /out:ntoskrnl_calendar_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no calendar_semantic_test.obj ntoskrnl_calendar_test.lib /out:calendar_semantic_test.sys

.PHONY: topology-semantic-test
topology-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fms-extensions -fexceptions -fasync-exceptions -fno-builtin $(TOPOLOGY_TEST_CFLAGS) -c topology_semantic_test.c -o topology_semantic_test.obj
	llvm-lib /def:ntoskrnl_topology_test.def /machine:x64 /out:ntoskrnl_topology_test.lib
	llvm-lib /def:hal_topology_test.def /machine:x64 /out:hal_topology_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no topology_semantic_test.obj ntoskrnl_topology_test.lib hal_topology_test.lib /out:topology_semantic_test.sys

.PHONY: service-context-semantic-test
service-context-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fms-extensions -fexceptions -fasync-exceptions -fno-builtin $(SERVICE_CONTEXT_TEST_CFLAGS) -c service_context_semantic_test.c -o service_context_semantic_test.obj
	llvm-lib /def:ntoskrnl_service_context_test.def /machine:x64 /out:ntoskrnl_service_context_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no service_context_semantic_test.obj ntoskrnl_service_context_test.lib /out:service_context_semantic_test.sys

.PHONY: handle-close-semantic-test
handle-close-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fms-extensions -fexceptions -fasync-exceptions -fno-builtin $(HANDLE_CLOSE_TEST_CFLAGS) -c handle_close_semantic_test.c -o handle_close_semantic_test.obj
	llvm-lib /def:ntoskrnl_handle_close_test.def /machine:x64 /out:ntoskrnl_handle_close_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no handle_close_semantic_test.obj ntoskrnl_handle_close_test.lib /out:handle_close_semantic_test.sys

ex-work-item-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fms-extensions -fexceptions -fasync-exceptions -fno-builtin $(EX_WORK_ITEM_TEST_CFLAGS) -c ex_work_item_semantic_test.c -o ex_work_item_semantic_test.obj
	llvm-lib /def:ntoskrnl_ex_work_item_test.def /machine:x64 /out:ntoskrnl_ex_work_item_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no ex_work_item_semantic_test.obj ntoskrnl_ex_work_item_test.lib /out:ex_work_item_semantic_test.sys

.PHONY: feature-notification-semantic-test
feature-notification-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fms-extensions -fexceptions -fasync-exceptions -fno-builtin -c feature_notification_semantic_test.c -o feature_notification_semantic_test.obj
	llvm-lib /def:ntoskrnl_feature_notification_test.def /machine:x64 /out:ntoskrnl_feature_notification_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no feature_notification_semantic_test.obj ntoskrnl_feature_notification_test.lib /out:feature_notification_semantic_test.sys

.PHONY: debug-filter-semantic-test
debug-filter-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fno-builtin -c debug_filter_semantic_test.c -o debug_filter_semantic_test.obj
	llvm-lib /def:ntoskrnl_debug_filter_test.def /machine:x64 /out:ntoskrnl_debug_filter_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no debug_filter_semantic_test.obj ntoskrnl_debug_filter_test.lib /out:debug_filter_semantic_test.sys

.PHONY: rtl-debug-long-semantic-test
rtl-debug-long-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fms-extensions -fexceptions -fasync-exceptions -fno-builtin -c rtl_debug_long_semantic_test.c -o rtl_debug_long_semantic_test.obj
	llvm-lib /def:ntoskrnl_rtl_debug_long_test.def /machine:x64 /out:ntoskrnl_rtl_debug_long_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no rtl_debug_long_semantic_test.obj ntoskrnl_rtl_debug_long_test.lib /out:rtl_debug_long_semantic_test.sys

.PHONY: physical-address-semantic-test
physical-address-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fno-builtin -c physical_address_semantic_test.c -o physical_address_semantic_test.obj
	llvm-lib /def:ntoskrnl_physical_address_test.def /machine:x64 /out:ntoskrnl_physical_address_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no physical_address_semantic_test.obj ntoskrnl_physical_address_test.lib /out:physical_address_semantic_test.sys
	$(CC) -O2 -Wall -Wextra -I. physical_address_test.c -o physical_address_test

.PHONY: irp-extension-semantic-test
irp-extension-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fms-extensions -fexceptions -fasync-exceptions -fno-builtin -c irp_extension_semantic_test.c -o irp_extension_semantic_test.obj
	llvm-lib /def:ntoskrnl_irp_extension_test.def /machine:x64 /out:ntoskrnl_irp_extension_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no irp_extension_semantic_test.obj ntoskrnl_irp_extension_test.lib /out:irp_extension_semantic_test.sys

.PHONY: irp-propagation-semantic-test
irp-propagation-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fms-extensions -fexceptions -fasync-exceptions -fno-builtin -c irp_propagation_semantic_test.c -o irp_propagation_semantic_test.obj
	llvm-lib /def:ntoskrnl_irp_propagation_test.def /machine:x64 /out:ntoskrnl_irp_propagation_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no irp_propagation_semantic_test.obj ntoskrnl_irp_propagation_test.lib /out:irp_propagation_semantic_test.sys

.PHONY: persisted-location-semantic-test
persisted-location-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fms-extensions -fexceptions -fasync-exceptions -fno-builtin $(PERSISTED_LOCATION_TEST_CFLAGS) -c persisted_location_semantic_test.c -o persisted_location_semantic_test.obj
	llvm-lib /def:ntoskrnl_persisted_location_test.def /machine:x64 /out:ntoskrnl_persisted_location_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no persisted_location_semantic_test.obj ntoskrnl_persisted_location_test.lib /out:persisted_location_semantic_test.sys

.PHONY: cache-coherency-semantic-test
cache-coherency-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fms-extensions -fexceptions -fasync-exceptions -fno-builtin $(CACHE_COHERENCY_TEST_CFLAGS) -c cache_coherency_semantic_test.c -o cache_coherency_semantic_test.obj
	llvm-lib /def:ntoskrnl_cache_coherency_test.def /machine:x64 /out:ntoskrnl_cache_coherency_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no cache_coherency_semantic_test.obj ntoskrnl_cache_coherency_test.lib /out:cache_coherency_semantic_test.sys

.PHONY: storage-host-test
storage-host-test: storage-configuration-host-test

.PHONY: storage-configuration-host-test
storage-configuration-host-test:
	@set -eu; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
	flags="-std=gnu11 -O2 -g -Wall -Wextra -Werror -fno-strict-aliasing $(STORAGE_TEST_FLAGS)"; \
	$(CC) $$flags -DWHISKY_TEST_PROVIDER -shared -fPIC storage_configuration_host_test.c -o "$$dir/config.so"; \
	$(CC) $$flags -pthread storage_configuration_host_test.c -ldl -o "$$dir/config"; \
	"$$dir/config" "$$dir/config.so"

storage-host-test:
	@set -eu; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
	for name in registry packet watchdog partition ownership manager; do \
	  $(CC) -std=gnu11 -O2 -g -Wall -Wextra -Werror -pthread -fno-strict-aliasing -ffunction-sections -fdata-sections -Wl,--gc-sections $(STORAGE_TEST_FLAGS) storage_"$$name"_host_test.c -o "$$dir/$$name"; \
	  "$$dir/$$name"; \
	done

.PHONY: verify-storage-repeat
verify-storage-repeat: storage-host-test
	@test -n "$(STORAGE_EVIDENCE)" || { echo "STORAGE_EVIDENCE must name a repeat log directory" >&2; exit 1; }
	python3 scripts/verify_storage_repeat.py "$(STORAGE_EVIDENCE)" --binaries "$(CURDIR)"

.PHONY: whea-early-semantic-test whea-early-host-test
whea-early-semantic-test:
	clang $(if $(filter 1,$(WHEA_LIVE_TEST)),-DWHISKY_WHEA_LIVE_TEST) -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -c whea_early_semantic_test.c -o whea_early_semantic_test.obj
	llvm-lib /def:ntoskrnl_whea_early_test.def /machine:x64 /out:ntoskrnl_whea_early_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 whea_early_semantic_test.obj ntoskrnl_whea_early_test.lib /out:whea_early_semantic_test.sys

whea-early-host-test:
	@set -eu; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
	$(CC) -std=c11 -Wall -Wextra -Werror $(CFLAGS) -UNDEBUG whea_early_host_test.c -o "$$dir/whea"; \
	"$$dir/whea"

.PHONY: whea-queue-test
whea-queue-test:
	$(MAKE) -C $(KDIR) M=$(CURDIR) WHISKY_WHEA_QUEUE_TEST=1 whea_queue_test.ko

.PHONY: registry-snapshot-writer
registry-snapshot-writer:
	$(CC) -O2 -Wall -Wextra -I. registry_snapshot_writer.c -o registry_snapshot_writer

.PHONY: whea-pshed-semantic-test
whea-pshed-semantic-test: whea-early-semantic-test
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c whea_pshed_semantic_test.c -o whea_pshed_semantic_test.obj
	llvm-lib /def:pshed_whea_test.def /machine:x64 /out:pshed_whea_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 whea_pshed_semantic_test.obj ntoskrnl_whea_early_test.lib pshed_whea_test.lib /out:whea_pshed_semantic_test.sys

.PHONY: whea-report-semantic-test
whea-report-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c whea_report_semantic_test.c -o whea_report_semantic_test.obj
	llvm-lib /def:ntoskrnl_whea_report_test.def /machine:x64 /out:ntoskrnl_whea_report_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 whea_report_semantic_test.obj ntoskrnl_whea_report_test.lib /out:whea_report_semantic_test.sys

.PHONY: whea-high-semantic-test
whea-high-semantic-test: whea-report-semantic-test
	clang -DWHISKY_WHEA_HIGH_TEST -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c whea_report_semantic_test.c -o whea_high_semantic_test.obj
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 whea_high_semantic_test.obj ntoskrnl_whea_report_test.lib /out:whea_high_semantic_test.sys
	clang -DWHISKY_WHEA_HIGH_TEST -DWHISKY_WHEA_READY_TEST -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -c whea_report_semantic_test.c -o whea_ready_semantic_test.obj
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 whea_ready_semantic_test.obj ntoskrnl_whea_report_test.lib /out:whea_ready_semantic_test.sys

.PHONY: alpc-exit-semantic-test
alpc-exit-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fno-builtin -c alpc_exit_semantic_test.c -o alpc_exit_semantic_test.obj
	llvm-lib /def:ntoskrnl_alpc_exit_test.def /machine:x64 /out:ntoskrnl_alpc_exit_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no alpc_exit_semantic_test.obj ntoskrnl_alpc_exit_test.lib /out:alpc_exit_semantic_test.sys

.PHONY: alpc-lifetime-semantic-test
alpc-lifetime-semantic-test:
	$(CC) -O2 -Wall -Wextra -pthread -I. alpc_lifetime_client.c -o alpc_lifetime_client
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fno-builtin -c alpc_lifetime_semantic_test.c -o alpc_lifetime_semantic_test.obj
	llvm-lib /def:ntoskrnl_alpc_lifetime_test.def /machine:x64 /out:ntoskrnl_alpc_lifetime_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no alpc_lifetime_semantic_test.obj ntoskrnl_alpc_lifetime_test.lib /out:alpc_lifetime_semantic_test.sys

.PHONY: pool-quota-wrappers-semantic-test
pool-quota-wrappers-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fms-extensions -fexceptions -fasync-exceptions -fno-builtin -c pool_quota_wrappers_semantic_test.c -o pool_quota_wrappers_semantic_test.obj
	llvm-lib /def:ntoskrnl_pool_quota_wrappers_test.def /machine:x64 /out:ntoskrnl_pool_quota_wrappers_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no pool_quota_wrappers_semantic_test.obj ntoskrnl_pool_quota_wrappers_test.lib /out:pool_quota_wrappers_semantic_test.sys

.PHONY: pool-quota-ownership-semantic-test
pool-quota-ownership-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fno-builtin -c pool_quota_ownership_semantic_test.c -o pool_quota_ownership_semantic_test.obj
	llvm-lib /def:ntoskrnl_pool_quota_ownership_test.def /machine:x64 /out:ntoskrnl_pool_quota_ownership_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no pool_quota_ownership_semantic_test.obj ntoskrnl_pool_quota_ownership_test.lib /out:pool_quota_ownership_semantic_test.sys
	lld-link /dll /entry:ConcurrentEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no pool_quota_ownership_semantic_test.obj ntoskrnl_pool_quota_ownership_test.lib /out:pool_quota_ownership_concurrent_test.sys
	lld-link /dll /entry:CleanupEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no pool_quota_ownership_semantic_test.obj ntoskrnl_pool_quota_ownership_test.lib /out:pool_quota_ownership_cleanup_test.sys

.PHONY: pool-quota-allocation-semantic-test
pool-quota-allocation-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fno-builtin -c pool_quota_allocation_semantic_test.c -o pool_quota_allocation_semantic_test.obj
	llvm-lib /def:ntoskrnl_pool_quota_allocation_test.def /machine:x64 /out:ntoskrnl_pool_quota_allocation_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no pool_quota_allocation_semantic_test.obj ntoskrnl_pool_quota_allocation_test.lib /out:pool_quota_allocation_semantic_test.sys

.PHONY: pool-quota-semantic-test
pool-quota-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fno-builtin -c pool_quota_semantic_test.c -o pool_quota_semantic_test.obj
	llvm-lib /def:ntoskrnl_pool_quota_test.def /machine:x64 /out:ntoskrnl_pool_quota_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no pool_quota_semantic_test.obj ntoskrnl_pool_quota_test.lib /out:pool_quota_semantic_test.sys
	lld-link /dll /entry:ConcurrentEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no pool_quota_semantic_test.obj ntoskrnl_pool_quota_test.lib /out:pool_quota_concurrent_test.sys

.PHONY: alpc-quota-semantic-test
alpc-quota-semantic-test:
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fno-builtin -c alpc_quota_semantic_test.c -o alpc_quota_semantic_test.obj
	llvm-lib /def:ntoskrnl_alpc_quota_test.def /machine:x64 /out:ntoskrnl_alpc_quota_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no alpc_quota_semantic_test.obj ntoskrnl_alpc_quota_test.lib /out:alpc_quota_semantic_test.sys
	lld-link /dll /entry:ConcurrentEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no alpc_quota_semantic_test.obj ntoskrnl_alpc_quota_test.lib /out:alpc_quota_concurrent_test.sys

.PHONY: alpc-ownership-semantic-test
alpc-ownership-semantic-test:
	$(CC) -O2 -Wall -Wextra -pthread -I. alpc_lifetime_client.c -o alpc_lifetime_client
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fno-builtin -c alpc_ownership_semantic_test.c -o alpc_ownership_semantic_test.obj
	llvm-lib /def:ntoskrnl_alpc_ownership_test.def /machine:x64 /out:ntoskrnl_alpc_ownership_test.lib
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no alpc_ownership_semantic_test.obj ntoskrnl_alpc_ownership_test.lib /out:alpc_ownership_semantic_test.sys

.PHONY: system-thread-lifetime-semantic-test
system-thread-lifetime-semantic-test:
	llvm-lib /def:ntoskrnl_system_thread_lifetime_test.def /machine:x64 /out:ntoskrnl_system_thread_lifetime_test.lib
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fno-builtin -c system_thread_lifetime_semantic_test.c -o system_thread_lifetime_semantic_test.obj
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no system_thread_lifetime_semantic_test.obj ntoskrnl_system_thread_lifetime_test.lib /out:system_thread_lifetime_semantic_test.sys
	clang -target x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fcf-protection=branch -fno-builtin -DEXPLICIT_TERMINATION=1 -c system_thread_lifetime_semantic_test.c -o system_thread_terminate_lifetime_semantic_test.obj
	lld-link /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 /dynamicbase /fixed:no system_thread_terminate_lifetime_semantic_test.obj ntoskrnl_system_thread_lifetime_test.lib /out:system_thread_terminate_lifetime_semantic_test.sys
