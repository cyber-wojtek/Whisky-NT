obj-m += whisky_ntmm.o
whisky_ntmm-objs := whisky_ntmm_core.o whisky_seh.o whisky_seh_callback.o whisky_pool_frontend.o whisky_guard_dispatch.o whisky_xstate_test.o whisky_nofault.o

BUGCHECK_PANIC ?= 1

KDIR ?= /lib/modules/$(shell uname -r)/build
CC ?= cc
CLANG ?= clang
LLD_LINK ?= lld-link
LLVM_LIB ?= llvm-lib
CFLAGS ?= -O2 -Wall -Wextra

WINDOWS_TARGET ?= x86_64-pc-windows-msvc

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean

.PHONY: all clean probe-test nt-dispatch-test pe-loader-test provider-graph-test module-import-semantic-test driver-graph-test avl-semantic-test dispatcher-semantic-test dispatcher-graph-test mdl-semantic-test irp-semantic-test irp-completion-semantic-test pool-semantic-test registry-semantic-test etw-semantic-test pnp-semantic-test seh-semantic-test rtl-bitmap-semantic-test

probe-test:
	$(CC) $(CFLAGS) -I. probe_test.c -o probe_test

nt-dispatch-test:
	$(CC) $(CFLAGS) -pthread -I. nt_dispatch_test.c -o nt_dispatch_test

pe-loader-test:
	$(CC) $(CFLAGS) -I. pe_loader_test.c -o pe_loader_test

provider-graph-test:
	$(CC) $(CFLAGS) -I. provider_graph_test.c -o provider_graph_test

module-import-semantic-test:
	$(CLANG) -target $(WINDOWS_TARGET) -ffreestanding -fno-stack-protector -fcf-protection=branch -c module_import_provider_test.c -o module_import_provider_test.obj
	$(LLD_LINK) /dll /noentry /subsystem:native /nodefaultlib /machine:x64 /export:KeGetCurrentIrql,@7 /export:ProviderOrdinal,@19,noname /implib:module_import_provider_test.lib /out:module_import_provider_test.dll module_import_provider_test.obj
	$(CLANG) -target $(WINDOWS_TARGET) -ffreestanding -fno-stack-protector -fcf-protection=branch -c module_import_semantic_test.c -o module_import_semantic_test.obj
	$(LLD_LINK) /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 module_import_semantic_test.obj module_import_provider_test.lib /out:module_import_semantic_test.sys

driver-graph-test:
	$(CC) $(CFLAGS) -I. driver_graph_test.c -o driver_graph_test

avl-semantic-test:
	$(CLANG) -target $(WINDOWS_TARGET) -ffreestanding -fno-stack-protector -c avl_semantic_test.c -o avl_semantic_test.obj
	$(LLVM_LIB) /def:ntoskrnl_avl_test.def /machine:x64 /out:ntoskrnl_avl_test.lib
	$(LLD_LINK) /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 avl_semantic_test.obj ntoskrnl_avl_test.lib /out:avl_semantic_test.sys

dispatcher-semantic-test:
	$(CLANG) -target $(WINDOWS_TARGET) -ffreestanding -fno-stack-protector -c dispatcher_semantic_test.c -o dispatcher_semantic_test.obj
	$(LLVM_LIB) /def:ntoskrnl_dispatch_test.def /machine:x64 /out:ntoskrnl_dispatch_test.lib
	$(LLD_LINK) /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 dispatcher_semantic_test.obj ntoskrnl_dispatch_test.lib /out:dispatcher_semantic_test.sys

dispatcher-graph-test:
	$(CC) $(CFLAGS) -pthread -I. dispatcher_graph_test.c -o dispatcher_graph_test

mdl-semantic-test:
	$(CLANG) -target $(WINDOWS_TARGET) -ffreestanding -fno-stack-protector -c mdl_semantic_test.c -o mdl_semantic_test.obj
	$(LLVM_LIB) /def:ntoskrnl_mdl_test.def /machine:x64 /out:ntoskrnl_mdl_test.lib
	$(LLD_LINK) /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 mdl_semantic_test.obj ntoskrnl_mdl_test.lib /out:mdl_semantic_test.sys

irp-semantic-test:
	$(CLANG) -target $(WINDOWS_TARGET) -ffreestanding -fno-stack-protector -c irp_semantic_test.c -o irp_semantic_test.obj
	$(LLVM_LIB) /def:ntoskrnl_irp_test.def /machine:x64 /out:ntoskrnl_irp_test.lib
	$(LLD_LINK) /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 irp_semantic_test.obj ntoskrnl_irp_test.lib /out:irp_semantic_test.sys

irp-completion-semantic-test:
	$(CLANG) -target $(WINDOWS_TARGET) -ffreestanding -fno-stack-protector -c irp_completion_semantic_test.c -o irp_completion_semantic_test.obj
	$(LLVM_LIB) /def:ntoskrnl_irp_completion_test.def /machine:x64 /out:ntoskrnl_irp_completion_test.lib
	$(LLD_LINK) /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 irp_completion_semantic_test.obj ntoskrnl_irp_completion_test.lib /out:irp_completion_semantic_test.sys

pool-semantic-test:
	$(CLANG) -target $(WINDOWS_TARGET) -ffreestanding -fno-stack-protector -c pool_semantic_test.c -o pool_semantic_test.obj
	$(LLVM_LIB) /def:ntoskrnl_pool_test.def /machine:x64 /out:ntoskrnl_pool_test.lib
	$(LLD_LINK) /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 pool_semantic_test.obj ntoskrnl_pool_test.lib /out:pool_semantic_test.sys

registry-semantic-test:
	$(CLANG) -target $(WINDOWS_TARGET) -ffreestanding -fno-stack-protector -c registry_semantic_test.c -o registry_semantic_test.obj
	$(LLVM_LIB) /def:ntoskrnl_registry_test.def /machine:x64 /out:ntoskrnl_registry_test.lib
	$(LLD_LINK) /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 registry_semantic_test.obj ntoskrnl_registry_test.lib /out:registry_semantic_test.sys

etw-semantic-test:
	$(CLANG) -target $(WINDOWS_TARGET) -ffreestanding -fno-stack-protector -c etw_semantic_test.c -o etw_semantic_test.obj
	$(LLVM_LIB) /def:ntoskrnl_etw_test.def /machine:x64 /out:ntoskrnl_etw_test.lib
	$(LLD_LINK) /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 etw_semantic_test.obj ntoskrnl_etw_test.lib /out:etw_semantic_test.sys

pnp-semantic-test:
	$(CLANG) -target $(WINDOWS_TARGET) -ffreestanding -fno-stack-protector -fcf-protection=branch -fno-jump-tables -c pnp_semantic_test.c -o pnp_semantic_test.obj
	$(LLVM_LIB) /def:ntoskrnl_pnp_test.def /machine:x64 /out:ntoskrnl_pnp_test.lib
	$(LLD_LINK) /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 pnp_semantic_test.obj ntoskrnl_pnp_test.lib /out:pnp_semantic_test.sys

seh-semantic-test:
	$(CLANG) -target $(WINDOWS_TARGET) -ffreestanding -fexceptions -fno-builtin -fno-stack-protector -fcf-protection=branch -c seh_semantic_test.c -o seh_semantic_test.obj
	$(CLANG) -target $(WINDOWS_TARGET) -ffreestanding -fms-extensions -fexceptions -fasync-exceptions -fno-builtin -fno-stack-protector -fcf-protection=branch -O0 -c seh_compiler_scope.c -o seh_compiler_scope.obj
	$(CLANG) -target $(WINDOWS_TARGET) -c seh_restore_fixture.S -o seh_restore_fixture.obj
	$(CLANG) -target $(WINDOWS_TARGET) -c seh_raise_fixture.S -o seh_raise_fixture.obj
	$(CLANG) -target $(WINDOWS_TARGET) -c seh_hardware_fixture.S -o seh_hardware_fixture.obj
	$(CLANG) -target $(WINDOWS_TARGET) -c seh_collided_fixture.S -o seh_collided_fixture.obj
	$(LLVM_LIB) /def:ntoskrnl_seh_test.def /machine:x64 /out:ntoskrnl_seh_test.lib
	$(LLD_LINK) /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 seh_semantic_test.obj seh_compiler_scope.obj seh_restore_fixture.obj seh_raise_fixture.obj seh_hardware_fixture.obj seh_collided_fixture.obj ntoskrnl_seh_test.lib /out:seh_semantic_test.sys

rtl-bitmap-semantic-test:
	$(CLANG) -target $(WINDOWS_TARGET) -ffreestanding -fno-stack-protector -fcf-protection=branch -c rtl_bitmap_semantic_test.c -o rtl_bitmap_semantic_test.obj
	$(LLVM_LIB) /def:ntoskrnl_rtl_bitmap_test.def /machine:x64 /out:ntoskrnl_rtl_bitmap_test.lib
	$(LLD_LINK) /dll /entry:DriverEntry /subsystem:native /nodefaultlib /machine:x64 rtl_bitmap_semantic_test.obj ntoskrnl_rtl_bitmap_test.lib /out:rtl_bitmap_semantic_test.sys
