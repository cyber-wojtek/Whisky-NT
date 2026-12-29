<p align="center">
  <a href="https://github.com/cyber-wojtek/Whisky-NT">
    <img src="logos/whisky-logo-transparent.png" alt="Whisky-NT logo" height="160">
  </a>
</p>

<h1 align="center">Whisky-NT</h1>

<p align="center">
  <strong>Experimental Windows NT compatibility on AMD64 Linux</strong><br>
  Runs selected Windows kernel drivers on the Linux kernel.
</p>

<p align="center">
  <a href="https://github.com/cyber-wojtek/Whisky-NT/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/cyber-wojtek/Whisky-NT?style=flat-square&amp;logo=github&amp;color=e3b341"></a>
  <a href="https://github.com/cyber-wojtek/Whisky-NT/forks"><img alt="GitHub forks" src="https://img.shields.io/github/forks/cyber-wojtek/Whisky-NT?style=flat-square&amp;color=64748b"></a>
  <a href="https://github.com/cyber-wojtek/Whisky-NT/commits/main/"><img alt="Last commit" src="https://img.shields.io/github/last-commit/cyber-wojtek/Whisky-NT/main?style=flat-square&amp;logo=git&amp;color=2563eb"></a>
  <a href="LICENSE"><img alt="GPL-2.0 license" src="https://img.shields.io/github/license/cyber-wojtek/Whisky-NT?style=flat-square&amp;color=2563eb"></a>
</p>
<p align="center">
  <a href="#current-development-status"><img alt="Status: active development" src="https://img.shields.io/badge/status-active%20development-eab308?style=flat-square"></a>
  <a href="#architecture"><img alt="Architecture: AMD64" src="https://img.shields.io/badge/arch-AMD64-475569?style=flat-square&amp;logo=linux&amp;logoColor=white"></a>
  <a href="#windows-compatibility-target"><img alt="Windows target: 19045.2965" src="https://img.shields.io/badge/Windows%20target-19045.2965-0078D4?style=flat-square"></a>
</p>

<p align="center">
  <a href="https://zrzutka.pl/en/z/Whisky-NT-GitHub-Readme"><img src="https://img.shields.io/badge/Support%20Whisky--NT%20%C2%B7%20Zrzutka.pl-C53680?style=for-the-badge&amp;logo=githubsponsors&amp;logoColor=white" alt="Support Whisky-NT"></a>
</p>

<p align="center">
  <a href="#architecture">Architecture</a> ·
  <a href="#current-development-status">Development status</a> ·
  <a href="#building">Build</a> ·
  <a href="#preparing-the-windows-environment">Windows test inputs</a> ·
  <a href="#testing">Testing</a> ·
  <a href="#reverse-engineering-and-development-methodology">Reverse engineering</a> ·
  <a href="#contributors">Contributors</a> ·
  <a href="#support-whisky-nt">Support</a>
</p>

---

Whisky-NT is an out-of-tree Linux kernel module and a set of test tools for running selected Windows AMD64 kernel drivers. The module loads Windows PE images, resolves their imports, and provides the NT interfaces they call. The loaded machine code executes directly on the processor with Linux as the host kernel.

The project reconstructs Windows NT behavior from genuine Windows binaries. The reference media is Windows 10 22H2 build 19045.2965, which contains `ntoskrnl.exe` version 10.0.19041.2965. See the [Windows compatibility target](#windows-compatibility-target) for the exact reference build.

> [!IMPORTANT]
> Selected kernel drivers have reached the milestones listed under [Current development status](#current-development-status). General Windows application and driver compatibility remains incomplete. Use a disposable Linux environment for tests.

## Objectives

- Native execution of unmodified AMD64 Windows binaries.
- Windows userspace and kernel-mode compatibility within a unified NT environment.
- Native execution and functional operation of Windows kernel drivers.
- Implementation of Windows NT system calls and executive services.
- Windows-compatible memory management, process management, object namespaces, security, and I/O.
- Integration with the underlying Linux system, without virtualizing Windows or replacing the Linux kernel.

The project uses semantic tests to check the behavior callers depend on, including return values, state changes, and object lifetimes.

## Architecture

The kernel module provides NT execution support on Linux. The long-term design has Windows userspace and kernel-mode binaries share executive services, object namespaces, memory management, security, and I/O.

### Linux kernel integration

The architecture centres on `whisky_ntmm`, an out-of-tree Linux kernel module implementing the infrastructure and executive services required for NT-compatible execution.

The module implements or provides foundations for:

- Windows-compatible virtual address-space management.
- Kernel-integrated NT syscall dispatch.
- Native execution of Windows AMD64 PE images.
- NT executive interfaces and associated semantics.
- Windows kernel driver loading and execution.
- Windows-compatible execution contexts.
- Integration of NT operations with Linux kernel facilities.

The module exposes a control interface through `/dev/whisky_ntmm`. Its userspace-facing ABI is defined in [`whisky_ntmm.h`](whisky_ntmm.h). Tests open this device to exercise the module. The device is root-only by default.

### Windows execution context and Linux segment state

Whisky executes trusted Windows binaries on stock x86-64 Linux. The kernel module supports native GS and translated FS execution. Both modes run on the Linux host CPU and require neither virtualization nor Linux kernel patches.

Whisky's native backend runs trusted Windows kernel code at Linux's kernel privilege. Executable PE loading and driver start require `CAP_SYS_MODULE` and respect Linux module signature enforcement and lockdown. The loader refuses executable images with missing imports before publishing executable PE text. Incomplete images may still be inspected as NX PE mappings. Inspection counts resolved and unresolved imports without writing IAT targets or creating executable thunks. The native backend cannot isolate arbitrary privileged instructions, guest bugchecks, or corrupting writes after entry.

Module initialization requires an explicit supervisor IBT policy. Set `ibt_mode=legacy_bitmap` to keep supervisor IBT enabled and allow legacy indirect targets on Whisky-owned executable pages. This mode requires active supervisor IBT on every admitted CPU and a compatible kernel bitmap reservation. Set `ibt_mode=off` to disable supervisor IBT while Whisky is loaded. Both policies manage supervisor CET state across CPU hotplug and power-management transitions. Supervisor IBT and user shadow stacks are separate controls.


The default `gs_mode=native` preserves Windows PE GS instructions. It runs on stock x86-64 Linux with `percpu_alloc=page` when Whisky can reserve the relevant vmalloc addresses. The module checks ownership of the full per-CPU windows and compares the active hardware GSBASE on each online CPU with the expected address. The windows hold NX Windows KPCR data at the original Linux GS bases. Windows uses ordinary positive KPCR displacements. Linux continues to use its original per-CPU offsets and interrupt, NMI, and exception entry.

`gs_mode=translated` rewrites decoded legacy GS overrides to FS without changing instruction length or effective address. With a GS window, both segments reach the same live KPCR and Windows code can execute raw GS independently of static discovery. Without a window, standalone translated mode checks the full final executable byte ranges before making the image read-only executable. It admits a bounded set of translated PEs and leaves dynamic mappings NX. Native execution requires a usable window.

The native window embeds a persistent PRCB for each possible CPU, shared with the dispatcher. KPCR.Self and CurrentPrcb keep CPU-stable addresses across migration. CurrentThread, KPCR scratch data, and bridge bookkeeping follow the active task. Processor Number is a DWORD processor index. Group and GroupIndex are distinct fields. Imports restore host FS before calling Linux, and imports, direct HAL returns, callbacks, and exception continuation resolve the active KPCR before entering Windows again.

Executable pool, MDL aliases, and executable physical RAM mappings can run raw GS while an NT frame is active on a window-backed CPU. Whisky applies the final ROX permissions to the RAM I/O mapping before it is returned. Device MMIO remains NX. Their executable ranges are tracked from creation to retirement for hardware exception dispatch. Windows unwind metadata can be registered for off-image functions through the existing dynamic function table. This metadata describes unwinding and does not change mapping permissions.

PE text and generated image thunks are mapped read-only executable. The GS windows are NX. Whisky refuses writable MDL and I/O mappings of the tracked executable PE backing pages. The existing writable executable-pool contract and other writable backing aliases remain outside alias-safe W^X. Windows code that changes GSBASE, installs descriptor tables or performs AP startup requires a separate execution model. Raw calls within an NT frame have wider coverage than callback registrations that require a PE owner. The active supervisor IBT policy governs enforcement of indirect targets. Kernel shadow-stack operation remains unverified.

The exact guest `vmlinux` confirms that `kernel_fpu_begin_mask` increments the preemption count and that `__switch_to` saves the outgoing FSBASE and restores the incoming task's FSBASE. Whisky keeps direct Windows execution inside that preemption-protected frame. Native imports restore the host FSBASE before Linux implementations can block. Resume binds the task to the new CPU window and the import thunk reinstalls KPCR FSBASE. Migration and hotplug fixtures cover these transitions.

Exact ntoskrnl entry disassembly stores `0x1f80` at KPCR+`0x180` before installing that KPCR as GS base. This is KPRCB.MxCsr at offset `+0`, and the per-CPU PRCB banks now start with that value. The same entry captures SGDT, SIDT, STR, and SLDT state into KPCR/KPRCB fields. Whisky refreshes those fields from the active Linux CPU without changing its descriptor registers, and the GS fixture compares them against the live registers. Linux's descriptor tables remain active; Windows-specific IDT interrupt entry is not installed. A QEMU-injected NMI was delivered on CPU 0 during a long-running Windows DriverEntry while its KPCR FS context was active. The guest NMI count increased by 40 and the post-NMI GS/PRCB fixture passed. This exercises Linux's active IDT/NMI entry and return, while Windows-specific interrupt dispatch remains unverified.

Exact ntoskrnl exception stubs also save and restore GS+`0x27a` and test bit 1 at GS+`0x27e`. Exact IPI initialization traces show these bytes are speculation-control shadows at PRCB+`0xf8..0xfe`, with active/target/desired SPEC_CTRL bytes at `+0xfa`, `+0xfb`, and `+0xfd`. Whisky samples Linux's current SPEC_CTRL MSR into the active and desired shadow bytes without writing host MSRs; the GS fixture verifies the active shadow against MSR 0x48. Policy-driven pending flags remain target-specific. The Age-mismatched PDB calls the surrounding bytes padding and is not accepted as exact evidence. The exact ACPI image uses only 28 `GS:[0x188]` CurrentThread loads, all inside `.pdata`; the exact PCI image has no GS-relative instructions. Neither boot driver directly accesses the descriptor metadata.

GS translation decodes PE runtime-function ranges and follows reachable direct calls/branches and RIP-relative LEA targets rooted at the image entry, exports, validated Guard CF targets, and DIR64 relocation pointers into executable sections. This covers common leaf functions without unwind records and address-taken callbacks held in static data. Semantic fixtures verify leaf GS functions reached through a conditional branch, indirect tail dispatch, and a relocated static function pointer. Runtime-computed targets remain outside this static discovery pass. Native GS still uses the active KPCR window when those instructions execute.

Host-originated callback targets pass through image-owned ENDBR thunks that jump directly to the original PE code. An earlier run on the reference guest reached a successful ACPI DriverEntry and then hit Linux's fatal #CP path during an internal PE indirect call to a target without ENDBR. The loader's support for selected switch tables is described below. The direct thunk covers entry from the host bridge but does not cover PE-to-PE indirect branches. This snapshot moves supervisor IBT policy management out of individual Windows execution frames and into the module lifecycle.

Processor-bank refresh is covered across blocking waits, ordinary CPU migration, CPU 1 offline/online while the NT frame is suspended, and a PE function-table callback that blocks inside a nested NT-to-Linux call before migrating. Hardware exception dispatch is covered by PE and generated-code fixtures. Nested exceptions during Windows-specific interrupt dispatch remain outside this coverage. The exact guest's NMI watchdog remains disabled because its enable control is unsupported by this guest.

The current exact 19041.2965 reference PE records RSDS GUID `89284D0C-A6AC-C827-4B9A-44BD5AF9290B`, Age 1. The symbol-server PDB has the same GUID and DBI age 1, while its information stream records age 5. Its section geometry agrees with all executable sections in the PE. The resource and relocation sections differ. Selected public-symbol RVAs and KPCR and KPRCB fields were corroborated against exact PE instructions. The older `F57E740B-088E-5056-E8AF-0772F1CC5BEB` PDB has a different GUID. A separate Windows 10 2004 layout source agrees on KPCR GDT base at `+0`, TSS base at `+8`, UserRsp scratch at `+0x10`, self at `+0x18`, CurrentPrcb at `+0x20`, IDT base at `+0x38`, embedded PRCB at `+0x180`, KPRCB.MxCsr at `+0x0`, CurrentThread at `+0x8`, Number at `+0x24`, TR selector at PRCB+`0x170`, and LDTR selector at PRCB+`0x172`. Exact entry disassembly confirms descriptor-state capture, MxCsr initialization, and the KPCR/PRCB relationship. Exact call paths also select per-CPU GS increment offsets `0x2ed0/0x2ed4` in `CcCopyReadEx`, `0x8110` in `CcMapData`, and `0x86c8/0x86d8` in `ExAcquireSharedWaitForExclusive`, all inside the declared PRCB bank. The 22H2 layout page omits the embedded PRCB and reports a truncated PRCB extent, while exact ntoskrnl instructions access fields through at least `+0x9018`. These sources corroborate the prefix but do not establish the complete 19041.2965 structure. Further exact-build binary evidence is still needed for the full layouts and lifecycle semantics.

The exact-target six-vCPU regression exercises the FS bridge, loader GS translation, task-local CurrentThread reads, PRCB CurrentThread indirection, KPRCB.MxCsr initialization and `LDMXCSR` execution, dynamic `GS:[RAX]` per-CPU counter updates, GDT/IDT/TSS metadata, both processor-number APIs, processor Number/Group/GroupIndex consistency, dynamic function-table registration and lookup, hardware exception dispatch, null-record target unwind, collided unwind, pool-raise handling, legacy MXCSR restoration, and XMM/YMM state restoration. The dynamic-offset fixture increments the exact `CcCopyReadEx` per-CPU counter at `GS:[0x2ed0]`, verifies the change, and restores the prior value. No-unwind leaf fixtures reached by conditional flow, RIP-relative indirect dispatch, and a relocated static function pointer verify GS translation outside `.pdata`.

A timer fixture pins DriverEntry to CPU 0, performs a timed direct GS probe, and requires the CPU 0 local APIC timer count to increase during that call. An NMI fixture uses QEMU's monitor to inject NMIs into CPU 0 during Windows DriverEntry and verifies GS/PRCB state after Linux handles and returns from the NMI. A migration fixture pins a Windows driver entry to Linux CPU 0, blocks in `KeWaitForSingleObject`, moves the task to CPU 1, and verifies processor identity and direct GS-derived KPCR/KPRCB fields after resume. A nested fixture blocks inside a PE function-table callback reached through `RtlLookupFunctionEntry`, migrates the task from CPU 0 to CPU 1, and checks the processor context after the callback returns. A hotplug fixture blocks the frame on CPU 1, offlines and restores that CPU while the task waits, moves the task to CPU 2, and repeats the identity checks. Timer, migration, nested callback, hotplug, focused SEH, and integrated executive regressions pass on Linux `7.3.6-arch1-1`. These checks cover their controlled wait boundaries and do not establish all asynchronous exception, NMI, or context-lifetime behavior.

The loader reserves one page after each executable PE image for image-local IBT landing pads. It recognizes the bounded image-relative switch-table form used by ACPI 19041.1741, writes ENDBR64 pads that restore the original destination register and jump directly to the original internal label, and rewrites only that table's entries. The pads preserve the original stack, flags, and target register at the destination and are made read-only executable with the image's final protections. The PE load response reports the installed pad count. Generated pads contain no stack or memory operations beyond instruction fetch, so ordinary exception and unwind paths continue at the original PE target. Faults taken exactly in a generated pad remain outside the verified asynchronous SEH boundary.

Set `WHISKY_EXPECT_IBT_LANDING_COUNT=391` when running `pe_loader_test` against the exact ACPI image to assert all five discovered relative switch-table transformations.

`preempt_notifier` is not a patchless fallback on the current target. Enabling it transitions a jump label used by `__schedule` and `finish_task_switch`, which modifies live Linux text. A future generic scheduler extension may be considered only after the no-patch translation path is exhausted and after a narrowly scoped design is presented for review.

### Windows userspace

The current NT syscall-dispatch tests exercise the kernel entry path. Running general Windows applications and native system processes through that path is a longer-term goal.

The long-term objective is for Windows userspace binaries to interact with this environment through the same NT contracts used on Windows, including process and thread management, virtual memory, object management, synchronization, registry operations, security, and I/O.

### Windows kernel mode

Whisky supports native execution of genuine Windows AMD64 kernel images within the Linux kernel environment. Windows kernel drivers execute directly as AMD64 machine code, without CPU interpretation or a virtualized Windows operating system.

The implementation includes:

- AMD64 PE32+ image loading, base relocation, and import resolution.
- Inter-image dependencies, forwarded exports, and imported data symbols.
- Microsoft AMD64 calling conventions and native driver entry-point execution.
- Driver and device object infrastructure.
- IRP dispatch and completion.
- NT kernel memory and pool interfaces.
- System threads and synchronization primitives.
- Interrupt request level semantics.
- Timers, DPCs, APCs, and work items.
- Structured exception handling and AMD64 stack unwinding.
- Selected Object Manager, Registry, security, HAL, ETW, and PnP interfaces.

These subsystems are at different stages of implementation and validation. Whisky does not boot a Windows kernel as a guest operating system; it implements the NT environment required by Windows binaries while retaining Linux as the underlying kernel.

### AMD64 structured exception handling

[`whisky_seh.c`](whisky_seh.c) implements selected AMD64 Windows exception and unwind behavior. It registers image and dynamic function tables, supports callback-based table lookup, and uses an unwind-history cache. The unwind decoder handles Windows unwind-info versions 1 and 2, chained records, epilogues, nonvolatile register pushes and saves, stack allocation, frame-register setup, XMM saves, and machine frames.

The implementation captures and restores AMD64 contexts, including validated `CONTEXT_EX` XSTATE data, dispatches exceptions through language handlers, and processes `__C_specific_handler` scope filters and termination handlers. Target and collided unwind paths are implemented.

The semantic fixture exercises dynamic table registration and rundown, malformed metadata, prologue and epilogue unwinding, chained records, scope filters and `__finally`, selected hardware exceptions, XMM state, and software raises.

This is a tested subset, not complete Windows SEH compatibility. Unsupported unwind operations and malformed metadata are rejected. If an exception is unhandled or an unwind cannot reach its target, the current kernel path panics rather than providing Windows-equivalent process recovery. The pushed exact-target update expands coverage for epilogues, chained records, and control-flow forms. Full Windows equivalence remains unverified. Full integrated SEH on the documented TCG configuration retains the recorded `0xe8044009` result.

### NT executive

The NT executive is central to Whisky's architecture. Its implementation is intended to provide coherent contracts across Windows userspace and kernel mode.

| Subsystem | Scope |
|---|---|
| Object Manager | Object namespaces, types, handles, references, and lifetime management |
| Memory Manager | Virtual memory, image mappings, pool allocation, and memory-management contracts |
| I/O Manager | Driver objects, device objects, IRPs, dispatch, and completion |
| Configuration Manager | Registry keys, values, and configuration services |
| Process and Thread Manager | Windows execution contexts and process/thread semantics |
| Security Reference Monitor | Tokens, security descriptors, and access-control semantics |
| Kernel Dispatcher | Synchronization, timers, wait operations, and execution-context management |
| Kernel Transaction Manager | Transaction-related infrastructure |
| HAL | Hardware abstraction interfaces |
| Plug and Play Manager | Device enumeration and lifecycle management |
| Power Manager | Power-related interfaces and device transitions |

The table describes the design scope. See [Current development status](#current-development-status) for tested behavior.

## Current development status

### December 28 source update

The loader extends image-owned callback handling to imported provider targets.
The import fixture builds providers with and without ENDBR entries to exercise
that path. The update also expands Timer2, DPC snapshot, MDL, and work-item
fixtures and fixes the dispatcher graph build to use its source in this checkout.

EFI runtime variable reads now back `NtGetEnvironmentVariableEx` and
`NtQueryEnvironmentVariableInfoEx`. The implementation gates calls on EFI
availability, privilege, IRQL, and service support, maps EFI statuses, and
publishes outputs through fault-safe copies. The Windows fixture checks
variable sizing, attributes, successful reads, missing variables, and query
information. The unavailable-runtime fixture checks
`STATUS_NOT_IMPLEMENTED` and untouched outputs. Both fixtures passed the
standalone lifecycle replay in native GS and translated FS on Linux
6.18.66-1-lts. Evidence is in
`/mnt/data2/whisky-lab/pshed-firmware-read/focused-fixed-2238.log` and
`focused-fixed-2243.log`. Each run records the same module and graph-test
hashes, a distinct fixture hash, successful entry and unload, and restored host
interrupt state.

Earlier Wdf01000 admission results below belong to their recorded source
snapshots. The current-source ordered replay records CNG entry success and
PSHED admission in native GS and translated FS, then stops at strict
`msrpc.sys` admission with 22 unresolved imports. PSHED admission does not
establish full runtime support. The replay details and next implementation
boundary are recorded below.

Persisted-state locations resolve through the native Registry redirection maps
for keys and files. Source identifiers, custom value names, defaults, cached
root absence, REG_SZ validation and buffer publication follow the target.
Defaults resolve without requiring their destination to exist. Focused tests
cover redirection, unterminated values, exact status/output behavior and repeated
access-fault cleanup. Both execution modes preserve integrated and processor
context regressions on stock Arch and LTS.

IRP extensions use the target 0x50-byte layout and compact propagation-code
storage. Activity allocation, tracked-offset callbacks, attribution, integrity
and copy-state propagation preserve target ordering and partial failure effects.
Reuse retains allocated storage and activity identity while clearing tracking
membership. Final release retires owned extension storage and public ownership
flags. Dedicated extension and propagation fixtures cover callback arguments,
access faults, signed offsets, caller-owned storage and reuse. Laboratory
allocation-failure tests verify each propagation stage independently.
Focused and integrated tests pass in both modes on stock Arch and LTS.

Debug-filter query and mutation share Registry-backed component masks, global
WIN2000 state and token privilege checks. Early high-IRQL changes survive lazy
Registry initialization. Debug-print return status follows the exact disabled-KD
path. Active kernel-debugger transport and debugger activation remain dependencies.

`MmGetPhysicalAddress` reads the authoritative host page tables, preserves byte
offsets and handles ordinary and large-page entries. The native low KUSER alias
and logical high KUSER address identify their existing shared backing page.
Focused PFN/MDL comparisons, IPI queries and integrated tests pass in both
execution modes on stock LTS 6.18.66 and four-level Arch 7.3.6-arch1-2.
Explicit large-leaf and concurrent-unmap stress remain unverified. The TCG CPU
exposes no CET capability, so these runs leave hardware CET enforcement untested.

The PTI aperture supports LA48 and LA57 through the same code path. Whisky
uses Linux’s active paging depth to select a canonical address and adds a
P4D table only when five-level paging is active. LA57 hosts can keep
five-level paging enabled. KUSER_SHARED_DATA keeps its fixed Windows
address and uses the fault fallback when the host cannot publish the
supervisor alias through an existing shared page-table path.

The `legacy_bitmap` reservation uses the active paging depth for its size.
LA57 bitmap runtime behavior remains unverified.

The archived active-order replay at the DMA bus-interface snapshot admitted genuine CNG and rejected Wdf01000 with nine unresolved `ntoskrnl.exe` imports in native GS and translated FS modes. That count predates later pushed shutdown, object-security, file CREATE, PnP eject, and SEH changes, so it does not describe the current pushed source. The current-source ordered replay on Linux 6.18.66-1-lts passes CNG `DriverEntry` and admits `PSHED.DLL` in native GS and translated FS. After implementing shared SID/security descriptor/string helpers, SList flush, selected ALPC port calls, thread alert, feature usage reporting, and token queries, strict `msrpc.sys` admission now stops on 22 unresolved imports spanning ALPC sections/connections, I/O completion, silo and process attachment, thread token operations, and WNF. The remainder of the ordered graph did not run. The five PSHED imports are exported, but the environment-variable HAL calls and hibernation-range call currently return conservative fallback statuses, WHEA event logging is dropped, and the error-source accessor exposes the internal configuration record. Those behaviors need target-backed validation before claiming PSHED runtime support. The previous standalone ACPI replay reported 16 unresolved `ntoskrnl.exe` imports and four from `WppRecorder.sys`. A preceding release passed genuine partmgr admission and `DriverEntry` in both modes with the exact kernel, HAL, WMILIB, and partmgr images. The attached disk-stack lifecycle remains open.

`IoOpenDriverRegistryKey` validates the service `Type` and opens
`Parameters` with the target access mask. Persistent state resolves
`DriverStatePath` through the shared Registry redirection map, then opens or
creates the `State` child. New state keys and redirected service leaves publish
their initial security descriptors with the key. Both modes verify missing
and malformed values, failure output preservation, the granted access mask,
handle closure, local and redirected state, and the state key owner, group
and inherited ACE flags. Per-open key-body tags and creation of missing
intermediate redirected ancestors remain open.

The nine-name Wdf01000 gate recorded at the DMA bus-interface snapshot was
`IoGetInitiatorProcess`, `IoRegisterLastChanceShutdownNotification`,
`IoRegisterShutdownNotification`, `IoRequestDeviceEject`,
`IoUnregisterShutdownNotification`, `ObOpenObjectByPointer`,
`PoFxCompleteDirectedPowerDown`, `ZwCreateFile`, and `ZwSetSecurityObject`,
all from `ntoskrnl.exe`. Later pushed source implements the shutdown
notification, pointer-open, and shared CREATE paths, and adds the PnP eject
path. Their presence in source does not establish that a current strict WDF
replay resolves those imports or admits Wdf01000.

The shutdown notification implementation retains device references, delivers
ordinary notifications before last-chance notifications in LIFO order,
waits for pending completion, and removes matching registrations on
unregister or device deletion. Focused LTS fixtures cover duplicate
registration, dispatch failure, cancellation from a live callback, allocation
failure, and reference release in native and translated modes. Filesystem
shutdown queues and ancillary registration ETW remain open.

`ObOpenObjectByPointer` creates typed kernel handles with the requested
access checks, and handle-based security updates publish the tested DACL
changes. Focused fixtures cover access grants and denial, wrong object type,
cleared failure output, invalid or closed handles, descriptor errors, and
DACL updates in both modes. Supplied access-state audit bookkeeping,
type-specific open callbacks, and advanced security auditing remain open.

The shared file CREATE path carries disposition, options, attributes, share
access, allocation size, and captured EA data through IRP dispatch. Focused
native and translated fixtures cover six dispositions, pending completion,
malformed EA entries, dispatch failure, output-fault rollback, and cleanup
after handle-publication failure. Full CREATE security context,
filesystem-relative handles, and reparse continuation remain open.

The PnP eject path queues orderly work for a PDO and performs removal through
the device stack. Focused native and translated eject and bus fixtures passed
with clean unloads. This does not establish a complete attached storage
lifecycle or physical device handoff.

`IoGetDmaAdapter` sends the version-1 `GUID_BUS_INTERFACE_STANDARD` request
through the referenced PnP stack, calls the provider's `GetDmaAdapter`, and
releases the returned interface reference. Both modes exercised a missing
provider, description normalization, pending completion, provider detachment
and an injected interface-IRP allocation failure. Shared PnP enumeration now
captures the bus GUID, legacy interface type, bus number and device address.
Physical DMA adapter operations, map-register ownership and Linux DMA/IOMMU
backing for claimed PCI functions remain open.

The 19041.2965 `IoCreateArcName` export takes a device object and returns the status from its device-control and ARC-link work. Target disassembly confirms storage-number, geometry and extended-layout requests, a 4 KiB initial layout buffer, pending completion, and a retry on `STATUS_BUFFER_TOO_SMALL`. The Whisky registration is keyed by device object, shared by concurrent callers and removed during device teardown. The controlled native and translated fixture covers successful and pending replies, short geometry, failed storage-number requests, layout-buffer retry, repeat calls and device deletion. Actual Linux disk backing and its geometry and partition layout remain unconnected, so the fixture does not establish a real storage handoff.

`PsUpdateComponentPower` uses the target's process, operation and 64-bit amount arguments. The exact target reads `EPROCESS.EnergyContext` at offset `0x8e8` and returns before consuming the other arguments when that pointer is null. The cold-boot Whisky process model leaves it null, and the null-process System-process case is covered. Non-null energy contexts and component accounting are not implemented because Whisky does not create those contexts.

The current integrated nested-migration and activity/ETW fixtures pass in both modes. The integrated SEH run returns the known TCG status `0xe8044009` in both modes and unloads cleanly. The vector-prefix fixture now accepts the expected translated FS prefix as well as native GS while retaining its VEX payload check.

The stock LTS 6.18.66-1-lts replay passed nested migration, timer interrupt,
CPU hotplug and SEH restore in native and translated modes. Stock Arch
7.3.6-arch1-2 was build-tested. These runs used exact Windows 10 19045.2965
images and the active SYSTEM snapshot.

| Artifact | SHA-256 |
|---|---|
| `whisky_ntmm_core.c` | `cd7312b36bbaaf8df4114d905b757ba77e201d2e201514f738e46903ff305837` |
| LTS `whisky_ntmm.ko` | `bfdf3f31fc1845a9d414603c5386b8a1e2da411463f8d026672fbdab83fb9c56` |
| `driver_graph_test` | `e55a23cef7c99a83a674cb40abc998f3cea1db803992344e1e94287605d84d02` |
| `driver_registry_key_semantic_test.sys` | `4e8a13fa02cf851d923b8f5e90280ffa38814b2c7ae1b25423ea129b8642b83f` |
| `dma_interface_semantic_test.sys` | `8c0da7a422bb029275e7be625f26f5bfbc5f2767dde2892dc76cb4ce75e3d50c` |
| `ntoskrnl.exe` | `eace65a06bab6b67461ed29783cde9367c3ddd2a31b2594c59d22d77460d4f4b` |
| `Wdf01000.sys` | `6ec1b4b6da86876590b869ffca093a8630b185a1ab502c3e6495055fcd89fb10` |

`IoAllocateErrorLogEntry` and `IoWriteErrorLogEntry` implement the measured
19041.2965 header, quota, reference and queue ownership contract. The staged
Registry `Services\\EventLog\\Start` value controls the cached disabled state.
Only a DWORD whose first value is 4 disables logging. Missing and malformed
values leave it enabled. When no `Eventlog-System` NT trace session exists,
records remain queued for retry and are released during module teardown.
Focused native/translated cases cover enabled, disabled, missing and extended
DWORD values. Trace-session lifecycle and real event delivery remain open.


`NtClose` selects the native thread's PreviousMode. Public Nt/Zw closes
honor handle protection, and `ObSetHandleAttributes` publishes shared inheritance
and protection flags. Private rollback and process rundown retire their owned
handles. Focused tests cover pseudo handles, kernel-handle decoding, tagged
handles, Boolean normalization, access-fault recovery and mode preservation.
Protected KernelMode closes produce the target `0x93` bugcheck.

Executive and I/O work items share priority queues and persistent NT worker
contexts. `ExTryQueueWorkItem` reserves preallocated admission storage for an
available worker and preserves both caller links on direct handoff. Rejection
preserves caller ownership. Ordinary dequeue clears Flink. Callback and device
references survive self-free, and blocked callbacks can trigger additional
prepared workers to deliver queued work. PnP and power producers stop before
shared-pool draining and namespace teardown.

The `ex-work-item-semantic-test` fixture covers detailed access faults and
validation precedence, stale Blink, read-only direct handoff at DISPATCH_LEVEL,
shared Executive/I/O backlog delivery, self-requeue, both I/O callback forms,
self-free and identity across waits. Its `EX_WORK_ITEM_TEST_CFLAGS` accepts
`-DWHISKY_TEST_WORKER_EXIT_IRQL` and `-DWHISKY_TEST_WORKER_EXIT_APC` for
intentional worker-exit bugchecks. Worker retirement timing and per-NUMA pool
placement remain unverified.

Feature-configuration change registrations use complete target subscription
layouts, asynchronous shared workers, optional change-stamp comparison and
rundown through queued and active callbacks. Image teardown retires retained
registrations. Both-mode tests cover callback context, nested registration,
immediate unregister, output faults and canonical `ExGetPreviousMode` reads.
Runtime feature-configuration update services and session-mapped callback images
remain outside the verified feature scope.

The target CRT uppercase, secure-copy, tokenization and unsigned-conversion
routines have focused normal and fault-path tests. Their access-fault tests
exposed a shared import-boundary context defect. Caller snapshots now preserve
PE stack/frame registers and floating state for host-raised exceptions, with
abandoned-record retirement on unwind. Both modes pass repeated faults beyond
256 records, nested-filter faults, migration, timer-interrupt and CPU hotplug
profiles. In-routine fault retry remains unverified. Integrated regressions
retain the recorded full-SEH TCG `0xe8044009` limitation.

Zw services temporarily set the native thread's PreviousMode to KernelMode
and restore it on return. Nt system-information calls preserve caller mode.
Runtime-resolved Executive routines use persistent ROX gateways with the same
caller capture as static imports. Focused tests cover callback-visible mode,
nested and sleeping callbacks, internal RTL-to-Zw calls, error restoration,
case-sensitive ANSI lookup and pointer use after the requesting PE unloads.
The `service-context-semantic-test` build target provides the focused fixture.
Its `SERVICE_CONTEXT_TEST_CFLAGS` accepts `-DWHISKY_TEST_PUBLISH_GATEWAY` and
`-DWHISKY_TEST_CONSUME_GATEWAY` for a publisher followed by a consumer while
the module stays loaded.
Separate per-import exception contexts support recursive host-origin faults
without retaining captured CONTEXTs on every dispatch stack frame. Both modes
pass four-level nested faults across 280 repeated runtime calls. General
unbounded exception nesting remains constrained by the host task stack.

Hvi detection and feature queries follow exact CPUID interface predicates and
preserve complete 16-byte outputs, ordered stores and output access faults.
Both-mode PE tests and controlled CPUID cases cover the implemented branches.
The AMD64 write-buffer export follows the exact target's return-only body.
Actual Hyper-V hardware execution remains unverified.

Processor stalls use the host's NMI-safe raw clock and a PAUSE loop with
target conversion and rounding. Both-mode tests check timing, IRQL, CR8 and
IF through raised levels, disabled interrupts and all-CPU IPI callbacks.
Hardware NMI injection of this path remains unverified.

Registry-backed calendar conversions cover complete TIME_FIELDS validation,
positive and negative leap records, paired inverse mapping and retained-key
notification lifecycle. Both-mode PE fixtures and independent arithmetic tests
verify the implemented conversion and Registry behavior. Loader/RTC clock
calibration and live leap-clock integration remain unverified.

Device-NUMA queries consume native devnode state and actual Linux PCI/ACPI
associations, preserving multi-node failure behavior for unspecified affinity.
HAL processor-ID queries use persistent host APIC identity across ordinary CPU
offline/online transitions. Native tests compare CPUID in IPI callbacks and
exercise genuine HAL forwarding, validation and access faults on two nodes.
Cold-boot tests verify untouched-output NOT_FOUND for never-started processors.
Physical CPU replacement races remain unverified.

Development currently prioritizes genuine Windows kernel driver execution and correct NT executive semantics as foundations for broader Windows compatibility.

Whisky executes genuine Windows AMD64 kernel binaries. The current Windows 10 19045.2965 active-order replay completes CNG `DriverEntry` in native GS and translated FS on stock Linux 6.18.66-1-lts, then strictly rejects MSRPC with 18 unresolved imports. I/O completion APIs and `ZwQueryWnfStateData` now resolve. The completion fixture passes in both modes with clean unload, covering empty-queue timeout, packet post/dequeue, invalid handle, and unsupported object attributes. The WNF query fixture passes in both modes for unsupported explicit scope and a missing state. A registered WNF state success case remains untested. ACPI and PCI device start remain beyond the MSRPC gate. WDF is staged as a provider but its strict admission and `DriverEntry` remain unverified. The preceding release passed genuine partmgr strict admission and standalone `DriverEntry` in both modes. Integrated nested migration and affinity fixtures pass in both modes. Full integrated SEH retains the TCG `0xe8044009` result.

The kernel secure formatter supports Microsoft AMD64 variadic arguments, counted strings, and target buffer-failure behavior. The reference CP1250 best-fit mapping is shared with RTL string conversion. Other active ANSI code pages require NLS integration.

Processor-index and group-affinity queries share persistent processor identities. DPC importance preserves queued positions and controls insertion order. Guarded mutexes use the target FAST_MUTEX-compatible 0x38-byte representation and shared safe, unsafe and try-acquire paths. Contention and mixed guarded/fast callers have focused coverage. Complete AutoBoost and priority-inheritance integration remain open.

Power requests retain a reserved IRP stack slot through requester completion. The Executive serializes set and query requests per device, defers pageable dispatch at DISPATCH_LEVEL, and shares the normal IRP cancellation path. PoFx registrations own a reusable packet with two queued set-power requests. Both execution modes cover concurrent requests, wait-wake flags, cancellation, device removal, allocation failure, and Registry-backed watchdog timing. Platform suspend and resume integration and watchdog crash-dump delivery remain open.

Assigned line interrupts use a native multi-line facade, complete vector-property records and persistent per-CPU KINTERRUPT objects. Registration owns image and device references through handler rundown and rolls back partial connection and output-publication failures. Independent two-line PE ISR fixtures verify all six CPUs, supplied and allocated locks, synchronization, native stack limits, SSE preservation and disconnect in both modes. Firmware interrupt authorization follows the PDO's assigned SCI resource and is revoked during removal. Passive and message interrupt registration, higher-priority nesting, physical routing notifications and PCI interrupt handoff remain incomplete.

Earlier builds reached ACPI and PCI DriverEntry, PCI-root AddDevice and StartDevice, resource filtering and assigned-function enumeration. A relinquished guest display completed PCI's genuine synchronized configuration probe and received a native PDO with target-derived instance Registry state. Linux-owned PCI functions appear through separate native bridge PDOs with actual identity, topology and read-only physical configuration access. Explicit ownership gates physical writes. Focused handoff testing verifies bridge removal and Linux driver reattachment.

Shared PnP identity publication implements capability capture, globally unique and parent-relative instance IDs, persisted parent prefixes and Registry properties. Native root reporting and Registry-backed root PDO enumeration pass an independent AddDevice/StartDevice/property fixture. These batches preserve integrated SEH, DPC, Registry and genuine partmgr lifecycle regressions. Ordered boot graph work includes `msisadrv.sys` and `vdrvroot.sys`. Complete downstream resource arbitration, functional Linux bridge adapters, DMA/IOMMU handoff, per-function handback on an active root and full graph removal remain incomplete.

`IoInvalidateDeviceState` now queues target `IRP_MN_QUERY_PNP_DEVICE_STATE`
processing for started devnodes. The tested slice covers state-bit publication,
failed-query preservation, device-usage Registry properties and notifications,
resource-interface ownership and copied resource-list replacement. Focused
native/translated fixtures and the integrated Arch regression pass. Problem-code
subtree transitions, Configuration Manager event delivery and reset-removal
handling exposed by other query-state masks remain incomplete.

| Component | Status |
|---|---|
| AMD64 PE image loading | Demonstrated |
| PE relocation and import resolution | Demonstrated |
| Multi-image dependency resolution | Demonstrated |
| Native Windows kernel-mode execution | Demonstrated |
| Windows `DriverEntry` execution | Demonstrated |
| Driver and device object creation | Demonstrated |
| Kernel-integrated NT syscall dispatch foundation | Demonstrated |
| NT executive implementation | In active development |
| IRP dispatch and completion | Partial implementation |
| Registry infrastructure | Partial implementation |
| Kernel synchronization and execution semantics | Partial implementation |
| AMD64 SEH and unwinding | Tested subset passes exact-target semantic and integrated regression fixtures; broader equivalence remains unverified |
| HAL infrastructure | Partial implementation |
| PnP and power management | BusRelations reconciliation, focused child removal, and bounded eject/device-stack fixtures pass. Native devnode/DRIPS contracts pass focused and integrated tests. PCI root interface passes bounded focused tests. Resource assignment, attached storage lifecycle, and complete teardown remain incomplete |
| General Windows userspace compatibility | Incomplete |
| General Windows driver compatibility | Incomplete |

### Driver initialization

Recorded tests have verified selected initialization or integration paths for `null.sys`, `tm.sys`, `clfs.sys`, and `partmgr.sys`, along with the HAL/TTM path used by `acpi.sys`. Runs with the reference media also exercised PCI's class-`0x6B` query and range-list setup. Other drivers examined during development include `hwpolicy.sys` and `afd.sys`.

These tests cover specific entry points and lifecycle steps. Full ACPI/PCI graph teardown and end-to-end driver functionality remain open.

### Semantic validation

Whisky includes dedicated Windows-target semantic fixtures and regression tests covering memory management, pool allocation, exception handling, object management, registry operations, synchronization, I/O, HAL, TTM, and PnP behavior. Development aims to reproduce the selected Windows compatibility target rather than introduce arbitrary success paths to allow a particular driver to initialize.

A recorded integrated NT executive run passed Registry query and mutation semantics, RTL bitmap and range-list behavior, ETW lifecycle, PnP interface replay and rundown, target-device relation callbacks, GS translation and PRCB identity fixtures, SEH lookup and unwinding, IRP completion and cancellation, pool and section contracts, Object Manager access, shared-handle lifetime, and syscall-dispatch restoration. That baseline predates later dependency, CREATE, and BusRelations changes. A separate RTL string fixture build completed, and its image-unload check returned `EBUSY`.

A historical HAL/TTM run passed with the genuine `partmgr.sys` lifecycle and clean image and module teardown. The fingerprints below identify the source and module used for that run.

The class-0 `ZwQuerySystemInformation` fixture checks the exact 0x40-byte size, page size at offset 0x08, current processor-group affinity mask at 0x30, one-byte population count at 0x38, and untouched reserved padding. The six-vCPU guest exercises processor group zero. Those prior passes predate the current ACPI/PCI dependency and BusRelations changes.

<details>
<summary>Verified Windows media and TTM source fingerprints</summary>

The verified guest set uses Windows 10 19045.2965 media and the matching 19041.2965 kernel image. The historical TTM run used the following fingerprints.

| Artifact | SHA-256 |
|---|---|
| Core source | `5d78a11688764a8dd5e760f37b4155ef45a25c5927da3397e74003512d69996f` (historical TTM source, not current) |
| Guest module | `615239edd045e88fdd8369ddea5ac2a1884fb0458728156fcebcfe5e0210e1ba` (historical TTM build, not current) |
| Target kernel | `eace65a06bab6b67461ed29783cde9367c3ddd2a31b2594c59d22d77460d4f4b` |

</details>

## Windows compatibility target

| Property | Target |
|---|---|
| Operating system | Windows 10 |
| Version | 22H2 |
| Architecture | AMD64 |
| OS build | 19045.2965 |
| `ntoskrnl.exe` version | 10.0.19041.2965 |
| UUP Dump identifier | `baa6fbf9-7467-4ffa-8a30-289aad2d9aa5` |
| Official installation media | [Microsoft Windows 10 ISO](https://www.microsoft.com/en-us/software-download/windows10ISO) |

The Windows 10 22H2 media supplies the reference binaries and test data. The OS build identifies the Windows release, while the file version identifies the specific kernel binary used by tests. Test results apply to the stated binaries and configurations.

## Repository structure

The repository contains the current kernel-integrated Whisky implementation, its supporting userspace tools, and its test infrastructure.

| Component | Purpose |
|---|---|
| [`whisky_ntmm_core.c`](whisky_ntmm_core.c) | Main NT implementation and Linux kernel integration |
| [`whisky_ntmm.h`](whisky_ntmm.h) | Userspace-facing control ABI and shared definitions |
| [`whisky_seh.c`](whisky_seh.c) | Structured exception handling and unwind support |
| AMD64 assembly sources | Architecture-specific execution support |
| Linux-host probes | Runtime verification of the compatibility infrastructure |
| Windows-target fixtures | Semantic verification of selected NT interfaces |
| Makefile and CMake configuration | Build infrastructure |
| [`scripts/`](scripts/) | Windows environment preparation and supporting utilities |
| [`logos/`](logos/) | Project logo and branding assets |

The included `.def` files define import sets used by locally compiled Windows-target fixtures. They are not proprietary Windows binaries.

## Preparing the Windows environment

Whisky requires genuine Windows system files for integration tests and native Windows binary execution. The repository does not distribute proprietary Windows executables, DLLs, drivers, PDB files, installation images, or registry data.

Users must obtain the required files from a Windows installation or installation image that they are authorized to use.

### Downloading the Windows installation ISO

The Windows ISO preparation script uses the designated UUP Dump release to download and assemble the required Windows installation image.

```sh
bash scripts/download-windows-iso.sh
```

[Windows 10 22H2 build 19045.2965 AMD64 on UUP Dump](https://uupdump.net/selectlang.php?id=baa6fbf9-7467-4ffa-8a30-289aad2d9aa5)

The download script is pinned to this identifier and validates the title, build, and architecture before downloading. Do not silently substitute another Windows release when reproducing build-specific compatibility results.

#### Alternative: official Microsoft installation media

If historical UUP packages are no longer available on Microsoft's servers, the required installation image may also be available directly from [Microsoft's Windows 10 ISO download page](https://www.microsoft.com/en-us/software-download/windows10ISO).

Select Windows 10 22H2 and the 64-bit (AMD64) architecture. The reference installation media corresponds to the May 2023 build **19045.2965**. Microsoft may change the media it serves; verify that the downloaded image matches the intended build.

The table lists the known SHA-256 checksums for the reference media.

| Language | SHA-256 |
|---|---|
| English (x64) | `a6f470ca6d331eb353b815c043e327a347f594f37ff525f17764738fe812852e` |
| Polish (x64) | `96aad9e4b20b6e3f5fea40b981263e854f6c879472369d5ce8324aae1f6b7556` |

### Extracting the required Windows files

The extraction script accepts the ISO produced above or a previously extracted `install.wim` or `install.esd`. It checks the image metadata for Windows 10 22H2 build 19045.2965 AMD64, extracts the selected image under `windows/C/Windows`, then copies the required PE inputs into `windows/files`.

These include `ntoskrnl.exe`, `hal.dll`, `ntdll.dll`, `PSHED.DLL`, `wmilib.sys`, `partmgr.sys`, `acpi.sys`, `WppRecorder.sys`, `Wdf01000.sys`, `isapnp.sys`, `null.sys`, and `hwpolicy.sys`. The storage continuation set includes `Classpnp.sys`, `disk.sys`, `pciidex.sys`, `pciide.sys`, `cng.sys`, `spaceport.sys`, `intelide.sys`, `volmgr.sys`, `volmgrx.sys`, and `mountmgr.sys`. PCIIDEX is staged as an import provider when required by PCIIDE. It is not loaded as a service unless the active SYSTEM hive registers it. CNG is a Start=0 `Core` service in the Windows 19045.2965 SYSTEM hive and must run before Spaceport because Spaceport imports BCrypt functions from `cng.sys`. In the exact target, `SkIsSecureKernel` returns `STATUS_NOT_IMPLEMENTED`; CNG interprets that failing NTSTATUS as the non-secure-kernel path. The extractor also copies `Windows/INF/errata.inf` to `windows/files/INF/errata.inf` for the NT Executive Metrics catalog.

```sh
bash scripts/extract-windows-files.sh \
  --iso windows/Windows-10-22H2-19045.2965-amd64.iso
```

To use installation media without the downloader's sidecar metadata, extract its `install.wim` or `install.esd` and pass the image directly. The extractor validates the image's version and architecture.

```sh
bash scripts/extract-windows-files.sh \
  --image /path/to/install.wim
```

The extractor records the staged file hashes in `windows/files/MANIFEST.txt`.

### Preparing driver graph tests

The driver graph test can exercise `partmgr.sys`, ACPI, PCI, or the combined ACPI/PCI graph. The standalone ACPI form takes `WppRecorder.sys`. The PCI and combined forms take both `WppRecorder.sys` and `PSHED.DLL`. Pass `windows/C/Windows` as the Windows root. Run `./driver_graph_test` without arguments for the accepted argument order.

For driver graph tests requiring Registry values, `scripts/registry_hive_snapshot.py` reads `Select\Current` and exports `Select`, the selected `ControlSetNNN\Control`, and that control set's `Services` branch into the test's `WHR2` snapshot format. It maps the selected control-set paths to `CurrentControlSet` and includes key last-write timestamps. Older `WHRG` snapshots remain readable. The exporter requires the Python `hivex` module.

```sh
python3 scripts/registry_hive_snapshot.py \
  windows/C/Windows/System32/config/SYSTEM \
  windows/files/system.whr2
```

On the Windows 10 19045.2965 reference hive, `Select\Current` is 1, so the exported service configuration comes from ControlSet001. Its `ServiceGroupOrder` places WdfLoadGroup before Boot Bus Extender, followed by System Bus Extender and SCSI miniport. The Boot Bus Extender tag order begins with AcpiEx (tag 7), then msisadrv (tag 2), isapnp and PCI (tag 3), and vdrvroot (tag 4). partmgr and PDC are also boot-start members of that group without a `Tag` value. Equal tags and untagged entries require the selected hive's actual service enumeration and runtime PnP dependencies to establish their effective order.

The driver graph test compiles the extracted `errata.inf` in userspace into Whisky's versioned `WEM1` Executive Metrics representation before passing it to the kernel. The kernel validates and loads that representation, registers Whisky-local kernel callback implementations, and evaluates rules using registered providers. It does not parse the text INF. The PE loader checks the loaded `ntoskrnl.exe` CodeView GUID and age against the expected Windows 10 kernel identity when loading the matching kernel callback descriptors.

After [building and loading the module](#linux-kernel-module) in the test environment, build the graph test and pass the Registry snapshot as the final argument to the `partmgr.sys` example.

```sh
make driver-graph-test
sudo env WHISKY_EM_DATABASE=windows/files/INF/errata.inf \
  ./driver_graph_test windows/files/System32/ntoskrnl.exe \
  windows/files/System32/hal.dll \
  windows/files/System32/drivers/wmilib.sys \
  windows/files/System32/drivers/partmgr.sys \
  windows/C/Windows windows/files/system.whr2
```

Refer to the scripts for their arguments, dependencies, and output configuration. Downloaded and extracted Windows materials must remain outside version control.

## Dependencies

Depending on the components being built, Whisky requires:

- An AMD64 Linux system and a configured Linux kernel build tree.
- GNU Make.
- GCC or a compatible native C toolchain.
- Clang and LLVM linker/library tools, including `lld-link` and `llvm-lib`.
- CMake 3.20 or newer for the optional CMake workflow.
- DKMS for DKMS-managed kernel module installations.
- QEMU for isolated development and testing.
- Python `hivex` bindings for Registry snapshot export.
- Additional dependencies required by the Windows environment preparation scripts.

## Building

### Linux kernel module

Build the module against the intended Linux kernel:

```sh
make KDIR=/lib/modules/$(uname -r)/build
```

An alternative configured kernel build directory can be supplied through `KDIR`. The module must be built against the kernel on which it will be loaded.

Run probes that open `/dev/whisky_ntmm` only after loading a module built for the running kernel in the disposable test guest. This snapshot rejects a bare module load because supervisor IBT policy selection is required.

The default build panics on an NT bugcheck. A build with `BUGCHECK_PANIC=0` spins at that point and can leave the test guest stuck.

### Linux-host probes

```sh
make probe-test \
     nt-dispatch-test \
     pe-loader-test \
     provider-graph-test \
     driver-graph-test \
     dispatcher-graph-test
```

### CMake

The optional CMake workflow builds the kernel module and the `probe_test`, `nt_dispatch_test`, and `pe_loader_test` executables. Use the Makefile for the other probe and fixture targets.

```sh
cmake -S . -B build -DKDIR=/lib/modules/$(uname -r)/build
cmake --build build
```

### Windows-target semantic fixtures

The Makefile uses Clang and LLVM to build AMD64 Windows semantic fixtures. The following targets include the updated PE import and Timer2 fixtures.

```sh
make seh-semantic-test
make rtl-bitmap-semantic-test
make handle-close-semantic-test
make ex-work-item-semantic-test
make feature-notification-semantic-test
make module-import-ibt-test
make timer2-semantic-test
make efi-environment-semantic-test
```

The EFI target builds available-runtime and unavailable-runtime PE fixtures.
The runtime replay result is recorded above.

The fixture recipes invoke `clang`, `lld-link`, and `llvm-lib` from `PATH` and target `x86_64-pc-windows-msvc`.

Generated `.obj`, `.lib`, and `.sys` files are build artifacts and should not be committed.

## Testing

Whisky's kernel-mode infrastructure is experimental and should initially be tested in a disposable Linux environment.

Development tests use QEMU to isolate a Linux guest. Inside that guest, Whisky loads the Windows test binaries into the Linux execution environment. The guest operating system is Linux.

### Test infrastructure

| Test | Purpose |
|---|---|
| `probe_test` | Memory-management infrastructure |
| `pe_loader_test` | PE image handling and metadata validation |
| `provider_graph_test` | Image dependencies, import-provider relationships, and callbacks returned by provider images |
| `timer2_semantic_test.sys` | Timer2 callback delivery, periodic firing, and cancellation |
| `dpc_snapshot_test` and `dpc_snapshot_semantic_test.sys` | Host and Windows-target checks for DPC snapshots and processor context |
| `driver_graph_test` | Driver dependencies and initialization for `partmgr.sys`, ACPI, and PCI paths |
| `driver_registry_key_semantic_test.sys` | Driver Parameters access and handle lifetime, state redirection and security on new Registry keys |
| `dma_interface_semantic_test.sys` | Bus-interface query, provider reference lifetime and DMA adapter negotiation |
| `shutdown_notification_semantic_test.sys` | Ordered device shutdown notification delivery, unregister, cancellation, and teardown |
| `object_security_semantic_test.sys` | Typed pointer opens, kernel-handle access, descriptor validation, and handle-based DACL updates |
| `irp_semantic_test.sys` | IRP and file CREATE dispositions, EA capture, completion, and output rollback |
| `pnp_eject_semantic_test.sys` | Focused orderly PnP eject and device-stack removal behavior |
| `dispatcher_graph_test` | NT dispatcher integration |
| `nt_dispatch_test` | NT dispatch and executive integration, including Registry, ETW, PnP, SEH, IRP, pool, section, Object Manager, syscall-dispatch, processor migration, nested callback migration, and CPU hotplug regressions |
| `hal_query_semantic_test.sys` | HAL information classes, power-memory storage, SleepStudy helper, and TTM terminal and queue contracts |
| `pnp_target_relation_test.sys` | Target-device relation IRP dispatch, callback delivery, unregister, and teardown |
| `rtl_bitmap_semantic_test.sys` | Rtl bitmap hint/wrap semantics, range lists, RunOnce, and extended system information queries; loaded by `nt_dispatch_test` |
| `handle_close_semantic_test.sys` | PreviousMode-sensitive close, kernel and pseudo handles, shared protection/inheritance flags, and fault recovery |
| `feature_notification_semantic_test.sys` | Feature callback context, queued/active rundown, faults and PreviousMode |
| `ex_work_item_semantic_test.sys` | Worker admission, priority-queue ownership, blocked-backlog delivery, I/O callback self-free, and worker-exit invariants |

Some tests require genuine Windows system files, including `ntoskrnl.exe`, `hal.dll`, `ntdll.dll`, `PSHED.DLL`, and selected Windows drivers. The combined driver graph requires an exported Registry snapshot. The standalone PCI and `partmgr.sys` forms accept it as an optional input. The test accepts `WHR2` and legacy `WHRG` snapshots.

Build `rtl_bitmap_semantic_test.sys` with `make rtl-bitmap-semantic-test` before running `nt_dispatch_test`. The fixture covers selected bitmap hint and wraparound cases, range-list conflicts, RunOnce success/failure behavior, and extended system information queries. It does not establish full Windows conformance.

### Reproducing results

Runtime test reports should identify:

- The exact Whisky commit.
- The Linux kernel release and relevant configuration.
- Compiler and toolchain versions.
- The Windows compatibility target and relevant Windows image hashes.
- The test command and configuration.
- Expected and observed results.
- Known limitations and untested paths.

A successful compilation or fixture link does not establish runtime compatibility. A successful driver initialization does not establish unrestricted driver functionality.

## Linux kernel compatibility

Whisky relies on Linux kernel implementation details that may vary between kernel releases and configurations.

Linux kernel versions used during development include:

- `6.18.66-1-lts`
- `7.3.6-arch1-1`

Build compatibility and runtime compatibility are distinct. Not every milestone has been validated against every listed kernel. Support for additional Linux kernel versions will evolve alongside the implementation; compatibility with arbitrary Linux kernels is not currently guaranteed.

## Reverse engineering and development methodology

Reverse engineering Windows NT is central to Whisky's development. The project reconstructs NT executive contracts, native interfaces, internal data structures, and execution semantics from genuine Windows binaries and reimplements them within the Linux environment.

Implementation decisions are grounded in:

- Disassembly and control-flow analysis of Windows binaries.
- Analysis of documented and undocumented NT interfaces.
- PDB debugging symbols and type information.
- Reconstruction of internal data structures and subsystem interactions.
- Analysis of exported functions, imported data, and internal routines.
- Observed Windows runtime behavior.
- Reproducible semantic fixtures and integration tests.
- Execution of genuine, unmodified Windows binaries.

The primary reverse-engineering target is Windows 10 22H2, AMD64, build 19045.2965.

Whisky aims to reproduce actual Windows NT semantics, including parameter interpretation, state transitions, synchronization requirements, object lifetime, memory ownership, error handling, and observable side effects. The project prioritizes semantic correctness over artificially advancing execution through incomplete implementations.

Reverse-engineered findings must be distinguished from assumptions. Imported functions must not merely return success when their callers depend on actual side effects. Incomplete functionality must remain explicitly identified.

## Limitations and safety

Whisky is experimental systems software. Windows kernel drivers executed through Whisky run with kernel privileges within the Linux execution environment. Whisky does not currently constitute a security sandbox for arbitrary Windows binaries.

> [!WARNING]
> Defects in Whisky or supplied Windows drivers may cause kernel panics, memory corruption, data loss, or other system failures. Use a disposable Linux testing environment and trusted Windows binaries.

The project currently does not provide complete NT executive semantics, general Windows application compatibility, unrestricted Windows driver functionality, or production-ready stability. Internal interfaces and implementation details remain subject to change.

## Contributors

<table>
  <tr>
    <td align="center" width="150">
      <a href="https://github.com/cyber-wojtek">
        <img src="https://github.com/cyber-wojtek.png?size=160" width="80" height="80" alt="cyber-wojtek"><br>
        <strong>cyber-wojtek</strong>
      </a><br>
      <sub>Project creator &amp; maintainer</sub>
    </td>
    <td align="center" width="150">
      <a href="https://github.com/retroman464">
        <img src="https://github.com/retroman464.png?size=160" width="80" height="80" alt="retroman464"><br>
        <strong>retroman464</strong>
      </a><br>
      <sub>Small Contributor</sub>
    </td>
  </tr>
</table>

See also the [GitHub contribution history](https://github.com/cyber-wojtek/Whisky-NT/graphs/contributors).

## Contributing

Contributions to NT compatibility, native execution, Linux integration, executive semantics, driver infrastructure, testing, documentation, and reproducibility are welcome.

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and contribution guidelines and [SECURITY.md](SECURITY.md) for security considerations and vulnerability reporting.

## Support Whisky-NT

Whisky is an independent open-source project. Supporting its development helps cover reverse engineering, AI-assisted development and API costs, testing infrastructure, and the ongoing work of reconstructing Windows NT semantics on Linux.

If you find the project interesting, consider [starring the repository](https://github.com/cyber-wojtek/Whisky-NT/stargazers) or [supporting development through Zrzutka.pl](https://zrzutka.pl/en/z/Whisky-NT-GitHub-Readme). Contributions, technical feedback, and sharing the project are also greatly appreciated.

[![Support Whisky-NT on Zrzutka.pl](https://img.shields.io/badge/Support%20Whisky--NT%20%C2%B7%20Zrzutka.pl-C53680?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://zrzutka.pl/en/z/Whisky-NT-GitHub-Readme)

## Licensing

Whisky's source code is distributed under GPL-2.0, subject to the licensing and attribution information supplied with individual components. See [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md).

Proprietary Windows system files are not included in this repository.
