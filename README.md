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

### January 1, 2027 executive and storage update

The current source preserves native GS, translated FS and enforcing supervisor
IBT on the tested stock Linux configuration. The executive now retains native
process address-space identity, quota owners and system-thread module references
through their actual retirement boundaries. Default quota accounting follows the
four target entries, including return spill and exhaustion. Private quota blocks,
SID sharing, growth callbacks and working-set resident/commit policy remain open.

Paged pool uses an owned 16 TiB virtual range with separate guard pages. Physical
pages are allocated on demand. Each allocation keeps its virtual claim and page
ownership through publication failure, deferred release and page-table removal.
Unexpected foreign entries retain ownership until restoration; synchronous
all-CPU TLB invalidation precedes backing release and address reuse. The virtual
reservation is not a guarantee of physical memory availability. Nonpaged capacity
and the remaining MM policy are separate unfinished dependencies.

The production synchronization also preserves shared configuration information,
power-watchdog queries, buffered partition-table reads, and the existing storage
accounting and paging-file ownership interfaces. Configuration identity, normal
and failed partition I/O, absent-owner status precedence, watchdog transitions,
and pool regressions passed twelve PE lifecycles across both execution modes.
The shared host contracts pass GCC and Clang with AddressSanitizer and
UndefinedBehaviorSanitizer, including retained parents, stale IDs and rundown.
Positive storage-manager ownership tests remain scoped separately from the
absent-owner PE tests; actual paging-store integration is unfinished.

Verification uses an isolated EFI Q35 guest on stock Linux 6.18.66-1-lts, three
CPUs, LA48 and enforcing legacy_bitmap. Native and translated runs check clean
unload and restoration of supervisor CET state. Disposable instrumentation,
synthetic launch issuers and local lab artifacts are kept outside the production
source distribution. Permanent semantic fixtures and offline validators remain.

Ordered boot remains behind the outstanding executive audit, independent second
audit, authenticated authority/ETW, secured-VAD, PnP and MM requirements. Earlier
dated checkpoints below describe their own revisions and test environments.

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
snapshots. The 2026-12-29 ordered replay completed CNG entry and the
MSRPC and CEA provider initializers in both processor modes. Strict admission
then stopped at Classpnp with seven unresolved imports. The separate MSRPC PE entry
control returned STATUS_NOT_IMPLEMENTED. See the Executive token checkpoint below.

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

The archived active-order replay at the DMA bus-interface snapshot admitted genuine CNG and rejected Wdf01000 with nine unresolved `ntoskrnl.exe` imports in native GS and translated FS modes. That count predates later pushed shutdown, object-security, file CREATE, PnP eject, and SEH changes, so it does not describe the current pushed source. The current-source ordered replay on Linux 6.18.66-1-lts passes CNG `DriverEntry` and admits `PSHED.DLL` in native GS and translated FS. After implementing shared SID/security descriptor/string helpers, SList flush, selected ALPC port calls, thread alert, feature usage reporting, token queries, ALPC section views, I/O completion, WNF query support, and the evidenced same-process `KeStackAttachProcess`/`KeUnstackDetachProcess` fast path, the latest replay strictly rejects `msrpc.sys` with 9 unresolved imports in both modes. The remaining imports cover ALPC message query, connection, security and cancellation calls, anonymous impersonation, and thread token operations. The remainder of the ordered graph did not run. The five PSHED imports are exported, but the environment-variable HAL calls and hibernation-range call currently return conservative fallback statuses, WHEA event logging is dropped, and the error-source accessor exposes the internal configuration record. Those behaviors need target-backed validation before claiming PSHED runtime support. The previous standalone ACPI replay reported 16 unresolved `ntoskrnl.exe` imports and four from `WppRecorder.sys`. A preceding release passed genuine partmgr admission and `DriverEntry` in both modes with the exact kernel, HAL, WMILIB, and partmgr images. The attached disk-stack lifecycle remains open.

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

Whisky executes genuine Windows AMD64 kernel binaries. The latest captured Windows 10 19045.2965 active-order replay completed CNG `DriverEntry` and admitted PSHED in native GS and translated FS on stock Linux 6.18.66-1-lts, then completed MSRPC and CEA provider initialization before rejecting Classpnp with seven unresolved imports. Both modes passed the revised ALPC fixture with bidirectional sharing within one region, isolation across regions and live view teardown. Foreign-process attach remains unsupported and currently triggers a bugcheck. I/O completion APIs and `ZwQueryWnfStateData` resolve. The completion fixture passed in both modes with clean unload, covering empty-queue timeout, packet post/dequeue, invalid handle, and unsupported object attributes. The WNF query fixture checks malformed and absent names and unsupported explicit scope. The registered WNF fixture is covered below. The Classpnp admission failure precedes ACPI and PCI device start. Separate admission diagnostics also reject ACPI and PCI. Wdf01000 was admitted as an executable provider. Its `DriverEntry` remains unverified. Integrated nested migration and affinity fixtures pass in both modes. Full integrated SEH passed on KVM in both modes. The separate historical TCG failure `0xe8044009` remains open.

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

### 2026-12-29 thread silos and teardown verification

Module `de44ccc13a15a5b2027e5368a85a827a0c080512849c82bc1739b77d6966652f` and graph runner `bee2c3041e0e1b3db942bcca9ea026fc0b2c376fd39b1232e0478b65f577fd2b` passed process attachment, ALPC section, I/O completion, silo monitor, MDL and WNF query fixtures in separate native GS and translated FS sessions. Each reached zero references and unloaded. The standalone harness now unloads WMILIB and waits for the PnP action worker to finish the observed generation. This barrier does not block subsequent producers.

The 19045.2965 kernel saves and restores the raw `ETHREAD.Silo` field at offset `0x608`. An initial value of −3 selects process inheritance. Null selects the host. The fixture checks nested overrides and server parent lookup with caller-supplied records. Creation and lifetime management of real non-host jobs remain open.

The earlier clean translated ALPC run exited 137 after WMILIB staging. Its truncated log cannot localize the failure. A fresh translated baseline passed before the edits. The old vmalloc panic hit Linux 6.18.66's interrupt-context assertion in an ALPC allocation stack, interleaved with PnP output. The separate replay watchdog reported a CPU stall. Neither incident is established as fixed. The latest tests cover ordinary port close with a live mapping. Concurrent external address replacement, partial unmap and independent creator exit with a retained port remain unverified.

That earlier ordered graph stopped before MSRPC entry. See the lab record in `pshed-firmware-read/ordered-current-record.md` and run directory `audit-cGrZ0E4s` for inputs, both per-mode kernel logs, and the remaining imports.

### 2026-12-29 completion queues and registered WNF

The target kernel uses argument six of `IoSetIoCompletionEx` for quota charging on packet allocation. Whisky requests Linux memory accounting for this path. NT process quota enforcement remains open. The completion fixture checks default concurrency, queue layout, packet order, duplicate rejection, switching queues, and reuse of a caller-owned packet after its callback. A controlled contention test is recorded below. Callback allocation failure and driver shutdown races require further testing.

Build both WNF variants with `make wnf-query-semantic-test wnf-registered-semantic-test`. Run the query fixture standalone. For `wnf_registered_semantic_test.sys`, append the active SYSTEM snapshot after the Windows root and stage it before starting other drivers. The test uses untyped registration `00840B3AA3BC1075` to check empty reads, publication, callback readback, unsubscribe, short buffers, oversize writes, stale stamps and zero-length updates. Typed registration and subscription rundown results follow below.

The earlier MDL alias failure reproduced as a null mapping in both modes after splitting the byte checks. The fixture retains the original priority and releases the MDL on failure. The final matrix for module `e107ab8fdb465fc99f4fe75b30f8b64459471b53af644c0229e6c0b869b191a9` and runner `7f1e3299de8fcb4c966b763f225472a44e737c7a60c52ec25fe4014f4b70a32e` validated 22/22 isolated cases, 10/10 additional MDL runs and 22/22 shared-session cases. See `pshed-firmware-read/semantics-I3lrsKxD` for full logs.

The module prepares bitmap storage for the system PTE arena before device registration. Failed range publication defers the remote shootdown until after the atomic path. The historical failure did not record the internal errno.

Both strict replays completed CNG entry and admitted PSHED. MSRPC still failed admission with ten unresolved imports.

### WNF delivery and rundown on Windows 10 19045.2965

The standalone registered fixture uses the active SYSTEM hive. The untyped name at `00840B3AA3BC1075` accepts four bytes. The typed name at `0280032EA3BC0875` requires the matching 16-byte identifier and accepts up to eight bytes. The fixture checks that missing or incorrect types and oversized updates preserve the previous stamp and value.

Whisky tracks first and last data subscribers and pending data deliveries separately. It coalesces updates made while a callback runs. The worker passes a local state name, invokes the callback outside the registry and subscription locks, and drains pending work before destroying notification state. The registered test checks event masks 1, 2, 4 and 8, callback readback, failed output publication, sixteen immediate unsubscribe rounds, self-removal with an update pending, and driver cleanup with a live subscription. Self-removal is tested as a Whisky lifecycle case. Exact NT parity for that case remains open. Name deletion and other scopes remain unsupported.

The target reads the stamp-check flag as a 32-bit value. A stale update with only bit 8 set reproduced fixture failure `0xc0020019` in both modes on the byte-wide implementation. The same fixture passed after widening the argument. The final module `c7e9040f518dc29395a92c8ac0ba12301cb6a8a3b651f047da89cb08db8def38` passed 22 isolated fixture cases, ten repeated MDL cases, six repeated WNF cases, and 22 cases in shared sessions on Linux 6.18.66-1-lts. All 40 sessions reached zero references and unloaded. Both ordered boot runs completed CNG entry and admitted PSHED before strict MSRPC rejection with ten unresolved imports. Evidence is recorded in `pshed-firmware-read/rundown-COSg5jGm`.

### Completion port contention and alert rundown

The 19045.2965 kernel puts the newest queue waiter at the front and takes the oldest packet first. Whisky now publishes the wait block in the queue header and reserves the worker slot and packet under the port lock before waking the recipient. Kernel alerts can interrupt alertable removals. A kernel APC check after wait publication covers insertions before sleep. Switching queues or releasing a thread unlinks its association before assigning work to a waiting thread.

The expanded `io_completion_semantic_test.sys` creates three system threads on a kernel handle with concurrency one. It alerts the newest waiter, checks the two remaining waiters, posts a packet and verifies the selected worker. That worker posts a second packet and checks that it stays queued until an event wait releases the slot. The fixture checks both results, joins the threads and checks queue and association drainage. Both pre-change runs failed at `0xc0010024` because the first NT wait block was absent.

Module `bf7b06f100e508b9cf9971131df5fa5b657da09fc9fd760875387e13ce3c2c93` passed 70 fixture executions across 50 module sessions on stock 6.18.66-1-lts in native GS and translated FS. Both ordered runs completed CNG entry and admitted PSHED before rejecting MSRPC with ten unresolved imports. The diagnostic logs and target disassembly are in `pshed-firmware-read/contention-m7vhY1WE`. These checks cover a controlled contention sequence. Interruptions during simultaneous APC delivery and packet arrival, shutdown under sustained contention, and allocation failures still require independent tests.

### APC delivery before a completion wait

The first worker queues a special kernel APC on its own running thread just before removing a packet. The fixture requires exactly one delivery on that thread at APC level with both arguments preserved. It verifies that the worker rejoins the wait list and receives the expected completion packet. Both prior runs rejected APC insertion with fixture status `0xc0010036` and reported a busy image on unload. System threads now admit APCs independently of the userspace syscall gateway. The existing rundown lock excludes insertion during exit. Both termination signals follow release of the callback and execution references, so a successful join no longer races those releases.

The expanded fixture passed in both execution modes on module `aa7a8593f0aa247a525333ee75d83f628aff41c7dc144fc7223d133dc5c9fddd`. The final matrix repeated all 70 cases across 50 clean sessions. Both boot replays again stopped at the same ten unresolved MSRPC imports. See `pshed-firmware-read/queue-apc-KKkNCyoz` for the expanded test evidence. Simultaneous APC and packet arrival, sustained shutdown contention, quota enforcement and allocation failure paths still need separate verification.

### ALPC sections, regions and resource reserves

The 19045.2965 kernel rounds section capacity and region extents to 64 KiB and view lengths to 4 KiB. Independently created local views occupy distinct regions. Earlier shared-byte results reflected an incorrect mapping of every view at offset zero. The fixture now checks bidirectional sharing between two MDLs for the same view, separation from a second region, and reuse of the original bytes after remapping a vacant region. Removing a section handle leaves existing views alive. The tests also check quota rejection, capacity exhaustion, invalid addresses, copyout rollback and port destruction with a live view.

Sections and resource reserves use a shared per-port handle table with type checks. Slots start at 0x10 and reserve identifiers set bit 31. The reserve fixture covers the MSRPC request for 256 bytes, both size boundaries, malformed flags and IDs, slot reuse, a four-byte output with a guard, failure cleanup and port closure with a live reserve. Reserve creation and deletion do not establish communication-port delivery. The section fixture also covers system-port views backed by retained shmem pages, including two-page writes, separation, reuse and section deletion before view teardown. Both mapping paths check MaxViewSize. A read-only MDL alias exercises failed user-view publication and region reuse. Individual user views retain distinct open file descriptions so teardown can identify surviving fragments under the mapping lock. The December 31 lifetime fixture below covers remote deletion, split and moved mappings, replacement and creator exit on the measured Linux build. Secure sections, creator-ownership equivalence and complete quota semantics remain open. No separate MaxSectionSize or MaxTotalSectionSize enforcement was found in the examined local creation paths.

Module f636e603d0008234202287b89a829a358299a87a13bd61ab6af0ee92085fab00 and runner 7f1e3299de8fcb4c966b763f225472a44e737c7a60c52ec25fe4014f4b70a32e passed 70 fixture executions in 50 clean sessions across native GS and translated FS. The strict ordered replays completed CNG entry, staged PSHED and rejected MSRPC with nine unresolved imports. The previous ten-import result predates resource reserve support. MSRPC entry, ACPI and PCI startup and the storage lifecycle remain unverified. Evidence is in pshed-firmware-read/alpc-contract-QG5JSyle.

### ALPC mapping lifetime, 2026-12-31

Build the separate registered client and PE with make alpc-lifetime-semantic-test. Run scripts/test_alpc_lifetime.py native or translated in the isolated guest with the corresponding module mode and the existing standalone runner bundle. A seven-phase handshake keeps the first port open until the controller observes remote deletion in the live owner's address space. It checks a middle hole, a read-only split, a moved page, two unrelated replacements, duplicate deletion, live-owner port destruction and independent creator exit with the kernel-handle port retained. The client continuously replaces one page and verifies both replacement sentinels after deletion.

Failed final removal now retains the view, section and address-space identity on a retirement list. A worker retries; unload stops retry admission and drains nested object/context destruction before retiring its operations table. The private removal file releases synchronously so it cannot defer a reference to module-owned file operations beyond teardown. Exhausted host removal during final shutdown still logs a possible surviving shmem mapping and releases metadata; that residual-mapping case remains open.

Both GS modes passed the focused fixture and the integrated processor, SEH, Registry, storage, queue and genuine PSHED regressions on isolated EFI Q35 Linux 6.18.66-1-lts, LA48, with supervisor IBT enforcing through legacy_bitmap on three CPUs. Disposable controls rejected deletion deferred until port close, drained an injected final ENOMEM while its owner remained alive through unload, and forced replacement between address sampling and selector locking. The latter observed ESTALE, removed the remaining owned fragments and preserved all three sentinels. The initial matrix's PnP stop assertion c0010055 remains an unresolved intermittent discrepancy despite subsequent passes. Secure sections, full quota and creator-ownership semantics, enforcing LA57 and stock-host qualification remain open. Evidence is under pshed-firmware-read/audit106-nu2pgnhb/rm-auth-Ilemasbb/lifetime-barrier.rijczjkl.

### Timer storage lifetime

Build the runner and timer fixture with `make driver-graph-test coalescable-timer-semantic-test`. In the isolated standalone PE harness, set `WHISKY_STANDALONE_RESTART=1` for the coalescable timer fixture. The runner stops the driver and calls its entry point a second time while the same image remains mapped. The first entry reuses storage from a cancelled periodic timer and a completed one-shot. The second checks every byte of both regions before running the normal timer assertions again. Status 0xc0020a61 identifies a changed cancellation region, 0xc0020a62 a changed expiration region and 0xc0020a63 changes to both.

The previous teardown wrote the insertion bit into both regions even after ownership returned to the driver. The corrected implementation clears the header during cleanup only for an armed timer. Timer operations retain the private host state across list removal. Reinitialization retires the old state and drains its host timer before reusing storage. The fixture runs concurrent set and cancellation from two threads followed by 32 sequential reinitialization cycles. The original translated full-profile stop failure remains a separate open investigation.

### ALPC connection and message checkpoint, 2026-12-29

Module `47c0ef19580e4f60adb1439b709e34bc37f08c023630717d1693847d80891e48` passed 74 standalone PE executions across 52 module sessions on stock Linux 6.18.66-1-lts with supervisor IBT in `legacy_bitmap` mode. Each mode ran twelve fixtures separately and together, five extra MDL runs, three extra registered WNF runs and five extra completion runs. All eight isolated registered WNF runs balanced 22 callback claims and releases apiece. Unload, image removal and affinity restoration checks passed.

Build the connection fixture with `make alpc-connection-semantic-test`. It exercises both connect variants, synchronous acceptance and refusal, asynchronous acceptance, short receive retry, mismatched thread rejection, datagrams, correlated replies, disconnect during a wait and an alert from another system thread. It also checks token SID and modified ID queries after security context deletion, stale callback and wrong-port rejection, cancellation notifications and cleanup. Unsupported nested synchronous replies fail before waiting. The Windows 10 19045.2965 kernel uses a native 64-bit length for both connect paths. Message queries take the port first. Cancellation reads the context attribute directly.

The RTL bitmap fixture now queries boot firmware type before checking the system partition. A UEFI guest with only the OS partition configured must return `0xc0000451` and leave both output and length intact. BIOS keeps its short, null and full buffer checks. This run used UEFI. All twelve KVM profiles passed across native GS and translated FS, including migration, nested migration, timer interrupt, hotplug, SEH restore and full SEH. The older TCG failure `0xe8044009` was not retested.

Both strict replays completed CNG entry, admitted Wdf01000, acpiex and PSHED as providers, and stopped before MSRPC entry. The three missing exports are `ZwDuplicateToken`, `ZwImpersonateAnonymousToken` and `ZwSetInformationThread`. Downstream ACPI, PCI and storage startup remain unverified.

The native ALPC path reserves a type-5 close message before queuing a connection. An eligible last-handle close sends the creation time of the process whose handle table is closing. A client close targets the listener using the accepted port context. A server close targets a client that allows requests. Explicit disconnect cancels traffic separately from handle cleanup. The connection fixture covers ordinary and System owners, short-buffer context and retry, receive flag changes, async refusal, first and repeated disconnect, pending asynchronous requests, and a second poll after delivery. Information class 0 reads basic port state. Setting class 1 changes only flag 0x20000. Querying class 1 returns STATUS_INVALID_PARAMETER.

Open ALPC work includes direct delivery, nested callbacks, shared communication resource tables, inline security context creation, full static versus dynamic security tracking, and transferred handles. Pending synchronous cancellation and legacy LPC close handling still need separate qualification. Ordinary pending messages return `STATUS_PENDING` for class 2. The fixture does not establish the direct queue success case or complete cancellation parity. Existing assembler truncation and objtool warnings remain. Evidence is under `pshed-firmware-read/connect-VOOp569W` in the lab.

### Token query regression, 2026-12-29

The same `token_query_semantic_test.sys` failed at the token type check with `0xc0060002` on the connection checkpoint in both modes. The output helper returns true on a successful copy. Correcting its callers and deriving the user record size from the SID restores successful queries. The matching kernel at RVA `0x61d753` computes 24 bytes plus four bytes per subauthority. Its short buffer path returns `0xc0000023`. Querying the impersonation level of a primary token returns `0xc0000003`.

Build the fixture with `make token-query-semantic-test`. It checks the primary token type, length publication, an untouched short buffer, the exact SYSTEM SID and pointer, a guard word, primary token level rejection, a closed token handle and an unimpersonated thread. The thread token open path now holds a reference across handle creation. Concurrent replacement of a live impersonation token remains untested.

Module `8c03de6c8c92198a850360c87ba4f2d2a429d6f6a3ca1e76632f21cb30b0fa0f` passed 78 standalone fixture executions in 54 clean sessions and all 12 integrated KVM profiles. Both strict replays still stop at the same three MSRPC imports. The evidence directory is `pshed-firmware-read/token-query-mGhL5AaU`. The earlier ALPC results and limitations remain recorded above.

### Executive token and provider checkpoint, 2026-12-29

The active SYSTEM replay on stock Linux 6.18.66-1-lts completed CNG DriverEntry and returned zero from both MSRPC DllInitialize at RVA 0x5e1b0 and CEA DllInitialize. In a separate service control MSRPC returned 0xc0000002 with no driver object. The matching PE entry at RVA 0x5e010 calls RVA 0x5e250, which returns that constant. Wdf01000, acpiex and PSHED staging alone does not establish their DriverEntry results. The next strict admission failure is Classpnp with 20 unresolved ntoskrnl imports in both modes. ACPI, PCI, storage startup, security ETW and authenticated LSA remain open.

The token implementation shares the existing Executive object, handle and subject infrastructure. ZwDuplicateToken takes a separate privilege and group snapshot, rebases internal SID pointers and checks impersonation level transitions. ZwSetInformationThread supports ThreadImpersonationToken (class 5) with a native handle and zero for reversion. Replacement and subject capture share a lock. Thread rundown releases the slot reference. ZwImpersonateAnonymousToken assigns a private anonymous logon identity with no SYSTEM privileges and checks the EveryoneIncludesAnonymous registry value. The implementation covers the current host SYSTEM and anonymous token model. Restricted tokens, application containers, server silo policy, general cross-logon authorization and full Windows copy-on-open behavior remain unverified. Kernel-mode handle lookup follows the existing Zw rules. Forced access checks use the Executive security path.

Run make token-identity-semantic-test and make unicode-bounds-semantic-test to build the new fixtures. The first covers bad handles, primary rejection, prohibited impersonation level increases, forced access denial, handle-independent lifetime, anonymous SID, saved-token restoration, reversion, concurrent replacement and exit with an active token. The second checks the CEA dependencies RtlInitUnicodeStringEx and wcsnlen, including zero bounds, a 64-bit limit, empty inputs and UTF-16 length overflow.

Module a93afce4e59f84610326b56d2d10b4b7aacba5ecbabf7e09e1e1c03bc6660991 passed 86 fixture executions across 58 sessions and all 12 integrated KVM profiles using native GS and translated FS with legacy_bitmap. All final matrix, profile and replay sessions reported zero live token copies after rundown. The two explicit entry controls are separate from the ordered runs. The older TCG SEH result and existing assembler and objtool warnings remain open. See pshed-firmware-read/identity-ieKcAThk for the per-mode logs, classpnp-imports.txt, symbol excerpts and verification manifest.

### Storage, bus admission and security audit queue, 2026-12-29

On the isolated three-CPU UEFI KVM guest running Linux 6.18.66-1-lts, module 3aa6c2f8ec10c2ce685c9fef8e991e494c7ed6298b6b9120b130b6a367b6fc48 passed 94 fixture executions in 62 module sessions, plus all 12 integrated processor and exception profiles. These results cover native GS and translated FS with supervisor IBT legacy_bitmap. The guest exposed a single NUMA node. Production host execution and multi-node behavior remain unverified.

The active SYSTEM replay preserved its provider and service order. CNG DriverEntry and the MSRPC and CEA DLL initializers returned success. MSRPC's separate PE entry control still returned 0xc0000002. Neither bus diagnostic is an ordered boot. The ACPI diagnostic isolated the bus prerequisites and the PCI diagnostic attempted PCI admission independently. Neither reached driver entry or device start. The exact remaining imports match across modes.

| Scope | Rejection | Unresolved imports |
| --- | --- | --- |
| Full ordered replay | Classpnp.sys | 7 |
| Bus diagnostic | acpi.sys | 8 |
| PCI diagnostic | pci.sys | 20 |

The storage executive fixture exercises the shared RtlInitString and RtlInitAnsiString implementation, saturation at 65534 bytes, current node affinity and the 88-byte caller-owned work item. Linux submission state is separate from that object. The storage IRP fixture uses the active hive and checks named and borrowed registry handle deletion, compact zero-valued extension promotion, bounded copies, overwrite rules, nested activity pointers, paging priority, verify device, StartIo attributes and attribution lookup. Build with make storage-executive-semantic-test storage-irp-semantic-test. The interrupt tests use synthetic object and message layouts. They establish state-bit transitions only. Actual delivery on a registered line, physical masking and shared IRQ behavior still require validation.

The host audit queue reads the LSA key under CurrentControlSet\Control. A four-byte DWORD named CrashOnAuditFail sets the cached response flag for value 1 and clears it for 0 or 2. Higher DWORDs preserve the previous setting. Missing or malformed values clear the flag. Bounds is an eight-byte binary pair containing the maximum followed by the minimum. The minimum must be at least 16 and the gap at least 16. Invalid pairs leave both thresholds unchanged. Registry initialization publishes the CurrentControlSet link before PCI enumeration. Its initial target is ControlSet001 unless current_control_set selects a different number. The module parameter pins an explicit selection during later imports. When the snapshot loader changes the CurrentControlSet link, the queue reads any values already present under the newly selected control set and stops tracking the previous key. This is a loader transition. The Windows reference registers a notification on an open LSA key. The read-only audit_settings module parameter exposes these settings to root. Durable hive writes, the failure event and the terminal bugcheck sequence remain open.

Build the snapshot checks with `make driver-graph-test registry-snapshot-semantic-test audit-parameter-semantic-test`. Stage the runner, both fixtures, the module and matching Windows images in /home/codex/whisky-ordered-current in a disposable guest. Run scripts/verify_audit_registry.sh separately with native and translated. Start each run with the module absent. The test expects legacy_bitmap with active supervisor IBT.

The runner submits each WHRG or WHR2 stream in one WHISKY_NTMM_REGISTRY_SNAPSHOT ioctl. The Executive captures the stream, prepares value storage and resolves paths under the namespace lock. A failed import restores the original control-set link and removes newly created keys in reverse order. Existing values, timestamps and cached policy are left untouched. Successful imports retain existing key identities. The single-value and metadata ioctls remain available for individual operations. This is an in-memory loader transaction. It supplies no durable hive flush or isolation guarantee for concurrent readers with existing handles.

The selected LSA key is updated under one value-table lock. The Executive refreshes its cached audit settings once after applying all rows for that key, including aliases and repeated values. To exercise this, build `make registry-snapshot-writer` and run `python3 scripts/test_snapshot_concurrency.py` beside the writer in a disposable guest with a fresh module instance. The test writes synthetic LSA settings. Two independently registered writers replace the same settings while a third repeatedly submits invalid snapshots. The reader requires observations of both complete states and rejects any intermediate combination. Unload the guest module afterwards.

The rollback fixture stages a valid prefix, then rejects an invalid control-set selection or truncated metadata. A PE reads the active and numbered keys, their timestamps and the Select value. It checks that the extra value and transient LSA path are absent. The guest log marks each retry so PCI enumeration can be checked separately.

The internal reference monitor binding checks a retained process and both port identities against a caller-supplied trusted launch identity. It limits each silo to one active binding. Each successful bind issues a nonzero generation. Queued commands and disconnects carry that value together with the binding address. Reusing the same storage and identities cannot authorize an earlier session. Failed binds preserve the caller’s session output. Command 1 consumes 59 little-endian policy words at byte 44. The server-silo worker skips host publication. The queue withdraws the host policy before waiting for a delivery in progress. Guest queue fixtures exercise this interface with test identities. The production launch authority and ALPC service are still required. No command is exposed to an untrusted process.

The ALPC connection fixture holds a system thread handle after termination and checks that its received request still resolves to the same process object. It races client disconnect separately against reply and sender lookup eight times each. Each operation can finish first or report a missing message. After disconnect, stale operations must fail and the process reference must survive handle closure. The fixture drains the listener close notice before continuing. This covers thread termination within a live system process. Genuine process exit remains open.

The standalone audit queue test checks policy invalidation on LSA detach, publication ownership and delivery teardown with test endpoints. No production attachment or authenticated LSA exchange was observed. Security ETW session delivery and Spaceport security inheritance remain open. No successful storage startup is claimed. The earlier TCG SEH failure and the assembler and objtool warnings remain unresolved.

Evidence is under pshed-firmware-read/classpnp-bl6yZBS7 and pshed-firmware-read/bus-storage-BCU26L6Y. The latter contains separate import lists for all three observations, logs, source-inventory.tsv and review-candidates.tsv. The inventory identifies review candidates mechanically. It does not establish that every candidate is defective or that the semantic audit is complete.

### Packet queue and repeated registry fixture review

The historical KVM matrix above omitted a separate failed repeat. Its third image returned 0x40000000 and reported unload_called=0 and image_unload=-1/16. The module subsequently unloaded. The translated repeat was missing. The aggregate matrix result does not verify same-session repeat teardown.

The registry fixture now checks the first handle and disposition, reopens the key through a second handle, checks the written value from that handle and closes both handles on error and success. The Executive still returns STATUS_OBJECT_NAME_EXISTS with disposition 2. Run make verify-storage-repeat STORAGE_EVIDENCE=path with logs for native and translated modes and their corresponding binaries in the build directory. It requires IRP, executive and IRP in that order, including each image unload, affinity restoration and module rundown. Missing logs fail the target. The log parser has independent tests in scripts/test_storage_repeat.py.

IoStartPacket and IoStartNextPacket use the device queue and IRP overlay, including stable key ordering, FIFO, cancellation, noncancelable promotion and coalescing deferred advances. The driver owns the queued IRPs and must retain device and callback lifetimes as required by the NT interface. make storage-packet-semantic-test builds the kernel fixture. make storage-host-test runs the shared queue logic and the registry fixture with a userspace adapter and injected registry responses. The host tests and parser tests do not execute Windows images or validate the kernel callback gateway.

The previous disposable guest was retired. On Linux 6.18.66-1-lts the module and PE fixtures built, and host unit tests passed under GCC and Clang with address and undefined behavior sanitizers on the Clang run. The host had no Whisky device or loaded module, no effective capabilities in this session and no noninteractive sudo authorization. No supervisor settings were changed. The repeat, integrated profiles and active SYSTEM replay remain unverified for this revision. Five Classpnp imports are projected by static comparison only. The last measured rejection counts remain seven for Classpnp, eight for ACPI and twenty for PCI. Security ETW delivery, authenticated LSA, Spaceport security inheritance and genuine device startup remain open.

### Shared IO configuration, host review

The 19045.2965 kernel getter at RVA 0x77dd30 returns PAGEDATA at 0xd2d828. The initial 40 bytes are zero except for Version at byte 32, which contains 40. The PE GUID matches the public PDB. The PE and DBI ages are 1 and the PDB information stream age is 5. The stripped type stream lacks the full CONFIGURATION_INFORMATION definition. The installed AMD64 DDK declaration supplies the field order. Classpnp at 0x23266 reads and increments DiskCount. Disk at 0xedde increments it on a successful path and the call at 0xe5d8 precedes a decrement. The Executive exposes one writable object per module lifetime. Selecting a boot partition, opening another handle or creating an unrelated device does not reset or increment the driver-managed counts.

The configuration PE fixture was built. The host test exercised the actual getter across threads and sixteen fresh userspace shared object loads under GCC and again under sanitized Clang. Kernel reload, cross-driver writes, the corrected IRP → executive → IRP teardown, processor and SEH profiles and full active SYSTEM replay are pending. The previous native repeat failed on the third image with entry 0x40000000 and image_unload=-1/16. Translated evidence was missing. The validator rejects both. The stock host has no loaded module or accessible device and this session has no module-loading privileges. KVM remains retired. No supervisor change was made. The last measured counts are seven Classpnp, eight ACPI and twenty PCI imports. Security ETW, authenticated LSA and Spaceport security inheritance remain open.

### Classpnp power watchdog, host review

The target PoQueryWatchdogTime at RVA 0x30f300 checks the current device and system power IRPs at device-node offsets 0x108 and 0x118. The last stack location supplies the POP_IRP_DATA pointer. Only enabled timers contribute. PopComputeWatchdogTimeout at RVA 0x39813c uses the resume policy for working system state or device D0 and the sleep policy otherwise. Classpnp checks the return byte before using the remaining seconds at the three call sites 0xb51f, 0x1ff03 and 0x206b1.

The Executive samples both active slots under the power lock used for publication and retirement. No request pointer escapes the lock. Arming and query use the same timeout selection. An inactive query leaves the output untouched. An elapsed active deadline returns zero seconds. The current Executive publishes device power requests. The second slot was exercised synthetically in userspace. The power IRP fixture now checks inactivity, active dispatch, pending work and completion. The new power and configuration PE fixtures are compiled and await kernel execution.

Host GCC and Clang address and undefined behavior sanitizer tests covered the shared configuration and queue implementations, the registry fixture's error paths, and the watchdog time calculation. The log validator rejected the old failed native registry repeat and absent translated evidence. No successful kernel repeat is claimed. The last measured Classpnp rejection is seven imports. Static comparison now leaves FsRtlIsSystemPagingFile, IoReadPartitionTableEx and IoRecordIoAttribution. Neither the processor and SEH regressions nor ordered driver admission were rerun on this revision. KVM stays retired and supervisor settings were unchanged. ACPI, PCI, storage startup, Spaceport security inheritance, security ETW delivery and authenticated LSA handoff remain open.

### Partition read, host review

The 19045.2965 IoReadPartitionTableEx path at RVA 0x890870 initializes an NT disk and passes it to SC_DISK. The implementation queries the target stack for disk length and geometry, then sends read requests with override-verify set. It retains the device while reading and uses the Executive pool tag 0x54506f49 for the layout. The caller owns the successfully returned allocation. A failed output copy releases it.

The shared reader decodes little-endian MBR records, extended partition links, raw media and GPT headers and entries. It checks the header and array CRCs separately and retains the native 48-byte layout header and 144-byte records. The Windows RAW handler emits an MBR-style record. Metadata validation can select the backup GPT and then a reread of the protective MBR. The reader deliberately returns transport and allocation failures directly, including a device returning the same status as a malformed GPT. This is more conservative than the observed generic GPT retry branch. The implementation also rejects cyclic extended chains and rejects out-of-range GPT entries. Optional storage property and device-class-specific single-copy GPT behavior remain open.

The shared parser passed 168 deterministic cases each under GCC and sanitized Clang, including 512-byte and 4096-byte media, allocation failures, device errors, short transfers, checksum damage and backup headers. The new storage-layout-semantic-test PE uses a buffered device dispatch and checks completion lengths, layout ownership and errors. It was compiled only. Neither the kernel adapter nor physical media, pending IRP delivery, direct I/O page locking or device removal were exercised by these userspace tests.

Static comparison leaves FsRtlIsSystemPagingFile and IoRecordIoAttribution. The measured full replay boundary remains seven Classpnp imports. The last separate ACPI and PCI diagnostics rejected eight and twenty imports. The failed native registry repeat and missing translated repeat remain open, as do integrated kernel profiles, Spaceport inheritance, security ETW and authenticated LSA. No VM or host supervisor changes were made. Existing build warnings remain.

### Storage ownership review, host tests only

The reference paging-file query compares the exact file object against live Memory Manager entries under a shared lock. The isolated ownership code in whisky_nt_storage_ownership.h accepts a retained file-object reference and returns it on unlink. Tests cover object identity, duplicate publication, a retained reference across caller release and removal. No path infers paging-file membership from a file name or IRP flags.

The same header contains disk accounting transitions derived from IoRecordIoAttribution, IopRecordIoAttribution and the allocation and rundown paths. The host harness uses a mutex to serialize manager operations. It checks a pinned child during parent and child removal, duplicate removal, identifier wrap, invalid version, stale lookup, read/write timing, byte units and parent exclusion. The lock and file objects in the test are userspace adapters. Production Memory Manager registration, accounting context producers, synchronization and teardown still require integration. These two exports remain unavailable under strict admission.

The host tests passed under GCC and Clang with address and undefined behavior sanitizers on the Clang run. This does not change the measured admission counts or close the failed native registry repeat, missing translated repeat, integrated regressions, ACPI, PCI, storage startup, security ETW or authenticated LSA handoff.

### Executive storage ownership, host-only verification

The Executive now compiles the shared manager and exposes IoRecordIoAttribution, IoSetIoAttributionIrp and FsRtlIsSystemPagingFile through the NT import table. The trusted kernel owner interface in whisky_nt_storage.h starts and stops process accounts, snapshots accounting counters and registers or unregisters an accepted file object. These are kernel interfaces only. No new user control or synthetic identity is created.

A successful account start takes a native process reference, publishes the account and updates EPROCESS at offset 0x958. Process teardown withdraws the key before releasing the native object. An in-flight record pins the account while copying input. Children retain their parents after public withdrawal. Counter updates are serialized and retired nodes are freed outside the lock. The IRP extension carries the numeric key. The manager checks record version before lookup, uses an 8192-byte accounting unit from the matching image, and applies the target parent exclusion rule. Runtime base-size overrides and job-specific attribution policies are not implemented.

The paging manager must register an already accepted, live NT file object while its handle is open and unregister it before final close. A successful registration owns an independent object reference. Removal unlinks membership before releasing the reference. Reopening a path does not transfer membership to another file object. This interface does not implement NtCreatePagingFile, Linux swap activation or Windows paging policy. No in-tree production paging service or accounting controller was observed invoking the new owner hooks. Normal boot therefore has no verified positive registrations. The new PE fixture checks absent-owner and invalid-input paths and has only been built.

The manager ran before and after integration with instrumented object references and pthread locking under GCC and sanitized Clang. Tests exercise stale IDs, a pinned update across withdrawal, parent accounting, failed capture, failed allocations, repeated rundown and 1000 file registration cycles under concurrent lookup. These are host unit tests. They do not exercise Linux object manager locks, the PE gateway or genuine driver entry.

The prior seven measured Classpnp imports now have matching names in the static table. No new admission or boot result is claimed. The last measured counts remain seven Classpnp, eight ACPI and twenty PCI. The historical native IRP → executive → IRP sequence failed on its third entry with 0x40000000 and image_unload=-1/16. The translated repeat is missing. Both failures still reject validation. The VM remains retired and supervisor settings were untouched.

On an authorized compatible stock host, first exercise the kernel owner hooks with retained native objects and concurrent withdrawal. Run the lifecycle and storage fixtures, verify both complete repeat logs, then rerun all integrated processor and SEH profiles and both strict active SYSTEM graphs. Record provider initialization, DriverEntry and device start separately. Security ETW, authenticated LSA, Spaceport inheritance and downstream startup remain open.

### ETW activity and implicit IRP capture

Build both sets of fixtures with `make activity-teb-test`. In the isolated
guest use the standalone PE and HAL settings with the usual provider paths.
Run `etw_activity_id_semantic_test.sys` and `irp_extension_semantic_test.sys`
with `driver_graph_test` to exercise the missing TEB. Use `activity_teb_test`
with the same arguments for `etw_activity_id_teb_semantic_test.sys` and
`irp_extension_teb_semantic_test.sys`. The wrapper reserves three user pages
at 0x30000000 without replacing any mapping. The fixtures temporarily install
that address on the current test thread and restore the null pointer before
returning. The wrapper checks the original contents of all three pages.

Windows 10 19045.2965 checks system-thread and APC flags and TEB presence
before handling controls other than creation. An ineligible implicit IRP
capture must unwind the activity extension. Ordinary registration supplies
no user TEB. The test mapping does not integrate the runtime TEB. Activity
generation still uses ExUuidCreate and can differ from the target CPU counter.

### Security audit target lifetime

The host audit worker waits for a logger independently of provider registration.
The internal registration call retains its process. Starting a logger requires
the current provider generation, a referenced host process and protection
0x31, 0x51, 0x61 or 0x62. Stopping the logger closes admission and cancels
and joins its borrowed write before releasing the process. Unregistration
also retires its logger. A logger exit permits a new logger on the same
registration. Non-host records cannot be routed to the host by these audit
frontends. The queue fixture uses synthetic owners and checks that provider
registration alone leaves records pending.

The internal endpoint has no authenticated Windows trace-session publisher yet.
Production LSA policy still requires verified launch provenance. At Executive
process creation, an ordinary host process can supply a process-owned snapshot
of its Linux executable path. The kernel reads it from the referenced executable
file and verifies that the path survives a UTF-16 round trip. If capture fails,
the name stays absent. System retains an empty descriptor. This metadata
identifies the host executable at capture time. It grants no authority and
does not establish the Windows image path inside a hosted runtime.

The isolated diagnostic receiver checked both FIPS records against the actual
runner path. The unmodified module still has no live Windows recipient.
Run the process identity PE in System context with WHISKY_STANDALONE_BOOT
or in ordinary context with WHISKY_STANDALONE_DRIVER_KEY and a second
process registering after the creation notification fixture reports ready.

### WHEA error source lookup

Windows 10 19045.2965 uses the source ID at descriptor offset 0x1c.
The lookup returns a writable, source-owned 0x3cc-byte descriptor only
while the source is active and its exclusion byte is clear. Configuring
a callback slot does not create a source. Retired descriptor storage
remains allocated through worker rundown. The production table starts
empty. Staging an executable PSHED provider now runs initial discovery.
Strict admission still rejects unsupported WHEA imports.

Build the empty-table regression with `make whea-early-semantic-test`.
Populated-table publication and retirement tests use a separate disposable
research archive. Its injected source table and module are not shipped as
production source. Restore the production module before the empty-table fixture.

### PSHED discovery and source lifetime

The provider loader calls PshedInitialize and queries the genuine PSHED
descriptor list twice. Each pass sizes the buffer, allocates it through
PshedAllocateMemory and releases the returned list with PshedFreeMemory.
The first pass invokes slot one with phase zero on temporary descriptors.
The second query supplies the live table. The Executive publishes processor
routing at KPRCB+0x8320, activates type 7 first and visits other configured
sources in descriptor order. Unconfigured sources stay hidden until
registration. A rejected deferred initializer restores state 1. Startup
failure rejects the provider and unwinds previously activated sources.
This containment differs from the target kernel bugcheck path.

Build with `make driver-graph-test whea-pshed-semantic-test`. In a fresh
isolated guest session set WHISKY_STANDALONE_PE and WHISKY_STANDALONE_HAL
to 1 and WHISKY_STANDALONE_PSHED to the matching PSHED.DLL path. Supply
whea_pshed_semantic_test.sys to driver_graph_test with the three providers
and Windows root. The optional registry snapshot is imported before PSHED.
Use a fresh module per mode because the fixture checks the initial IDs.
The separate source probe holds a report while a worker retires its source.

The pinned DLL returned types 0, 1, 3 and 7 on the EFI guest. The registry
controls exercised both the disabled branch and the HAL queries for HEST,
BERT, ERST and EINJ. Those tables were absent. The loader memory list is
empty. The shared work list has a passive corrected-report consumer. Corrected high-IRQL submissions use a deferred interrupt handoff. Real
firmware records, MMIO-backed tables, type 16 and hardware error delivery
remain unqualified. These checks run independently of ordered boot.

### WHEA corrected-report queue

Build with `make whea-report-semantic-test`. Use the same genuine PSHED,
ntoskrnl, HAL, WMILIB and standalone runner as the discovery test. The
guest script `scripts/test_whea_report.sh` takes the GS mode and a case
name. Use `pending` for teardown with eventing disabled or `delivered`
for a private trace instance. Capture stdout and the corresponding kernel
log as MODE.log and MODE.dmesg under a directory named for each case.
Run `python3 scripts/verify_whea_report.py pending delivered` above those
directories. Overlap and failure injection use separate disposable research
archives. Run privileged tests only in an isolated guest and restore production
after diagnostics.

The live path accepts corrected reports when the
active source provides a record builder. The builder borrows the packet
during its call. A source reference and a private CPER copy survive until
delivery or cancellation. Queue reservations include builders and active
delivery. The local limits are 32 records and one MiB of wrapper storage.
Registration changes from a builder are refused to avoid self-rundown.
The optional observer emits EVENT_WHEA_ERROR to the Linux tracepoint.
Absent eventing holds queued records until observer enable or source
teardown. Failed delivery is counted and retired once.

The fixture uses synthetic packets and a PE builder. Hardware interrupts,
boot and persisted producers, firmware
finalization, predictive analysis, recovery, fatal bugchecks, hardware
type 16 and authenticated Windows ETW delivery remain outside this test.

### High-IRQL corrected reports

Build with `make whea-high-semantic-test`. Above DISPATCH_LEVEL the
registered builder uses a preallocated source wrapper. A separate template
keeps mixed submissions independent. An exhausted source returns
STATUS_INSUFFICIENT_RESOURCES. The first high-IRQL enqueue hands work to
Linux irq_work. Its callback only schedules the passive worker. Source
retirement closes admission and drains outstanding claims before storage
release. Module teardown synchronizes irq_work before cancelling the worker.

Use the isolated report harness with cases `high-pending`, `high-delivered`
and `ready`. Stage both whea_high_semantic_test.sys and
whea_ready_semantic_test.sys. For `high-overlap` pass the extra argument
`high` to the disposable report probe builder. The validator checks the
CPER markers, slot exhaustion and delivery counts. The tests raise guest
IRQL to 3 and 5 on an ordinary registered thread. Actual hardware IRQs,
NMI entry, fatal recovery, firmware persistence and type 16 remain open.

### Reference monitor authorization

The internal RM reference interface requires an independent authorization
callback after the Executive has pinned the process, silo and both ports.
Zero denies a bind. The binding retains the nonzero grant generation.
A matching sender must present the same transport objects and pass a fresh
authorization check before any policy command. A withdrawn or changed
grant retires the old session. Foreign senders cannot trigger this teardown.
The issuer must coordinate immediate revocation through disconnect. There
is no background polling for revoked grants.

The queue fixture supplies a synthetic verifier. No production launcher
or broker has been designated. Image paths, numeric identities, tokens
and protection values grant no launch authority. Production LSA policy
and authenticated Windows delivery remain gated.

### ALPC client process exit

Build `alpc-exit-semantic-test`, `registry-snapshot-writer` and
`driver-graph-test`. Stage the three binaries, matching Windows providers,
system.whr2, module and both scripts/test_alpc_exit files in the isolated
guest. Run `bash test_alpc_exit.sh native` and repeat with translated.
The test uses the snapshot writer as a separately registered client. Its
creation notification runs in the new process and leaves a process-local
ALPC handle open with an asynchronous request outstanding. No registry
import is requested. Only after the server has referenced the sender and
the child confirms registration does the harness terminate its own waiting
child. The listener remains open for a second independently registered
process. Each exit must produce one close notice, invalidate further
lookup and reply for the old request and preserve the referenced sender
until release. The fixture also checks eventual retirement of the old CID.

RM teardown matches the exact referenced command or reverse port on
disconnect or terminal handle close. Handle table and transport locks are
released before invoking cancellation. Process-exit notification remains
a separate rundown path. The queue tests use synthetic grants. A live
authenticated RM recipient and a designated launcher remain outstanding.

### Live RM transport and security trace handoff

The internal Executive entry points are declared in `whisky_rm_transport.h`.
An independent issuer must retain the client and service process objects,
both client ports, and the verifier evidence through synchronous disconnect.
Only the host silo is supported. A different silo, missing verifier, zero
grant, wrong service, disconnected endpoint or mismatched reverse owner
prevents binding. No ioctl, configuration setting or PE import can issue a
grant. Revoke through disconnect before releasing the launch evidence.
The production runtime has no designated authority.

The bridge accepts a captured command from its bound client, checks the
grant generation and rejects a foreign holder of the same port. Reverse
audit command 1 uses the 40-byte port header, command and storage DWORDs
and either up to 464 inline bytes or an eight-byte recipient pointer. A
packed array of 465 through 4096 bytes uses a read-only session page.
Larger arrays use writable, page-rounded backing up to the queue's 1 MiB
limit. Access is bound to the client's Executive object and Linux address
space. The client acknowledges through the matching reverse port.

Type 3 returns the release result after dispatch, even for a negative
reply. Preparation failures retain their own status. The worker revokes
backing by file identity and clears retained aliases. Reservation removal checks
file and address-space identity. Failed removal retains its references and
retries through unload; actual address-space teardown can own the remaining
removal. Secured-VAD semantics and shared-section negotiation remain open.

A terminal close or disconnect at either end cancels a pending delivery
before the session releases its references. A replacement session cannot
inherit a queued LSA record. Trace target publication separately verifies
its provider and logger, with the Executive protection and silo checks.

Diagnostic launch issuers and injected transport/failure probes belong to the
separate research archive. They are not production authority and are excluded
from the production source distribution. Their results cover synthetic grants,
transport cancellation and ownership; authenticated Windows delivery remains open.

The permanent offline validator accepts captured logs and matching artifacts:

    python3 -B scripts/verify_rm_live.py logs --binaries artifacts --paging LA48 --cpus 3

Supply the actual paging depth and CPU count. Privileged execution stays in an
isolated guest, with production restored and module/device removal verified after
diagnostic runs.
