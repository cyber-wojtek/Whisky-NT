<p align="center">
  <a href="https://github.com/cyber-wojtek/Whisky-NT">
    <img src="logos/whisky-logo-transparent.png" alt="Whisky-NT logo" height="160">
  </a>
</p>

<h1 align="center">Whisky-NT</h1>

<p align="center">
  <strong>Reverse-engineered Windows NT compatibility on Linux — from userspace to kernel mode.</strong><br>
  Native execution. No Windows virtualization.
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
  <a href="#preparing-the-windows-environment">Setup</a> ·
  <a href="#building">Build</a> ·
  <a href="#testing">Testing</a> ·
  <a href="#reverse-engineering-and-development-methodology">Reverse engineering</a> ·
  <a href="#contributors">Contributors</a> ·
  <a href="#support-whisky-nt">Support</a>
</p>

---

Whisky-NT is an experimental reimplementation of the Windows NT environment, developed through reverse engineering of Windows NT and integrated directly into Linux.

Its objective is to execute unmodified Windows applications, native system processes, and kernel drivers without virtualizing Windows or replacing the Linux kernel. Whisky reconstructs NT executive interfaces, internal data structures, execution semantics, and subsystem interactions through analysis of genuine Windows binaries.

**Linux remains the host kernel. Whisky provides the NT environment expected by Windows binaries.**

> [!IMPORTANT]
> Whisky is under active development and remains substantially incomplete. Native Windows kernel driver execution has been demonstrated, but general Windows application and driver compatibility is not yet established. Test only in a disposable Linux environment.

## Objectives

- Native execution of unmodified AMD64 Windows binaries.
- Windows userspace and kernel-mode compatibility within a unified NT environment.
- Native execution and functional operation of Windows kernel drivers.
- Implementation of Windows NT system calls and executive services.
- Windows-compatible memory management, process management, object namespaces, security, and I/O.
- Integration with the underlying Linux system, without virtualizing Windows or replacing the Linux kernel.

The objective is to reproduce the actual semantics expected by Windows binaries, rather than merely satisfy imported symbols or provide application-specific workarounds.

## Architecture

Whisky implements a unified Windows NT execution environment integrated directly into the Linux kernel. Windows userspace and kernel-mode binaries are intended to share executive services, object namespaces, memory-management infrastructure, security semantics, and I/O facilities.

Windows machine code executes natively on the processor, while Whisky provides the underlying NT interfaces and execution semantics. Linux remains responsible for the underlying system resources.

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

The module exposes a control interface through `/dev/whisky_ntmm`. Its userspace-facing ABI is defined in [`whisky_ntmm.h`](whisky_ntmm.h). The implementation uses architecture-specific Linux kernel facilities and is initially focused on AMD64 systems.

### Windows execution context and Linux segment state

Runtime Linux kernel text patching for GS context management is disabled and removed from the module build. The current experimental call bridge keeps Linux GS active and installs a task-local KPCR view through FSBASE while Windows code runs. Native callbacks restore the task's host FS base, then return to the KPCR FS base. The shared NT call bridge preserves Linux callee-saved registers across Windows callbacks. Exact-target runtime fixtures established that Linux per-CPU module storage can be reached through absolute GS displacements on all six CPUs, and that FSBASE plus an `FS:[0]` cell survives task migration from CPU 0 to CPU 1.

The loader uses a module-local x86 decoder to translate GS overrides throughout PE exception ranges and other statically reachable executable code. It rewrites GS segment overrides to FS without changing instruction lengths, and redirects absolute `GS:[0x188]` CurrentThread loads to a task-local slot. Each task has a KPCR view with its own KTHREAD pointer. A per-CPU KPRCB bank is copied into that view on NT entry/resume and saved on suspension/exit. CurrentPrcb points to the task's active PRCB view, and processor Number, Group, and GroupIndex are refreshed from the executing Linux CPU.

The exact guest `vmlinux` confirms that `kernel_fpu_begin_mask` increments the preemption count and that `__switch_to` saves the outgoing FSBASE and restores the incoming task's FSBASE. Whisky keeps direct Windows execution inside that preemption-protected frame. Native imports restore the host FSBASE before Linux implementations can block; resume reloads the task PRCB and the import thunk reinstalls KPCR FSBASE. Migration and hotplug fixtures cover these transitions. Exact ntoskrnl entry disassembly stores `0x1f80` at KPCR+`0x180` before installing that KPCR as GS base. This is KPRCB.MxCsr at offset `+0`, and the per-CPU PRCB banks now start with that value. The same entry captures SGDT, SIDT, STR, and SLDT state into KPCR/KPRCB fields. Whisky refreshes those fields from the active Linux CPU without changing its descriptor registers, and the GS fixture compares them against the live registers. Linux's descriptor tables remain active; Windows-specific IDT interrupt entry is not installed. A QEMU-injected NMI was delivered on CPU 0 during a long-running Windows DriverEntry while its KPCR FS context was active. The guest NMI count increased by 40 and the post-NMI GS/PRCB fixture passed. This exercises Linux's active IDT/NMI entry and return, while Windows-specific interrupt dispatch remains unverified. Exact ntoskrnl exception stubs also save and restore GS+`0x27a` and test bit 1 at GS+`0x27e`. Exact IPI initialization traces show these bytes are speculation-control shadows at PRCB+`0xf8..0xfe`, with active/target/desired SPEC_CTRL bytes at `+0xfa`, `+0xfb`, and `+0xfd`. Whisky samples Linux's current SPEC_CTRL MSR into the active and desired shadow bytes without writing host MSRs; the GS fixture verifies the active shadow against MSR 0x48. Policy-driven pending flags remain target-specific. The Age-mismatched PDB calls the surrounding bytes padding and is not accepted as exact evidence. The exact ACPI image uses only 28 `GS:[0x188]` CurrentThread loads, all inside `.pdata`; the exact PCI image has no GS-relative instructions. Neither boot driver directly accesses the descriptor metadata. GS translation decodes PE runtime-function ranges and follows reachable direct calls/branches and RIP-relative LEA targets rooted at the image entry, exports, validated Guard CF targets, and DIR64 relocation pointers into executable sections. This covers common leaf functions without unwind records and address-taken callbacks held in static data. Semantic fixtures verify leaf GS functions reached through a conditional branch, indirect tail dispatch, and a relocated static function pointer. Runtime-computed indirect targets and code unreachable from these roots remain outside the verified coverage. Host-originated callback targets now pass through image-owned ENDBR thunks that jump directly to the original PE code. On the exact guest, this allows ACPI DriverEntry to return success and begin PnP processing. ACPI then makes an internal PE indirect call to a target without ENDBR, which triggers Linux kernel IBT's fatal #CP path. The direct thunk covers entry from the host bridge but does not cover PE-to-PE indirect branches. Disabling Linux IBT during Windows execution would leave asynchronous Linux handlers running without that protection, so it is not part of the current model. Processor-bank refresh is covered across blocking waits, ordinary CPU migration, CPU 1 offline/online while the NT frame is suspended, and a PE function-table callback that blocks inside a nested NT-to-Linux call before migrating. Asynchronous exception dispatch into Windows code, nested exception behavior under interruption, and full execution-context lifetime remain unverified. The exact guest's NMI watchdog remains disabled because its enable control is unsupported by this guest.

The current exact 19041.2965 reference PE records RSDS GUID `89284D0C-A6AC-C827-4B9A-44BD5AF9290B`, Age 1. The available same-GUID PDB is Age 5, including the copy stored under an Age 1 cache path. The older `F57E740B-088E-5056-E8AF-0772F1CC5BEB` PDB is also mismatched. These symbols supply candidate names and layouts that require corroboration against the exact image instructions. No available PDB is treated as an exact match. A separate Windows 10 2004 layout source agrees on KPCR GDT base at `+0`, TSS base at `+8`, UserRsp scratch at `+0x10`, self at `+0x18`, CurrentPrcb at `+0x20`, IDT base at `+0x38`, embedded PRCB at `+0x180`, KPRCB.MxCsr at `+0x0`, CurrentThread at `+0x8`, Number at `+0x24`, TR selector at PRCB+`0x170`, and LDTR selector at PRCB+`0x172`. Exact entry disassembly confirms descriptor-state capture, MxCsr initialization, and the KPCR/PRCB relationship. Exact call paths also select per-CPU GS increment offsets `0x2ed0/0x2ed4` in `CcCopyReadEx`, `0x8110` in `CcMapData`, and `0x86c8/0x86d8` in `ExAcquireSharedWaitForExclusive`, all inside the declared PRCB bank. The 22H2 layout page omits the embedded PRCB and reports a truncated PRCB extent, while exact ntoskrnl instructions access fields through at least `+0x9018`. These sources corroborate the prefix but do not establish the complete 19041.2965 structure. Further exact-build binary evidence is still needed for the full layouts and lifecycle semantics.

The exact-target six-vCPU regression exercises the FS bridge, loader GS translation, task-local CurrentThread reads, PRCB CurrentThread indirection, KPRCB.MxCsr initialization and `LDMXCSR` execution, dynamic `GS:[RAX]` per-CPU counter updates, GDT/IDT/TSS metadata, both processor-number APIs, processor Number/Group/GroupIndex consistency, dynamic function-table registration and lookup, hardware exception dispatch, null-record target unwind, collided unwind, pool-raise handling, legacy MXCSR restoration, and XMM/YMM state restoration. The dynamic-offset fixture increments the exact `CcCopyReadEx` per-CPU counter at `GS:[0x2ed0]`, verifies the change, and restores the prior value. No-unwind leaf fixtures reached by conditional flow, RIP-relative indirect dispatch, and a relocated static function pointer verify GS translation outside `.pdata`. A timer fixture pins DriverEntry to CPU 0, performs a timed direct GS probe, and requires the CPU 0 local APIC timer count to increase during that call. An NMI fixture uses QEMU's monitor to inject NMIs into CPU 0 during Windows DriverEntry and verifies GS/PRCB state after Linux handles and returns from the NMI. A migration fixture pins a Windows driver entry to Linux CPU 0, blocks in `KeWaitForSingleObject`, moves the task to CPU 1, and verifies processor identity and direct GS-derived KPCR/KPRCB fields after resume. A nested fixture blocks inside a PE function-table callback reached through `RtlLookupFunctionEntry`, migrates the task from CPU 0 to CPU 1, and checks the processor context after the callback returns. A hotplug fixture blocks the frame on CPU 1, offlines and restores that CPU while the task waits, moves the task to CPU 2, and repeats the identity checks. Timer, migration, nested callback, hotplug, focused SEH, and integrated executive regressions pass on Linux `7.3.6-arch1-1`. These checks cover their controlled wait boundaries and do not establish all asynchronous exception, NMI, or context-lifetime behavior.

The loader reserves one page after each executable PE image for image-local IBT landing pads. It recognizes the bounded image-relative switch-table form used by ACPI 19041.1741, writes ENDBR64 pads that restore the original destination register and jump directly to the original internal label, and rewrites only that table's entries. The pads preserve the original stack, flags, and target register at the destination and are made read-only executable with the image's final protections. The PE load response reports the installed pad count. Generated pads contain no stack or memory operations beyond instruction fetch, so ordinary exception and unwind paths continue at the original PE target. Faults taken exactly in a generated pad remain outside the verified asynchronous SEH boundary.

Set `WHISKY_EXPECT_IBT_LANDING_COUNT=391` when running `pe_loader_test` against the exact ACPI image to assert all five discovered relative switch-table transformations.

`preempt_notifier` is not a patchless fallback on the current target. Enabling it transitions a jump label used by `__schedule` and `finish_task_switch`, which modifies live Linux text. A future generic scheduler extension may be considered only after the no-patch translation path is exhausted and after a narrowly scoped design is presented for review.

### Windows userspace

Whisky's architecture is intended to support Windows userspace through native execution of PE binaries and kernel-integrated handling of NT system calls.

The long-term objective is for Windows userspace binaries to interact with this environment through the same NT contracts used on Windows, including process and thread management, virtual memory, object management, synchronization, registry operations, security, and I/O.

General Windows userspace compatibility remains incomplete.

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

This is a tested subset, not complete Windows SEH compatibility. Unsupported unwind operations and malformed metadata are rejected. If an exception is unhandled or an unwind cannot reach its target, the current kernel path panics rather than providing Windows-equivalent process recovery. The exact-target fixtures cover the paths listed above, while full Windows equivalence remains unverified.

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

This table describes the intended architectural scope, not a claim that every listed subsystem is complete.

## Current development status

Development currently prioritizes genuine Windows kernel driver execution and correct NT executive semantics as foundations for broader Windows compatibility.

Whisky executes genuine Windows AMD64 kernel binaries. ACPI and PCI pass DriverEntry, PCI-root AddDevice and StartDevice, resource filtering and assigned-function enumeration. A relinquished guest display completes PCI's genuine synchronized configuration probe and receives a native PDO with target-derived instance Registry state. Linux-owned PCI functions appear through separate native bridge PDOs with actual identity, topology and read-only physical configuration access. Explicit ownership gates physical writes. Focused handoff testing verifies bridge removal and Linux driver reattachment.

Shared PnP identity publication implements capability capture, globally unique and parent-relative instance IDs, persisted parent prefixes and Registry properties. Native root reporting and Registry-backed root PDO enumeration pass an independent AddDevice/StartDevice/property fixture. These batches preserve integrated SEH, DPC, Registry and genuine partmgr lifecycle regressions. The ordered boot graph is progressing through msisadrv and vdrvroot. Complete downstream resource arbitration, functional Linux bridge adapters, DMA/IOMMU handoff, per-function handback on an active root and full graph removal remain incomplete.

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
| PnP and power management | BusRelations reconciliation and focused child removal pass; native devnode/DRIPS contracts pass focused and integrated tests. PCI root interface passes bounded focused tests. Resource assignment, started-stack removal and complete teardown remain incomplete |
| General Windows userspace compatibility | Incomplete |
| General Windows driver compatibility | Incomplete |

### Driver initialization

Development has involved genuine Windows system drivers, including `null.sys`, `hwpolicy.sys`, `tm.sys`, `clfs.sys`, `afd.sys`, `acpi.sys`, `partmgr.sys`, and `pci.sys`. Exact-media runtime runs have passed PCI DriverEntry and the firmware PDO StartDevice path. PCI's class-0x6B query and range-list setup execute, while subsequent WDF/ACPI and PnP processing remain under investigation.

Successful driver initialization and integration milestones have been demonstrated for selected drivers, including `null.sys`, `tm.sys`, `clfs.sys`, `partmgr.sys`, and the active HAL/TTM path used by `acpi.sys`. Other drivers remain under investigation or require additional NT executive functionality.

Successful DriverEntry does not establish complete functional compatibility. The current ACPI BusRelations worker has reached ACPI dispatch, but full relation reconciliation, child PDO lifecycle, and combined ACPI/PCI teardown have not passed on the latest build.

### Semantic validation

Whisky includes dedicated Windows-target semantic fixtures and regression tests covering memory management, pool allocation, exception handling, object management, registry operations, synchronization, I/O, HAL, TTM, and PnP behavior. Development aims to reproduce the selected Windows compatibility target rather than introduce arbitrary success paths to allow a particular driver to initialize.

The last recorded integrated Executive baseline passed Registry query and mutation semantics, RTL bitmap and range-list behavior, ETW lifecycle, PnP interface replay and rundown, target-device relation callbacks, GS translation and PRCB identity fixtures, SEH lookup and unwinding, IRP completion and cancellation, pool and section contracts, Object Manager access, shared-handle lifetime, and syscall-dispatch restoration. The latest dependency, CREATE, and BusRelations changes have not yet been checked against that full baseline. The focused RTL string fixture builds, but its image-unload check returned `EBUSY` and needs follow-up.

The active HAL/TTM fixture previously passed with a genuine partmgr lifecycle and clean image/module teardown. Re-run that lifecycle on the latest source before treating it as regression coverage for current changes.

The class-0 `ZwQuerySystemInformation` fixture checks the exact 0x40-byte size, page size at offset 0x08, current processor-group affinity mask at 0x30, one-byte population count at 0x38, and untouched reserved padding. The six-vCPU guest exercises processor group zero. Those prior passes predate the current ACPI/PCI dependency and BusRelations changes.

<details>
<summary>Verified Windows media and TTM source fingerprints</summary>

The verified guest set uses Windows 10 19045.2965 media and the matching 19041.2965 kernel image. The latest recorded TTM verification used the following fingerprints:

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

This build is intentionally selected as the reference for reverse engineering, implementation, and semantic validation. Internal Windows structures, exports, implementation details, and behavioral contracts may differ between releases. Other Windows builds are not currently guaranteed to work.

The selected Windows build supplies reference binaries and compatibility requirements; it is not a guest operating system required to run Whisky.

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

Reference: [Windows 10 22H2 build 19045.2965 AMD64 on UUP Dump](https://uupdump.net/selectlang.php?id=baa6fbf9-7467-4ffa-8a30-289aad2d9aa5).

The download script is pinned to this identifier and validates the title, build, and architecture before downloading. Do not silently substitute another Windows release when reproducing build-specific compatibility results.

#### Alternative: official Microsoft installation media

If historical UUP packages are no longer available on Microsoft's servers, the required installation image may also be available directly from [Microsoft's Windows 10 ISO download page](https://www.microsoft.com/en-us/software-download/windows10ISO).

Select Windows 10 22H2 and the 64-bit (AMD64) architecture. The reference installation media corresponds to the May 2023 build **19045.2965**. Microsoft may change the media it serves; verify that the downloaded image matches the intended build.

Known SHA-256 checksums for the reference media:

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

This is a temporary environment preparation mechanism intended to be superseded as Whisky's installation and initialization infrastructure develops.

### Preparing driver graph tests

The driver graph test can run the `partmgr.sys` path, the ACPI path, the PCI path, or a combined ACPI/PCI path. The ACPI and PCI paths use `WppRecorder.sys` and `PSHED.DLL` as import providers. Pass the extracted `windows/C/Windows` directory as the Windows root argument. See the test's usage output for the exact argument order for each path.

For driver graph tests requiring Registry values, `scripts/registry_hive_snapshot.py` reads `Select\Current` and exports `Select`, the selected `ControlSetNNN\Control`, and that control set's `Services` branch into the test's `WHR2` snapshot format. It maps the selected control-set paths to `CurrentControlSet` and includes key last-write timestamps. Older `WHRG` snapshots remain readable. The exporter requires the Python `hivex` module.

```sh
python3 scripts/registry_hive_snapshot.py \
  windows/C/Windows/System32/config/SYSTEM \
  windows/files/system.whr2
```

On the Windows 10 19045.2965 reference hive, `Select\Current` is 1, so the exported service configuration comes from ControlSet001. Its `ServiceGroupOrder` places WdfLoadGroup before Boot Bus Extender, followed by System Bus Extender and SCSI miniport. The Boot Bus Extender tag order begins with AcpiEx (tag 7), then msisadrv (tag 2), isapnp and PCI (tag 3), and vdrvroot (tag 4). partmgr and PDC are also boot-start members of that group without a `Tag` value. Equal tags and untagged entries require the selected hive's actual service enumeration and runtime PnP dependencies to establish their effective order.

The driver graph test compiles the extracted `errata.inf` in userspace into Whisky's versioned `WEM1` Executive Metrics representation before passing it to the kernel. The kernel validates and loads that representation, registers Whisky-local kernel callback implementations, and evaluates rules using registered providers. It does not parse the text INF. The PE loader checks the loaded `ntoskrnl.exe` CodeView GUID and age against the expected Windows 10 kernel identity when loading the matching kernel callback descriptors.

For example, the `partmgr.sys` path accepts the registry snapshot as its final argument:

```sh
WHISKY_EM_DATABASE=windows/files/INF/errata.inf \
  ./driver_graph_test windows/files/System32/ntoskrnl.exe \
  windows/files/System32/hal.dll \
  windows/files/System32/drivers/wmilib.sys \
  windows/files/System32/drivers/partmgr.sys \
  windows/C/Windows windows/files/system.whrg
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

Where supported, `BUGCHECK_PANIC=0` disables the module's panic-on-bugcheck test policy. This does not prevent other kernel failures.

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

The optional CMake workflow builds the kernel module and CMake-managed supporting components:

```sh
cmake -S . -B build -DKDIR=/lib/modules/$(uname -r)/build
cmake --build build
```

### Windows-target semantic fixtures

The semantic fixtures are compiled as native AMD64 Windows images using Clang and LLVM tools. For example:

```sh
make seh-semantic-test
make rtl-bitmap-semantic-test
```

Other `*-semantic-test` targets follow the same convention. The fixture toolchain can be configured through `CLANG`, `LLD_LINK`, `LLVM_LIB`, and `WINDOWS_TARGET`.

Generated `.obj`, `.lib`, and `.sys` files are build artifacts and should not be committed.

## Testing

Whisky's kernel-mode infrastructure is experimental and should initially be tested in a disposable Linux environment.

QEMU is used during development to isolate experimental Linux kernel behavior from the developer's primary system. **QEMU is not Whisky's Windows compatibility mechanism.** Within the Linux testing environment, Windows binaries execute natively through Whisky. No virtualized Windows operating system is involved.

### Test infrastructure

| Test | Purpose |
|---|---|
| `probe_test` | Memory-management infrastructure |
| `pe_loader_test` | PE image handling and metadata validation |
| `provider_graph_test` | Image dependencies and import-provider relationships |
| `driver_graph_test` | Driver dependencies and initialization for `partmgr.sys`, ACPI, and PCI paths |
| `dispatcher_graph_test` | NT dispatcher integration |
| `nt_dispatch_test` | NT dispatch and executive integration, including Registry, ETW, PnP, SEH, IRP, pool, section, Object Manager, syscall-dispatch, processor migration, nested callback migration, and CPU hotplug regressions |
| `hal_query_semantic_test.sys` | HAL information classes, power-memory storage, SleepStudy helper, and TTM terminal and queue contracts |
| `pnp_target_relation_test.sys` | Target-device relation IRP dispatch, callback delivery, unregister, and teardown |
| `rtl_bitmap_semantic_test.sys` | Rtl bitmap hint/wrap semantics, range lists, RunOnce, and extended system information queries; loaded by `nt_dispatch_test` |

Some tests require genuine Windows system files, including `ntoskrnl.exe`, `hal.dll`, `ntdll.dll`, `PSHED.DLL`, and selected Windows drivers. The driver graph test's optional Registry input is a separate exported `WHR2` or legacy `WHRG` snapshot, not a raw hive.

Build `rtl_bitmap_semantic_test.sys` with `make rtl-bitmap-semantic-test` before running `nt_dispatch_test`. The fixture covers selected bitmap hint and wraparound cases, range-list conflicts, RunOnce success/failure behavior, and extended system information queries. It does not establish full Windows conformance.

These inputs must be supplied by the user or obtained through the documented preparation procedure.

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
      <sub>Contributor</sub>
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

## Project status

Whisky is under continuous development. The current implementation establishes the foundations of a unified Windows NT compatibility environment integrated directly into Linux.

Native Windows kernel execution is already a demonstrated capability. Broader NT compatibility, including userspace execution under the current architecture, remains an ongoing engineering objective.

---

<p align="center"><strong>Linux remains the kernel. Whisky provides the NT environment.</strong></p>
