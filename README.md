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

This is a tested subset, not complete Windows SEH compatibility. Unsupported unwind operations and malformed metadata are rejected. If an exception is unhandled or an unwind cannot reach its target, the current kernel path panics rather than providing Windows-equivalent process recovery. SEH remains under active development and must be validated in a disposable kernel environment.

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

Whisky has progressed beyond static PE loading, import resolution, and isolated function stubs. Genuine Windows AMD64 kernel driver execution and initialization have been demonstrated, alongside runtime tests of individual executive contracts.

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
| AMD64 SEH and unwinding | Implemented subset with semantic fixture coverage; incomplete and under continuing validation |
| HAL infrastructure | Partial implementation |
| PnP and power management | Core lifecycle contracts verified; ACPI and PCI progression continues |
| General Windows userspace compatibility | Incomplete |
| General Windows driver compatibility | Incomplete |

### Driver initialization

Development has involved genuine Windows system drivers, including `null.sys`, `hwpolicy.sys`, `tm.sys`, `clfs.sys`, `afd.sys`, `acpi.sys`, `partmgr.sys`, and `pci.sys` dependency graph staging.

Successful driver initialization and integration milestones have been demonstrated for selected drivers, including `null.sys`, `tm.sys`, `clfs.sys`, `partmgr.sys`, and the active HAL/TTM path used by `acpi.sys`. Other drivers remain under investigation or require additional NT executive functionality.

Successful driver initialization does not establish complete functional compatibility. Runtime compatibility claims are limited to operations and execution paths that have actually been validated.

### Semantic validation

Whisky includes dedicated Windows-target semantic fixtures and regression tests covering memory management, pool allocation, exception handling, object management, registry operations, synchronization, I/O, HAL, TTM, and PnP behavior. Development aims to reproduce the selected Windows compatibility target rather than introduce arbitrary success paths to allow a particular driver to initialize.

The current integrated regression passes Registry query and mutation semantics, RTL bitmap and range-list behavior, ETW lifecycle, PnP interface replay and rundown, target-device relation callbacks, SEH lookup and unwinding, IRP completion and cancellation, pool and section contracts, Object Manager access, shared-handle lifetime, and syscall-dispatch restoration. The focused PnP run reports `PNP_ONLY PASS`.

The active HAL/TTM fixture creates a native PDO, enumerates it into a terminal queue, assigns and evacuates it, verifies event ordering, exercises selector `0x100A` for missing and mismatched devices and DWORD values 0, 1, and 2, observes asynchronous wake-state application, and removes it through PnP teardown. The exact-media partmgr graph passes with this fixture and clean image and module teardown.

The class-0 `ZwQuerySystemInformation` fixture checks the exact 0x40-byte size, page size at offset 0x08, current processor-group affinity mask at 0x30, one-byte population count at 0x38, and untouched reserved padding. The current six-vCPU guest exercises processor group zero. Its post-correction full regression with `WHISKY_SEH_RAISE_TEST=1`, PnP-only run, and genuine partmgr lifecycle all pass.

<details>
<summary>Verified Windows media and TTM source fingerprints</summary>

The verified guest set uses Windows 10 19045.2965 media and the matching 19041.2965 kernel image. The latest recorded TTM verification used the following fingerprints:

| Artifact | SHA-256 |
|---|---|
| Core source | `5d78a11688764a8dd5e760f37b4155ef45a25c5927da3397e74003512d69996f` |
| Guest module | `615239edd045e88fdd8369ddea5ac2a1884fb0458728156fcebcfe5e0210e1ba` |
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

These include `ntoskrnl.exe`, `hal.dll`, `ntdll.dll`, `PSHED.DLL`, `wmilib.sys`, `partmgr.sys`, `acpi.sys`, `WppRecorder.sys`, `null.sys`, and `hwpolicy.sys`. It also copies `Windows/INF/errata.inf` to `windows/files/INF/errata.inf` for the NT Executive Metrics catalog.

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

For driver graph tests requiring Registry values, `scripts/registry_hive_snapshot.py` exports the `Select`, `ControlSet001\Control`, and `ControlSet001\Services` branches from the user's Windows SYSTEM hive into the test's `WHR2` snapshot format. The snapshot includes key last-write timestamps. Older `WHRG` snapshots remain readable. The exporter requires the Python `hivex` module.

```sh
python3 scripts/registry_hive_snapshot.py \
  windows/C/Windows/System32/config/SYSTEM \
  windows/files/system.whrg
```

The exporter copies `Select` and `ControlSet001` values. It does not select a different control set based on the `Current` value.

The driver graph test loads the NT Executive Metrics catalog from the extracted `errata.inf` when `WHISKY_EM_DATABASE` points to it. Executive Metrics registration also checks the loaded `ntoskrnl.exe` CodeView GUID and age against the expected Windows 10 kernel identity, so a kernel from another build may be rejected.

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
| `nt_dispatch_test` | NT dispatch and executive integration, including Registry, ETW, PnP, SEH, IRP, pool, section, Object Manager, and syscall-dispatch regressions |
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
