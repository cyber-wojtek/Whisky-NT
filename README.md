# Whisky-NT

Whisky-NT is an experimental Linux kernel module and test suite for exploring a narrow NT-compatible execution boundary inside a Linux kernel. The project studies how selected Windows kernel concepts can be represented while the host remains a Linux kernel. It is a research project and does not claim general Windows or Wine compatibility.

## Architecture

The `whisky_ntmm` DKMS module exposes a misc device at `/dev/whisky_ntmm`. Its implementation is split between the main NT memory and dispatch boundary in `whisky_ntmm_core.c`, structured exception handling support in `whisky_seh.c`, and small x86-64 assembly entry and no-fault helpers. The public header `whisky_ntmm.h` defines the user-space ioctl ABI.

The module currently combines several experimental paths.

- A bounded user mapping experiment allocates module-owned pages, creates a separate upper page-table branch for each address space, changes read, write, and execute protections, and removes mappings through MMU-notifier cleanup.
- A PE loader copies supplied x86-64 Windows images into kernel-owned memory, applies relocations, resolves imports between staged images, checks executable sections, and can invoke selected driver entry and unload paths.
- NT dispatch support covers selected APC, IRP, pool, registry, token, ETW, PnP, and system-thread operations used by the included fixtures.
- SEH and unwind support parses Windows runtime-function metadata and supplies the assembly callbacks needed by the emulation boundary.

The repository includes user-space probes, graph and dispatch tests, and freestanding Windows-target semantic fixtures. The `.def` files describe the small imported symbol sets used when those fixtures are linked. They are test inputs, not Windows system binaries.

## Demonstrated capability

The source tree demonstrates the following at the time of this snapshot.

- The module builds as an out-of-tree Linux kernel module on the recorded host kernel, Linux `6.18.66-1-lts`, using the kernel build interface.
- User-space probes compile with a normal Linux C toolchain.
- The semantic fixtures can be compiled and linked as x86-64 Windows native images with Clang and LLVM's linker tools when those tools are installed.
- The probe sources exercise PTI-root reporting, shared mappings, upper mappings, protection transitions, PE metadata checks, import-provider graphs, dispatcher behaviour, and SEH metadata through the module device.

A fixture build or a Linux-host test executable does not establish compatibility with a Windows release. No Windows guest version was recorded with this snapshot. Runtime claims should be accompanied by a reproducible QEMU configuration, guest build number, host kernel release, and exact input files.

## Current limitations and risks

The module is highly dependent on x86-64 Linux kernel internals, exported symbols, page-table layout, ftrace behaviour, and the target kernel configuration. It is not a stable kernel ABI and has no compatibility promise across kernel releases. Incorrect inputs or a kernel bug can panic the host, corrupt memory, or leave a test VM unusable.

The QEMU lab is the supported environment for loading the module. The implementation does not provide complete NT object, I/O, memory-manager, driver, security, or Windows API coverage. Pageable image backing, stable-address reclaim, and many memory-manager registry mappings remain incomplete. The semantic fixtures cover selected contracts and are partial checks, not complete Windows conformance tests.

## Dependencies

A Linux build needs the following.

- A configured Linux kernel build tree for the target kernel, normally `/lib/modules/$(uname -r)/build`.
- GNU Make, GCC or another Linux C compiler, and standard Linux development headers.
- Clang, `lld-link`, and `llvm-lib` for the freestanding Windows-target fixture targets.
- CMake 3.20 or newer for the optional CMake workflow.
- DKMS only when installing the module through a DKMS-managed system.
- A disposable x86-64 QEMU environment for module loading and integration tests.

The repository does not ship Windows binaries, PDB files, registry dumps, VM images, or Windows SDK files.

## Build

Build the module directly against a selected kernel tree.

```sh
make KDIR=/lib/modules/$(uname -r)/build
```

`KDIR` may point to any compatible configured kernel build directory. `BUGCHECK_PANIC=0` disables the module's panic-on-bugcheck test policy when the target supports that option.

Build the Linux-host probes with Make.

```sh
make probe-test nt-dispatch-test pe-loader-test provider-graph-test driver-graph-test dispatcher-graph-test
```

Build the module and the three CMake-managed probes in an isolated directory.

```sh
cmake -S . -B build -DKDIR=/lib/modules/$(uname -r)/build
cmake --build build
```

Build a Windows-target semantic fixture with the LLVM tools.

```sh
make seh-semantic-test
```

The other `*-semantic-test` targets follow the same pattern. They produce ignored `.obj`, `.lib`, and `.sys` files in the build directory. Set `CLANG`, `LLD_LINK`, `LLVM_LIB`, and `WINDOWS_TARGET` when the tools or target triple are installed under different names.

## Isolated testing

Do not load this module on a production host. In a disposable QEMU guest, build the module against the guest kernel, install or load it using the guest's normal kernel-module workflow, and verify that `/dev/whisky_ntmm` is available before running a probe.

The integration tests deliberately require caller-supplied files. Keep them outside Git and pass their paths on the command line.

- `pe_loader_test` accepts one Windows PE image and expected metadata values.
- `provider_graph_test` accepts `ntoskrnl.exe`, `hal.dll`, `wmilib.sys`, and a consumer driver. Its optional module-import mode uses the locally built provider and consumer fixtures.
- `driver_graph_test` accepts `ntoskrnl.exe`, `hal.dll`, `wmilib.sys`, a consumer driver, and a Windows system root. An ACPI variant also accepts `WppRecorder.sys` and `acpi.sys`.
- `nt_dispatch_test` looks for `ntdll.dll`, `null.sys`, `hwpolicy.sys`, and the locally built semantic fixtures. It first checks `C/Windows/System32/...` and then the current directory.
- `probe_test` exercises the shared and upper mapping paths and does not need Windows files.

Supply files copied from a Windows installation that you are authorised to use. Do not commit those files or registry exports. The exact Windows build, image hashes, and QEMU command line belong in a private test record.

## Linux and Windows version record

The module source was built in this snapshot against Linux kernel `6.18.66-1-lts` on x86-64. The source does not record a Windows guest release, and no Windows version is claimed as tested here. Record the guest build number before describing a Windows runtime result.

## Project status

This is active research code. The initial public repository should be treated as a reviewable snapshot while development continues elsewhere. UAPI changes, kernel-version ports, and broader NT coverage are expected to be breaking changes until the project establishes compatibility tests and a release policy.

## Licensing

All files in this snapshot are released under GPL-2.0. See [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md).

## Preparing Windows files

The repository includes two scripts under [`scripts/`](scripts/). They write to `./windows` by default, which is ignored by Git. Set `WHISKY_WINDOWS_DIR` or pass `--output-dir` to place the material elsewhere.

`download-windows-iso.sh` validates the fixed UUP Dump identifier `fecdba26-1a88-4564-8b2e-4c2853eb9bf0` against Windows 10 22H2 build `19045.6456`, AMD64, then downloads the UUP converter package, resumes interrupted transfers, runs the generated Linux converter, verifies the ISO, and writes a sidecar JSON record containing the identifier, build, architecture, source URLs, and ISO SHA-256. It refuses a different build. The converter workspace is retained by default so a failed download or conversion can resume. Use `--clean-work` after a successful run when it is no longer needed.

Install the converter dependencies through your distribution package manager, or opt into the script's Debian/Ubuntu installation path.

```sh
INSTALL_DEPENDENCIES=1 scripts/download-windows-iso.sh
```

`extract-windows-files.sh` is temporary preparation infrastructure intended to be superseded when Whisky's fixture ABI stabilizes. It verifies the sidecar metadata, extracts `install.wim` or `install.esd` image index 1 by default, and prepares the full root at `windows/C/Windows`. It also copies and hashes the exact PE inputs currently required by the source tests under `windows/files`.

```sh
scripts/extract-windows-files.sh \
  --iso windows/Windows-10-22H2-19045.6456-amd64.iso
```

The prepared root is the `windows-root` argument for `driver_graph_test`. The copied files are `ntoskrnl.exe`, `hal.dll`, `ntdll.dll`, `wmilib.sys`, `partmgr.sys`, `acpi.sys`, `WppRecorder.sys`, `null.sys`, and `hwpolicy.sys`, using their `System32` and `System32/drivers` paths from the Windows image. The driver graph test can use either the `partmgr.sys` path or the ACPI path with `WppRecorder.sys` and `acpi.sys`. The dispatch test discovers `ntdll.dll`, `null.sys`, and `hwpolicy.sys` below `C/Windows` when run from a directory containing that tree.

An ISO from another source must be explicitly acknowledged with `ALLOW_UNVERIFIED_ISO=1`. This bypass is intended for controlled experiments and does not change the fixed-build download script.
