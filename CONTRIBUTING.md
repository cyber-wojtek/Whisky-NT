# Contributing to Whisky-NT

Whisky is an experimental Windows NT compatibility project integrated into Linux. Its current implementation focuses on Windows kernel drivers and NT executive behavior. General Windows userspace compatibility remains a development goal.

Contributions are welcome across the entire project, including NT executive semantics, Linux integration, native Windows execution, driver infrastructure, semantic verification, build infrastructure, and documentation.

## Architectural principles

Contributions should preserve Whisky's fundamental architectural objectives:

- Linux remains the underlying host kernel.
- Windows binaries execute natively wherever possible.
- Windows binaries should not require modification.
- Compatibility must not depend on virtualizing Windows.
- Windows userspace and kernel-mode execution should share a coherent NT environment.
- NT interfaces must reproduce their actual semantics rather than merely provide successful return values.

The current kernel-integrated architecture supersedes the original ptrace-based implementation.

The module requires an explicit supervisor IBT policy when it loads and currently rejects `legacy_bitmap`. Changes to that policy must preserve Linux protection across CPU hotplug and power-management transitions. Validate policy changes in the disposable guest workflow and keep qualification-only build options separate from ordinary module builds.

New development should extend the current architecture rather than recreate the superseded syscall-supervision environment.

## Reverse engineering and compatibility target

Reverse engineering is a fundamental part of Whisky's development.

The primary Windows compatibility target is Windows 10 22H2, AMD64, build `19045.2965`, with the matching 19041.2965 kernel image.

Contributions implementing Windows-specific behaviour should establish the relevant NT contract through evidence obtained from the compatibility target.

Relevant evidence includes:

- Disassembly and control-flow analysis.
- PDB symbols and internal type information.
- Reconstructed data structures.
- Documented and undocumented NT interfaces.
- Observed Windows runtime behaviour.
- Reproducible semantic tests.
- Genuine Windows binary execution.

The repository has focused semantic fixtures and integrated regressions for NT executive behavior. Their coverage and current results are recorded in the README. Changes should identify the affected fixtures and preserve relevant regression coverage.
The import-provider, Timer2, DPC snapshot, MDL, and work-item fixtures are part of that coverage. Changes affecting PE callback targets or supervisor IBT must include the corresponding fixture results and identify whether the result is a build check, a guest runtime check, or a historical observation.

Document relevant symbol names, structure layouts, parameter semantics, observable side effects, and build-specific dependencies where applicable.

Distinguish verified reverse-engineering findings from assumptions and incomplete observations.

Reverse-engineered behaviour should be expressed through Whisky's own implementation. Do not introduce proprietary Windows source code or other material for which redistribution rights have not been established.

## Implementation standards

Whisky prioritizes semantic correctness.

Implementations should account for the complete observable contract of an NT interface, including relevant interactions with other executive subsystems.

Depending on the interface, this may include:

- Parameter validation and interpretation.
- Return values and NTSTATUS semantics.
- Object ownership, references, and lifetime.
- Memory allocation, ownership, and protection.
- Synchronization requirements.
- Execution contexts and IRQL restrictions.
- Supervisor IBT policy, CPU hotplug, and power-management transitions.
- Error and exception behaviour.
- Registry and configuration dependencies.
- Observable side effects.
- Cleanup and failure handling.

Arguments must not be silently discarded without evidence that the compatibility target does not use them in the relevant context.

Do not introduce arbitrary success paths, fabricated state, or driver-specific workarounds solely to advance initialization.

A passing test is meaningful only when the implementation satisfies the contract being tested.

Where complete implementation is not yet possible, explicitly identify the unsupported behaviour and its limitations.

## Areas of contribution

Contributions may address any part of Whisky's current architecture or intended NT compatibility environment, including:

- Native AMD64 PE execution.
- NT system-call handling.
- Windows-compatible virtual memory.
- NT Object Manager.
- NT Memory Manager.
- NT I/O Manager.
- Configuration Manager and Registry.
- Process and Thread Manager.
- Security Reference Monitor.
- Kernel Dispatcher.
- Kernel Transaction Manager.
- Driver loading and initialization.
- Interrupt and execution-context semantics.
- Structured exception handling and unwinding.
- HAL, PnP, and power-management interfaces.
- Linux kernel integration.
- Windows userspace execution.
- Semantic fixtures and regression testing.
- Build and environment preparation infrastructure.
- Documentation.

Major changes to the execution architecture, userspace-facing ABI, or executive subsystem design should preferably be discussed before substantial implementation work begins.

## Linux kernel integration

Whisky depends on architecture-specific Linux kernel facilities and internal implementation details.

Changes involving Linux kernel integration should identify relevant kernel-version and configuration dependencies.

Do not assume that behaviour observed on one Linux kernel release is necessarily valid on another.

Where practical, distinguish compatibility-specific logic from Linux kernel-version-specific integration code.

Kernel build failures and runtime failures should be reported separately.

## Testing

Changes should be accompanied by relevant verification.

Depending on the affected component, verification may include:

- Native Linux tests.
- Windows-target semantic fixtures.
- Kernel integration tests.
- Genuine Windows driver execution.
- Native Windows binary execution.
- Executive-wide regression tests.

Kernel-mode testing should initially take place in a disposable Linux environment, preferably the project's QEMU-based development environment.

QEMU provides development isolation. It is not part of Whisky's Windows compatibility mechanism.

### Semantic fixtures

Semantic fixtures should exercise the actual behaviour required by an NT contract.

Where relevant, tests should cover successful execution, failure cases, invalid inputs, state transitions, cleanup, and interactions between executive subsystems.

A fixture should not simply assert that an imported function returns success.

New fixtures should be reproducible using the documented Windows-target toolchain and should not depend on proprietary files being committed to the repository.

### Runtime verification

A runtime verification record should include:

- Whisky commit.
- Linux kernel release and relevant configuration.
- Compiler and toolchain versions.
- Windows build and relevant input binaries.
- Exact test commands.
- Expected and observed behaviour.
- Remaining limitations or untested execution paths.

Successful compilation does not establish runtime compatibility.

Successful driver initialization does not establish complete driver functionality.

A passing semantic fixture establishes only the behaviour exercised by that fixture.

## Before opening a pull request

- Build the affected components.
- Run applicable semantic and regression tests.
- Document changes to externally observable behaviour.
- Explain the evidence supporting Windows-specific implementation decisions.
- Identify incomplete implementations and known limitations.
- Check for regressions in related executive subsystems.
- Verify that no proprietary or private materials are included.

For changes affecting the kernel module, build against the intended Linux kernel using the provided kernel build workflow.

For changes affecting Windows-target fixtures, build and run the relevant fixtures using the documented toolchain and runtime environment.

If complete runtime verification was not possible, explicitly state this in the pull request.

## Windows files and reproducibility

Do not commit proprietary Windows binaries, installation images, PDB files, registry dumps, Windows SDK materials without redistribution rights, or other non-redistributable files.

Tests requiring genuine Windows files must accept user-supplied inputs or use the project's documented environment preparation workflow.

Avoid hardcoded personal paths and assumptions about individual development machines.

Generated build products, private logs, credentials, VM images, and temporary debugging artifacts must remain outside version control.

## Source provenance and licensing

Contributors must ensure that submitted material can legally be distributed under the applicable project license.

Preserve required copyright notices and third-party attribution.

Do not submit proprietary Windows source code, confidential material, or code obtained under incompatible licensing terms.

Where third-party implementations or documentation influence a contribution, provide appropriate attribution and comply with the applicable licensing requirements.

## AI-assisted contributions

AI-assisted development is permitted.

Contributors remain responsible for the correctness, provenance, maintainability, and licensing of submitted code, regardless of how it was produced.

AI-generated implementations are subject to the same engineering and verification requirements as manually written implementations.

Generated claims about Windows behaviour must be independently supported by evidence.

Do not present speculative implementations or unverified generated output as established NT semantics.

## Reporting issues

Issue reports should identify the affected component and provide sufficient information to reproduce the behaviour.

Where relevant, include:

- Whisky commit.
- Linux kernel release.
- Windows build.
- Expected behaviour.
- Observed behaviour.
- Relevant diagnostic information.
- Minimal reproducible test case.

Do not disclose credentials, private registry data, proprietary binaries, or sensitive system information.

Security-related issues should be reported according to [SECURITY.md](SECURITY.md).

## Development status

Whisky is actively evolving.

Its internal architecture, execution interfaces, userspace-facing ABI, and executive implementations may change as broader NT compatibility is established.

Contributions should support long-term semantic correctness, maintainability, and integration across the NT environment rather than treating the current implementation as a finished architecture.
