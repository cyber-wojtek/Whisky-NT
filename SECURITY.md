# Security Policy

Whisky-NT is experimental Windows NT compatibility software integrated into Linux. Its current implementation focuses on executing selected Windows kernel drivers and providing NT executive services. General Windows userspace compatibility remains incomplete.

The implementation includes security-sensitive components such as PE loading, Windows kernel driver execution, NT executive services, and kernel-integrated system-call handling.

## Security model

Whisky is not currently a security sandbox.

Windows kernel drivers execute natively with kernel privileges within the Linux execution environment. Whisky does not establish a security boundary equivalent to a virtual machine or a separate physical system.

Windows-compatible address spaces, object namespaces, security descriptors, access tokens, and execution interfaces must not be interpreted as guarantees of isolation from the Linux host.

The module also requires an explicit supervisor IBT policy at initialization. Policy qualification changes Linux supervisor CET state across CPUs and during hotplug or power-management transitions. Run that work only in a disposable guest and treat qualification-only modes as development controls.

Whisky reconstructs Windows NT contracts through reverse engineering. Implemented security-related interfaces may reproduce selected Windows behaviours, but complete Windows security semantics and enforcement have not yet been established.

Compatibility with a reverse-engineered security contract does not, by itself, establish an effective security boundary.

## Safe development and testing

Whisky is currently intended for development, experimentation, and controlled testing.

Use a disposable Linux environment, preferably a dedicated QEMU guest.

QEMU is recommended to protect the developer's primary system from experimental kernel behaviour. It is not part of Whisky's Windows compatibility architecture.

Do not:

- Load experimental Whisky kernel modules on production systems.
- Execute untrusted Windows binaries or kernel drivers.
- Assume that Windows processes or drivers are securely isolated from Linux.
- Expose experimental execution interfaces to untrusted users.
- Run supervisor IBT qualification modes only in isolated development and testing environments.
- Supply credentials, confidential files, or sensitive registry data as test inputs.
- Rely on security boundaries that have not been independently established.

Defects in Whisky or supplied Windows drivers may result in kernel panics, memory corruption, data loss, unintended access to system resources, or other system failures.

## Supported versions

Whisky is under continuous development and does not currently maintain stable production releases or long-term security-supported branches.

Security findings should preferably be reproduced against a recent repository revision, where doing so is safe and practical.

The current primary Windows compatibility target is Windows 10 22H2, AMD64, build `19045.2965`, with the matching 19041.2965 kernel image.

Linux kernel compatibility varies depending on the release, configuration, and availability of required kernel facilities.

Support for a particular Linux kernel release does not constitute a guarantee of security or production stability.

## Reporting a vulnerability

Please report security vulnerabilities privately through [GitHub Private Vulnerability Reporting](https://github.com/cyber-wojtek/Whisky-NT/security/advisories/new).

Do not report security vulnerabilities through public GitHub issues.

A useful vulnerability report includes:

- Affected Whisky commit.
- Affected component or subsystem.
- Linux kernel release and architecture.
- Windows build, if applicable.
- Relevant configuration and build information.
- Expected and observed behaviour.
- Description of the potential security impact.
- A minimal and appropriately contained reproduction, where available.

Remove credentials, confidential information, private paths, and other sensitive data from submitted diagnostics.

Do not include proprietary Windows binaries or other non-redistributable materials in vulnerability reports.

Please allow the maintainer a reasonable opportunity to investigate and coordinate disclosure before publishing exploit code or actionable vulnerability details.

## Ordinary defects

Not every kernel panic, failed initialization, unsupported NT interface, or incorrect compatibility result constitutes a security vulnerability.

Ordinary implementation defects, semantic discrepancies, and compatibility problems may be reported through the [public issue tracker](https://github.com/cyber-wojtek/Whisky-NT/issues).

Issues involving unintended privilege changes, memory corruption with security implications, information disclosure, or violations of established security boundaries should be reported privately.

When uncertain, use private vulnerability reporting.

## Security expectations

Whisky is an incomplete implementation of a complex operating-system compatibility environment.

The project currently makes no guarantee of:

- Secure execution of arbitrary Windows software.
- Containment of Windows kernel drivers.
- Complete Windows access-control enforcement.
- Isolation between Windows and Linux execution environments.
- Production stability.
- Compatibility with arbitrary Linux kernel configurations.

The security model will continue to evolve alongside the implementation of NT executive semantics and Linux integration.

Until corresponding security properties have been established and validated, Whisky should be treated as experimental kernel-level software requiring a trusted execution environment.
