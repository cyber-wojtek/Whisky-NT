# Security policy

Whisky-NT contains an experimental Linux kernel module that maps memory, installs tracing hooks, interprets Windows PE images, and emulates selected NT kernel interfaces. A defect can panic or corrupt the test kernel and can make supplied Windows images observable to kernel code.

Run the project only on disposable systems or QEMU guests. Do not use production kernels, production Windows files, credentials, or registry exports as test inputs. Never attach a debugger or collect logs that contain private paths or secrets before sanitising them.

## Reporting a vulnerability

Do not publish an exploit or a complete crash reproducer before maintainers have had time to assess it. Open a private GitHub security advisory when the repository supports advisories. Until then, contact the repository owner through a private channel and include the affected commit, kernel release, architecture, build command, and the smallest safe reproducer.
