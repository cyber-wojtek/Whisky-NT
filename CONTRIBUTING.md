# Contributing to Whisky-NT

Whisky-NT is experimental kernel work. Contributions should keep the source tree reproducible and should state the Linux kernel build used for validation.

## Before opening a pull request

- Build the module against a disposable test kernel with `make KDIR=...`.
- Build the user-space tests and any Windows-target semantic fixtures affected by the change.
- Keep Windows binaries, registry exports, VM images, logs, credentials, and generated build output out of Git.
- Include the test command, kernel release, compiler versions, and whether the run happened in QEMU.
- Do not report a fixture compile or static semantic check as Windows runtime compatibility.

Changes that depend on private Windows files should accept paths supplied by the caller and should include a clear fixture description. Use the issue tracker for design discussions before changing the UAPI or kernel-memory experiments.
