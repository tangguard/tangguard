# ADR-0038: Confine each Tang worker before exec

Accepted · 2026-12-17 · [TG-004B](https://github.com/tangguard/tangguard/issues/12)

## Context

[One-shot Tang](0021-on-demand-workers.md) processes untrusted recovery data under
the same UID as the [local administrator](0036-local-administration.md).
[Landlock trials](../research/TG-004-landlock.md) showed that filesystem rules
alone leave inherited descriptors, metadata changes and pathname sockets exposed.

## Decision

Use a small [single-threaded C launcher](../../launcher/worker.c) so restrictions
apply before any Tang code runs, without changing threads in the Go daemon.
Reuse the existing GCC toolchain and Linux UAPI. Trust the packaged binaries,
loader and libraries and require a non-root service with no capabilities.

Go checks the registered generation and key thumbprints relative to open
directories. Pass the selected directory as fd 3, never a client pathname.
The launcher sets no-new-privileges and a zero core limit, changes directory,
closes every descriptor above stderr and installs mandatory Landlock and seccomp.
Allow directory listing there, reads of the two individual key files and fixed
Debian runtime files, and execution of Tang and its loader. Require Landlock
ABI ≥6 including signal and abstract socket scopes. Check the audit architecture
before matching native syscall numbers. Default deny includes socket creation,
process creation, chmod, ptrace and peer signalling. Metadata queries such as
stat remain possible. Execute `/usr/libexec/tangd .` with only `LC_ALL=C`.
Setup failure (125) or exec failure (126) ends the attempt without fallback.

The [Go supervisor](../../internal/worker/worker.go) constructs the only request,
closes stdin, caps both output streams, rejects unexpected framing or exit status
and reaps the child. Keep authorization, storage mutation and network handling
outside the launcher. Use the [measured limits](../research/TG-004-limits.md)
as project defaults.

## Consequences

An open directory pins identity, not contents. Require exclusive service ownership
and coordinate generation leases with purge before admitting live traffic.
Changes to key layout, upstream framing, libraries or syscall needs require
review and a fresh [post-exec and Clevis test](../development.md#reference-environment).
Require a synthetic exchange before reporting recovery readiness. The current
administration-only daemon does not report recovery readiness.

On AMD64 under rootless Podman the probe read both selected files, rejected
sibling access, chmod, sockets, fork and signalling, and found neither the extra
descriptor nor environment canary. A writable generation failed setup. Real
Tang rejected another device's signing thumbprint and completed a pinned Clevis
round trip. ARM64 is cross-built only. Native ARM64, other container modes,
SELinux and final image qualification remain release gates.
