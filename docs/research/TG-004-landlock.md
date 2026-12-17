# TG-004: can Landlock isolate one-shot Tang workers?

2026-12-17 · [Issue #12](https://github.com/tangguard/tangguard/issues/12) · [Reproduce](../../experiments/TG-004-landlock/README.md) · [Worker review](TG-004A.md)

**Landlock can constrain key reads on all four sampled kernels. It cannot provide the whole boundary alone.** The most consequential gap is the [same-UID administrative socket](../decisions/0036-local-administration.md). A worker must not be able to act as the local administrator.

## Evidence

Booted the RFC-006 AMD64 kernels with a minimal diskless initramfs and no network, under QEMU TCG with default LSM selection. Also tested the host kernel inside rootless Podman 5.8.11 with the default seccomp profile, all capabilities dropped and no new privileges. This tests kernel behavior separately from container policy, not four complete container deployments.

| Environment | Kernel | Reported Landlock ABI | Tang advertisements, filesystem policy / plus sample filter |
|---|---|---:|---|
| Rocky Linux 9 | 5.14.0-741.35.1.el9_9.x86_64 | 6 | 200 / 200 |
| Rocky Linux 10 | 6.12.0-264.25.1.el10_3.x86_64 | 6 | 200 / 200 |
| Fedora 45 | 7.3.8-300.fc45.x86_64 | 11 | 200 / 200 |
| Debian 13 | 6.12.121+deb13-amd64 | 6 | 200 / 200 |
| Rootless Podman | 7.3.8-300.fc45.x86_64 | 11 | 200 / 200 |

Each child ran as UID 65534. Before restricting itself it could open the sibling marker for reading and writing. It then handled filesystem rights through ABI 3, granting read/list on A and read/execute for the fixed worker and library paths. After the checks it executed unmodified Debian `tangd` 15-2 on A. The parent sent one `GET /adv` and EOF and checked exit status, HTTP 200 and a payload field. This is a startup and advertisement smoke test, not cryptographic validation or a recovery POST.

All five environments behaved alike:

- The selected key opened. Fresh read and write opens and truncation of the sibling marker failed. A descriptor opened before restriction remained readable. No sibling descriptor was passed to Tang.
- The filesystem policy allowed changing the sibling marker's mode and connecting to a disposable pathname Unix socket owned by the worker UID with mode 0600. The socket was a test listener, not TangGuard. No request was sent. The [kernel documentation](https://docs.kernel.org/userspace-api/landlock.html) distinguishes ABI 6 abstract socket scope from ABI 9 pathname socket controls. The latter were not enabled even on Fedora, to exercise the common policy. `chmod` is outside this filesystem policy.
- Layering a tiny seccomp filter returned `EPERM` for the tested `socket` and `chmod` calls before exec. Tang still worked. This proves composition only: alternate syscalls, process control and other channels remain outside this filter.

## Recommendation for TG-004B/C, pending decision

Use one small, single-threaded pre-exec launcher per admitted request. Keep the Go daemon outside the sandbox. Give the launcher only the selected verified generation and necessary pipes, a fixed clean environment and trusted runtime paths. Set `no_new_privs`, apply Landlock and a reviewed, architecture-specific [seccomp allowlist](https://docs.kernel.org/userspace-api/seccomp_filter.html), then exec the fixed worker before reading untrusted input. Avoid a daemon-wide filter, per-device containers and additional privileges. The probe's library directories and two-call filter are not the proposed production rules.

Require actual enforcement at commissioning and readiness, not a version comparison: Rocky 9 backports Landlock. Test ABI 6 as the proposed minimum for signal and abstract-socket scoping in addition to filesystem controls. Deny worker sockets on **all** kernels. Constrain metadata changes, process creation and control, alternate I/O interfaces and descriptor acquisition. Never inherit admin, storage, backend or other device descriptors. Keep the daemon's independent inventory validation, admission limits, worker reaping and generation lifetime checks.

If adopted, fail closed before worker execution when policy installation fails. Surface a local diagnostic; never silently retry unconfined. Rehearse this failure during upgrades with alternate recovery available. Do not claim protection of the selected key from the worker using it, or protection against a compromised launcher, daemon or kernel.

Before accepting the guarantee, verify both target architectures, actual Docker and rootless/rootful Podman profiles, SELinux, disabled LSM and filtered-syscall cases, negative checks **after exec**, concurrent devices, real Clevis recovery, and timeout/shutdown behavior. Recheck the allowlist on runtime updates. This investigation changes no production code or dependency admission.
