# Accepted security risks

This register records decisions to accept publicly disclosed risks for
specific releases. It does not list every scanner finding. Acceptance does
not carry forward to another release or authorize production use.

Maintainers compare the affected versions and code paths with the actual
images, review existing controls and record what could still go wrong. Keep
each ID stable and record the owner, scope, review date and any later revision
or retirement. Keep raw reports and undisclosed findings in
[private security review](../../SECURITY.md).

## SR-001 — glibc regular expression handling

**Accepted for Alpha 1 (`0.1.0-alpha.1`) only**, for disposable testing
and experimental standalone recovery of non-production encrypted volumes
on Linux AMD64 and ARM64. Follow the [operator safeguards](../alpha.md#evaluate-a-non-production-volume).

- **Owner:** TangGuard project maintainer
- **Decision:** 2026-12-20, initially for disposable testing; extended
  on 2026-12-20 to non-production evaluation after [standalone review](../research/TG-018.md)
- **Review by:** 2026-12-27 or before publication, whichever comes first
- **Affected component:** Debian 13 `libc6` `2.41-12+deb13u6` in the rehearsal images
- **Advisory:** [CVE-2026-145112 (Debian)](https://security-tracker.debian.org/tracker/CVE-2026-145112)

**Exposure.** Tang calls `regcomp` and `regexec` to match request paths.
If memory allocation fails during compilation or matching, glibc can read
freed memory or free it twice. Both architectures use these functions.
We have not established whether a remote client can trigger the failure.

**Why accept it for this test release?** Tang uses fixed patterns.
TangGuard [restricts the paths](../../internal/worker/worker.go) it forwards
and limits identifiers to 128 characters. Each exchange runs in a
[confined, single-use worker](../../launcher/worker.c) with a five-second
timeout. These controls limit the work and isolate the process, but they
cannot prevent allocation failure. A worker could crash or suffer memory
corruption while it has access to the current device's keys. Given the
bounded inputs, worker isolation and lack of a demonstrated remote trigger,
the owner accepts that residual risk for experimental use. An independent
passphrase, backups and console access reduce lockout risk; they do not
protect keys from a compromised worker. Keep the service off untrusted
networks and do not use it for production.

**Reassessment.** Debian had no fixed trixie package at review. Check
Debian's status and the exact candidate on both architectures before release.
Reopen the decision if exposure, controls or advisory guidance change.
When a supported fix is available, prioritize the update, rebuild and
repeat native scans and recovery tests on both architectures before
retiring this entry.

**Alpha 2 reassessment · 2026-12-21.** Debian still lists trixie-security
`2.41-12+deb13u6` as vulnerable, with no supported trixie fix. Both native
pins still select it. The launcher, worker and recovery request handling
are unchanged since Alpha 1. The residual crash, memory corruption and
device-key exposure risks above remain. Alpha 1's decision does not apply
to Alpha 2. Require fresh native scans and a separate, explicit owner
decision in the [Alpha 2 release record](https://github.com/tangguard/tangguard/issues/130)
before publication. Recheck for a fix or changed evidence at promotion.
