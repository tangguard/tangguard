# Accepted security risks

This register records decisions to accept publicly disclosed risks for
specific releases. It does not list every scanner finding. Acceptance does
not carry forward to another release or authorize production use.

Maintainers compare the affected versions and code paths with the actual
images, review existing controls and record what could still go wrong. Keep
each ID stable and record the owner, scope, review date and any later revision
or retirement. Keep raw reports and undisclosed findings in
[private security review](../../SECURITY.md).

Under the [prerelease support policy](../../SECURITY.md#support-during-alpha-and-beta),
schedule reassessment only for the latest published server prerelease.
Keep earlier decisions as history. Review within 30 days or sooner if
the finding warrants it. New evidence or a new candidate triggers review
without waiting for the scheduled date.

## SR-001 — glibc regular expression handling

**Current acceptance: Alpha 2 only**, for disposable testing
and experimental standalone recovery of non-production encrypted volumes
on Linux AMD64 and ARM64. Follow the [operator safeguards](../alpha.md#evaluate-a-non-production-volume).

- **Owner:** TangGuard project maintainer
- **Alpha 1 decision (historical):** 2026-12-20, initially for disposable testing; extended
  on 2026-12-20 to non-production evaluation after [standalone review](../research/TG-018.md)
- **Alpha 1 original review by:** 2026-12-27 or before publication, whichever comes first
- **Alpha 1 status:** superseded by Alpha 2 on 2026-12-21. No further scheduled reviews.
- **Alpha 2 decision:** [2026-12-21, maintainer approval](https://github.com/tangguard/tangguard/issues/130#issuecomment-7922046928)
  for standalone use on trusted networks with the safeguards above
- **Alpha 2 original review by:** 2026-12-28 or earlier on a supported fix,
  new evidence or changed controls
- **Alpha 2 next review by:** 2027-01-26 or earlier on a
  supported fix, new evidence, changed controls or before another release
- **Affected component:** Debian 13 `libc6` `2.41-12+deb13u6` in both releases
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

**Published alphas · 2026-12-22 reassessment.** Debian still lists
trixie-security `2.41-12+deb13u6` as vulnerable and marks the issue
`no-dsa` (minor). The fix in unstable is not a supported trixie update.
The signed AMD64 and ARM64 package indexes still select the affected
revision. The launcher, worker and recovery handler are unchanged between
the release tags. The [Alpha 2 candidate checks](https://github.com/tangguard/tangguard/issues/130#issuecomment-7921985086)
and this metadata review do not rule out allocation failure. The crash,
memory corruption and device-key exposure risks remain. Keep the existing
review dates and scope. No acceptance extends to another release.

**Published alphas · 2026-12-27 reassessment.** The maintainer renewed
SR-001 for Alpha 2 only, with the same experimental scope and safeguards.
The comparison included Alpha 1 for historical context. All four
published platform SBOMs and the signed Debian
13 candidate indexes still show `libc6` `2.41-12+deb13u6`. Debian still
marks trixie vulnerable (`no-dsa`, minor); the fixed unstable version
is not a supported trixie update. The worker, launcher and recovery
code are unchanged between the tags. No new evidence established a
remote trigger or removed the risk of a crash, memory corruption or
exposure of the current device's keys. See the [dependency review](../native-monitoring.md#published-alphas--2026-12-27).
