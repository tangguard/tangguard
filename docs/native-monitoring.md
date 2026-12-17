# Native dependency watch

[GOV-002](https://github.com/tangguard/tangguard/issues/52) · [Dependency policy](dependencies.md) · [Notification setup](github-governance.md#owner-deployment-and-verification)

The [daily workflow](../.github/workflows/native-monitor.yml) runs at 06:41 UTC on the default branch and can also be started manually. It uses read-only permissions. Enable failed Actions notifications for the account responsible for the schedule. A failed run signals either drift or unavailable evidence. Check that scheduled runs continue after ownership or visibility changes; GitHub can suspend inactive public schedules.

The [baseline](../.github/native-watch.json) records observations, **not approved upgrades or a clean scan**:

- Compare AMD64 and ARM64 APT candidates against signed Debian 13 indexes in a disposable digest-pinned Debian container. Include the worker, JOSE, SQLite and selected native dependencies. Never install candidate packages.
- Compare the count and digest of unresolved [Debian tracker](https://security-tracker.debian.org/tracker/) records per source, including urgency and no-advisory decisions. A changed set with the same count still triggers review. Existing unresolved records require separate triage; they are not findings against a particular shipped artifact.
- Observe the latest non-prerelease GitHub releases of [Tang](https://github.com/latchset/tang/releases) and [JOSE](https://github.com/latchset/jose/releases). At initial review upstream v17 and v16 respectively were ahead of Debian 15 and 14. Do not mix distributions or change pins automatically. Review compatibility, especially recovery response changes.

## Responding to a failure

Run `python3 scripts/native-monitor.py --report` locally with Docker or Podman on AMD64. JSON goes to stdout and tracker details to stderr. Keep details private per [security policy](../SECURITY.md). Investigate failed fetches before trusting results. Compare revisions against the actual installed inventory, check backports, assess exposure and retest before updating. Record private triage and a recheck date for unresolved findings. After review update the observation file via PR. An unresolved difference keeps the daily check red; it cannot write issues or submit updates. Keep the package list in sync with runtime changes.

## Image scanner evaluation

Trivy can match [Debian package vulnerabilities](https://trivy.dev/latest/docs/coverage/os/debian/) using distribution advisories. This would complement the watch by scanning the actual final image, including packages outside this list. It does not establish malware absence. Defer adoption to the TG-004 image review: compare both architectures to the SPDX inventory, test a known fixed backport and a stale or unavailable database, and keep findings private. Require a verified immutable scanner artifact and verified database provenance, isolated execution without secrets or a container socket, and no mutable setup actions. The [2026 compromise](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23) affected release artifacts and action tags. Review the scanner and its update chain before granting build-time trust.
