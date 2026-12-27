# Native dependency watch

[GOV-002](https://github.com/tangguard/tangguard/issues/52) · [Dependency policy](dependencies.md) · [Notification setup](github-governance.md#owner-deployment-and-verification)

The [daily workflow](../.github/workflows/native-monitor.yml) runs at 06:41 UTC on the default branch and can also be started manually. It uses read-only permissions. Enable failed Actions notifications for the account responsible for the schedule. A failed run signals either drift or unavailable evidence. Check that scheduled runs continue after ownership or visibility changes; GitHub can suspend inactive public schedules.

The [baseline](../.github/native-watch.json) records observations, **not approved upgrades or a clean scan**:

- Compare AMD64 and ARM64 APT candidates against signed Debian 13 indexes in a disposable digest-pinned Debian container. Include the worker, JOSE, SQLite and selected native dependencies. Never install candidate packages.
- Compare the count and digest of unresolved [Debian tracker](https://security-tracker.debian.org/tracker/) records per source, including urgency and no-advisory decisions. A changed set with the same count still triggers review. Existing unresolved records require separate triage; they are not findings against a particular shipped artifact.
- Observe the latest non-prerelease GitHub releases of [Tang](https://github.com/latchset/tang/releases) and [JOSE](https://github.com/latchset/jose/releases). At initial review upstream v17 and v16 respectively were ahead of Debian 15 and 14. Do not mix distributions or change pins automatically. Review compatibility, especially recovery response changes.

## Responding to a failure

Review changes against `main` and the newest published prerelease under
the [support policy](../SECURITY.md#support-during-alpha-and-beta).
Daily monitoring continues between manual reassessments. Review relevant
changes when detected and verify each new release candidate separately.

Run `python3 scripts/native-monitor.py --report` locally with Docker or Podman on AMD64. JSON goes to stdout and tracker details to stderr. Keep details private per [security policy](../SECURITY.md). Investigate failed fetches before trusting results. Compare revisions against the actual installed inventory, check backports, assess exposure and retest before updating. Record private triage and a recheck date for unresolved findings. After review update the observation file via PR. An unresolved difference keeps the daily check red; it cannot write issues or submit updates. Keep the package list in sync with runtime changes.

## SQLite review · 2026-12-22

The [failed watch](https://github.com/tangguard/tangguard/actions/runs/50843489960)
matches the [nine SQLite advisories reviewed for Alpha 2](https://github.com/tangguard/tangguard/issues/130#issuecomment-7910700022)
(`CVE-2026-156327` through `CVE-2026-156335`). Removing those records
from the 31 open trixie observations reproduces the previous 22-record
digest. All other observations match. Both architectures still select
`libsqlite3-0` `3.46.1-7+deb13u2`.

The application controls the schema and queries. The review found no
demonstrated route from ordinary client or administrator input; it does
not cover malicious database files. Keep restore inputs trusted. Recheck
by 2026-12-28 or earlier on a package, advisory, query or restore-path
change. Updating the observation does not patch the library.

## Published alphas · 2026-12-27

The [December 26 watch](https://github.com/tangguard/tangguard/actions/runs/51956231991)
reported changed observations. All monitored Debian candidates match the
published Alpha 1 and Alpha 2 SPDX inventories on AMD64 and ARM64. Tang
and JOSE upstream release tags are unchanged. Removing only the following
additions reproduces both previous tracker digests:

- [OpenSSL](https://security-tracker.debian.org/tracker/CVE-2026-120664)
  (2 → 3): the issue requires certificate verification that continues
  past errors. The published alphas use libcrypto through JOSE but do
  not terminate TLS or implement that verification callback. An external
  TLS proxy needs its own assessment.
- [SQLite](https://security-tracker.debian.org/tracker/source-package/sqlite3)
  (31 → 50): `CVE-2026-159445`–`159460` and `CVE-2026-159502`–`159504`.
  The application does not use the affected shell helpers, optional
  extensions, virtual tables, changesets, key-value VFS, nested views
  or multi-database commits. FTS5 and session support are present in
  Debian's library; availability is not application use. The normal
  `PRAGMA integrity_check` is distinct from the incremental extension.
  On `main`, schema 9 uses one generated value, `length(payload)`, with
  no generated-column chain. The new history queries do not introduce
  a path to the previously reviewed SQLite features either.

No exposure through ordinary supported inputs was identified. This does
not cover arbitrary SQL or hostile database files. Use trusted coordinated
backups. The [SR-001 review](security/accepted-risks.md#sr-001--glibc-regular-expression-handling)
is separate. No package or published image changed. Recheck `main` and
the latest prerelease by 2027-01-26
or sooner on relevant advisory, package, query, restore or TLS changes.

## Image scanner evaluation

Trivy can match [Debian package vulnerabilities](https://trivy.dev/latest/docs/coverage/os/debian/) using distribution advisories. This would complement the watch by scanning the actual final image, including packages outside this list. It does not establish malware absence. Defer adoption to the TG-004 image review: compare both architectures to the SPDX inventory, test a known fixed backport and a stale or unavailable database, and keep findings private. Require a verified immutable scanner artifact and verified database provenance, isolated execution without secrets or a container socket, and no mutable setup actions. The [2026 compromise](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23) affected release artifacts and action tags. Review the scanner and its update chain before granting build-time trust.
