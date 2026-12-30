# Dependency register and update policy

[ADR-0029](decisions/0029-upstream-maintenance.md) · [Engineering checks](secure-engineering.md) · [Licensing review](https://github.com/tangguard/tangguard/issues/8)

## Admission (SEC-ENG-002)

Classify each dependency by **use** (runtime, build, development/test or research) and **authority** below. Include native libraries, embedded copies, tools, actions and OCI layers. Isolate experiments from release builds. Moving code from a fixture into a product is a new admission.

| Tier | Authority | Review |
|---|---|---|
| 0 | Supported Go/Python standard library | Prefer for routine work. Track toolchain and interpreter patches. |
| 1 | Approved upstream stack: Tang and its distribution packages, HA-provided components | Prefer compatible versions from the approved channel. Verify actual security coverage per package. |
| 2 | Independently selected modules, drivers and tools | Justify the additional trust and maintenance cost against standard and existing alternatives. |
| 3 | Forks, unsupported releases, unofficial channels or pre-releases | Avoid. Require administrator-approved exception, compensating controls, owner, expiry and exit plan. |

Before adding a third-party runtime dependency, obtain explicit project administrator approval in the owning issue or PR. This includes first adoption of a Tier 1 component. Review each new transitive dependency explicitly; a single admission can cover a documented graph. Review build and CI code as executable inputs even if never shipped. Keep dependency changes separately reviewable.

For each admission add a record here or link a version-controlled record in the owning repository. Record:

- Name, purpose, use, tier, owner, privileges and access to secrets; alternatives, adoption, maintenance and security response history.
- Approved upstream owner, channel, supported range, exact pin/lock location, authenticity checks, license and redistribution obligations.
- Direct and transitive inventory reference including linked or bundled code, required regression tests, replacement strategy and approval link. Track exact resolved versions in the build inventory rather than copying every lock entry here.

### Backend WebSocket transport (TG-009)

[Administrator approval and heartbeat decision](https://github.com/tangguard/tangguard/issues/17#issuecomment-8232274438),
2026-12-30. Tier 2 runtime, server maintainer. Use the upstream Coder
v1 stable release channel, currently [v1.8.17](https://github.com/coder/websocket/commit/a3ffca62f6219180c2a75ec8dd1dd2b051df3d05).
GitHub marked the commit verified; compared tag, Go proxy and
[checksum log](https://sum.golang.org/lookup/github.com/coder/websocket@v1.8.17).
Pin in `go.mod` and `go.sum`; require module verification and the Makefile
allowlist. Go 1.26 minimum, no additional modules. Both binaries' Go
build metadata include it via shared administration code. Only the daemon
uses the transport. Like other in-process code it shares daemon privileges;
it receives authenticated streams and plaintext messages, not CA signing
material. Ship the complete ISC `LICENSE.txt` as `LICENSE-websocket`
with binaries, in the image and in release notices.

Go lacks a standard RFC 6455 endpoint. Coder's established implementation,
active releases, context cancellation and [RFC-003 experience](research/RFC-003.md)
favor it over custom framing or Gorilla's explicit deadline management.
[GHSA-33vc-2298-wqj8](https://github.com/coder/websocket/security/advisories/GHSA-33vc-2298-wqj8)
was fixed in 1.8.16; 1.8.17 also fixes close handling. Bound HTTP before
acceptance, disable compression and test interleaved controls, stalled
peers, fragmentation, mTLS and cancellation under the race detector.
Track upstream advisories, Dependabot and govulncheck. Recheck Ping
correlation and close behavior on updates. If unsupported, disable
the listener or review Gorilla separately behind the transport boundary.

### RFC-014 research only

See the [isolated TLS probe inventory](research/RFC-014.md#research-inputs).
Tier 2 Python credential tooling in disposable tests, no production
admission. No new Go dependency.

### TG-008 protocol fixture verification

[Protocol work](https://github.com/tangguard/tangguard/issues/16), Tier 2,
server maintainer, development/test only. Python has no standard Draft
2020-12 validator. Use the established Python JSON Schema project's
`jsonschema` 4.x with its `jsonschema-specifications` vocabulary,
`referencing` registry and `rpds-py` persistent collections (native Rust
wheel), Hynek Schlawack's `attrs` for models and Python's `typing-extensions`
for compatibility. MIT except PSF-2.0 typing extensions. No redistribution
in images. Run isolated on read-only CI with no publication secrets.

Review upstream PyPI releases and advisories on updates; exact
[wheel hashes](../scripts/protocol-requirements.txt) pin all six projects
for CPython 3.12 Linux x86-64. No known vulnerabilities listed by PyPI
for these versions at selection. No source builds or optional format
plugins. Recheck transitive requirements, native wheel provenance and
the full positive/negative corpus on upgrades. Replace with another
conforming validator if maintenance lapses; fixtures are language-neutral.

### tangguardctl command parsing and help — approved

[Administrator approval](https://github.com/tangguard/tangguard/issues/126#issuecomment-7905516750), 2026-12-21.
Tier 2, CLI only: Cobra v1.10.2 and pflag v1.1.0. See the [review](research/cli-cobra.md)
for the approved graph, provenance, scope and update conditions. Pins and
checksums are in `go.mod` and `go.sum`. The [scope amendment](https://github.com/tangguard/tangguard/issues/126#issuecomment-7906409326)
permits bundled shell completion for commands and flags. Check binary scope with `scripts/check-linkage`.

### TG-004D Trivy — experimental alpha evidence

The [scanner trust review](research/TG-004-scanner-trust.md) separates
offline SPDX generation from database-backed scanning. The manually
dispatched [alpha rehearsal](../.github/workflows/alpha.yml) uses the
reviewed archive hashes in an offline, unprivileged scanner container
without publication credentials. On 2026-12-19 the latest upstream stable
release remained 0.77.0. Use only as experimental evidence: no automatic
clearance, no PR integration and no stable release qualification. Require
maintainer review of the residual scanner risks and actual candidate
findings before public distribution. Recheck the next upstream release
or advisory and complete qualification under [TG-013](https://github.com/tangguard/tangguard/issues/74).

On 2026-12-18 the maintainer provisionally accepted [official registry
trust](https://github.com/tangguard/tangguard/issues/12#issuecomment-7829371327)
for [opt-in scanning](release.md#experimental-vulnerability-scan). Trust
Aqua's GHCR publication over verified HTTPS, without an independent database
signature. Digest checks prevent substitution after selection; compromised
publishing infrastructure could still manipulate findings or send hostile
data. Keep the native watch, Dependabot and Go checks independent. Revisit
if signing becomes available, the channel changes, or before admission.

### TG-004A Tang worker — approved

[Administrator admission](https://github.com/tangguard/tangguard/issues/12#issuecomment-7804810886) covers the Debian 13 runtime graph and verified compatible security updates. See the [worker dependency and isolation review](research/TG-004A.md) for architecture-specific pins, parser risk and verification gates.

The [runtime target](../Containerfile) pins the Debian 13 slim image index.
Its AMD64 manifest is the [lab parent](research/TG-004-slim.md). The runtime
updates the base's glibc, OpenSSL, libzstd and shadow packages to reviewed
Debian security revisions and checks the six-package addition against the
base inventory. `adduser` is a hard dependency used by `tang-common` to
create `_tang` at install time. The service uses its own numeric UID/GID.
Review package pins, associated binaries from the same source, actual
linkage and [native monitoring observations](../.github/native-watch.json)
together. `runtime-check` compares installed monitored versions with that
reviewed baseline. This is not a vulnerability scan or release clearance.

### TG-002 YAML parser — approved

For [configuration v1](specifications/configuration.md), prefer **`go.yaml.in/yaml/v4` v4.0.0**, tier 2 runtime, maintained by the YAML organization. TangGuard server maintainers own updates. The parser runs in-process in the CLI and daemon, with the caller's privileges. Give it only bounded local configuration bytes, never PKI, device keys or network payloads. Treat even invalid input as sensitive. Keep the node-to-policy conversion separate so a replacement can run against the same fixtures.

Review on 2026-12-16:

- The [v4 documentation](https://github.com/yaml/go-yaml/blob/v4.0.0/README.md) describes a stable, actively maintained API, node inspection, single-document loading and built-in loader limits. [v3.0.6](https://github.com/yaml/go-yaml/blob/v3.0.6/go.mod) is security-fixes-only. [goccy v1.19.2](https://github.com/goccy/go-yaml/blob/v1.19.2/option.go) offers strict decoding under MIT, but v4 documents the depth controls we need. None of the three tagged `go.mod` files requires another module. Standard Go JSON alone cannot parse the documented YAML examples; a bespoke parser would make us responsible for YAML syntax and parser security.
- The [Go vulnerability index](https://vuln.go.dev/index/modules.json) listed no entries under these three module paths at review. Older related paths have advisories including [GO-2022-0603](https://pkg.go.dev/vuln/GO-2022-0603); absence of entries does not establish safety. Require byte and nesting limits, node-level checks before decoding, malformed-input fuzzing, redacted diagnostics and reachable vulnerability scans.
- Upstream [tag](https://github.com/yaml/go-yaml/tree/v4.0.0) `f2f9563503f11b7a60da0c532175dcc693ce8d5a`; [checksum log](https://sum.golang.org/lookup/go.yaml.in/yaml/v4@v4.0.0). Pinned via [go.mod](../go.mod) and [go.sum](../go.sum). Verify through the Go checksum database and `go mod verify`, prepare offline builds and inspect both binary inventories. Review updates separately. The Makefile includes the module's Apache-2.0 license, [MIT terms](../third_party/go-yaml/LICENSE-MIT) for embedded libyaml ports and [NOTICE](https://github.com/yaml/go-yaml/blob/v4.0.0/NOTICE) alongside both binaries.

[Administrator admission](https://github.com/tangguard/tangguard/issues/10#issuecomment-7771770994) covers this exact module and version, including its loader limits plugin. No additional runtime modules. `make modules` checks the resolved graph and `make cross` prints linked module versions and checksums.

### TG-003A system SQLite — approved

[Administrator admission](https://github.com/tangguard/tangguard/issues/11#issuecomment-7781605690) covers Tier 2 runtime driver [mattn/go-sqlite3 v1.14.55](https://github.com/mattn/go-sqlite3/tree/v1.14.55) and the Tier 1 Debian 13 packages `libsqlite3-dev` (build) and `libsqlite3-0` (runtime). TangGuard maintainers own updates. The driver and native library run with the full privileges of the CLI or daemon. Keep private keys outside SQLite. Use fixed statements, bound parameters and only the application-managed schema. Never expose a SQL interface. Treat restored files as untrusted.

- **Why CGO:** `database/sql` has no built-in SQLite engine. [RFC-004](research/RFC-004.md) exercised this driver with its bundled engine. System linkage uses Debian's existing security channel and avoids maintaining that embedded copy. The [modernc alternative](https://proxy.golang.org/modernc.org/sqlite/@v/v1.64.0.mod) avoids CGO but adds translated code and eleven declared module requirements. Maintain one implementation under [ADR-0033](decisions/0033-sustainable-maintenance.md). A driver or linkage change requires new review and the same storage and recovery tests.
- **Provenance:** upstream tag `b6d58bda59ecdf82b18cb99f23cdc8ddbf9e870f`; [checksum log](https://sum.golang.org/lookup/github.com/mattn/go-sqlite3@v1.14.55), [module pin](../go.mod) and [checksums](../go.sum). No additional Go modules. Distribute the MIT license from the verified module with both binaries. The driver archive includes SQLite 3.55.0; do not identify that as the shipped engine. Verify `libsqlite3.so.0` and imported symbols in both ELF files.
- **Distribution:** use signed Debian trixie and security repositories. Record exact package revisions by architecture; `sqlite_version` is the loaded engine version, not a backport identifier. The development build resolves current packages; lock the reviewed snapshot and revisions for a release. SQLite core is public domain. Preserve Debian package copyrights, including separate packaging terms, and libc notices and corresponding source per [redistribution checks](licensing.md).
- **Security:** monitor the [driver](https://github.com/mattn/go-sqlite3/releases), [SQLite fixes](https://sqlite.org/changes.html) and [Debian tracker](https://security-tracker.debian.org/tracker/source-package/sqlite3) independently. The driver incorporated SQLite 3.55.0 within six days; only a system package update patches our engine. Rebuild and verify the actual image. No driver entry in the Go vulnerability index on 2026-12-16 does not clear native findings.
- **Review before shipping:** Debian `3.46.1-7+deb13u2` on amd64 includes FTS5, session and extension support. `sqlite_omit_load_extension` disables the driver's loader, not the shared library's capabilities. Test denial through SQL and keep loading disabled on every connection. Do not rely on FTS5 being absent when assessing [CVE-2026-152923](https://security-tracker.debian.org/tracker/CVE-2026-152923). Reassess open findings against actual schema, queries and restore paths before release and on package or feature changes. Repeat RFC-004 durability, concurrency, migration and restore checks against the shipping implementation on both architectures.

### TG-003D JOSE — approved

[Administrator admission](https://github.com/tangguard/tangguard/issues/11#issuecomment-7795889759), 2026-12-17. Tier 1 Debian 13 runtime and development packages `jose` and `libjose0` 14-2 (Apache-2.0; preserve Debian copyright files and [redistribution evidence](research/RFC-010.md)). TangGuard maintainers track [upstream](https://github.com/latchset/jose), [Debian security status](https://security-tracker.debian.org/tracker/source-package/jose) and native dependencies independently. The tracker listed CVE-2023-50967 as resolved at review. Signed Debian repositories and compatible security backports; record actual revisions and linkage for each image and architecture. AMD64 `ldd /usr/bin/jose` resolved libjose, Jansson, libc, zlib, OpenSSL libcrypto, libzstd and the loader.

Prefer the upstream CLI exercised in [RFC-001](research/RFC-001.md) over additional CGO bindings or maintaining our own key generator. It executes as the service user with access to private material. Invoke `/usr/bin/jose` directly with fixed arguments, minimal environment, timeout and output cap. Reject unrecognized serialization or invalid key material. Recheck both algorithms, JOSE thumbprints, and disposable Clevis interoperability on updates. A replacement must retain native JWK compatibility and historical keys. No new Go module.

### TG-001 build and verification inputs

Lightweight CI in all three repositories uses the existing Tier 2 Gitleaks 8.30.1 scanner (MIT) from the [upstream Linux AMD64 release](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) with [SHA-256 verification before extraction](../.github/scan-secrets.sh). Refresh all three pins with the development tools.

The [development toolchain](../Containerfile) and [workflow](../.github/workflows/ci.yml) pin the inputs for [TG-001](https://github.com/tangguard/tangguard/issues/9). Maintainers review changes in dedicated PRs. Build tools read source and can execute code; do not provide deployment credentials. The dev image is local only.

| Input | Purpose and terms |
|---|---|
| Go 1.27.5, tier 0 | Runtime and standard library including `database/sql`. BSD-3-Clause; copy the toolchain LICENSE with each binary set. |
| Official golang trixie multiarch image, tier 1 | Compiler, Git, Make, GCC, binutils and libc headers for CGO and race tests. Debian cross GCC and libc headers build the other Linux architecture. Verify the manifest digest and both target platforms. Debian package terms remain separate. |
| Staticcheck 0.8.2, govulncheck 1.11.0, Gitleaks 8.30.1, tier 2 | MIT, BSD-3-Clause and MIT respectively. Supplement vet with static diagnostics, reachable vulnerability and secret checks. Install tagged Go modules with checksum database verification. Inspect each tool's module graph with `go version -m` in the dev image. |
| actions/checkout v7.0.1, tier 2 | MIT. GitHub-maintained checkout pinned to a full commit, read-only contents and no persisted credentials. |
| actions/upload-artifact v7.0.2 and actions/download-artifact v8.0.2, tier 2 | MIT. GitHub Actions artifact transport between native builders, review and the privileged promotion job. Verify the approved checksums again after download. |
| actions/attest v4.2.2, tier 2 | MIT. GitHub's provenance action uses OIDC and attestation write authority only in the public candidate review path. No registry push. Verify signer workflow, source revision and digests before promotion. |

For [TG-016](https://github.com/tangguard/tangguard/issues/107), prefer
upstream GitHub-hosted transport and signing to maintaining a custom
artifact service or long-lived signing secret. Review the bundled Node
actions and lockfiles at the exact SHAs in the [workflow](../.github/workflows/alpha.yml);
tools are not redistributed. The maintainer reviews weekly Dependabot
updates and upstream advisories. Repeat the two-platform rehearsal after
changes. Suspend publication if signer identity, runner support or digest
verification changes; do not fall back to unsigned artifacts.

These checks use replaceable command-line tools, not application imports. On updates inspect tool graphs and licenses, run the [shared checks](development.md) and compare cross-built metadata with the module inventory. No publishing of toolchain layers without a separate redistribution review.

### TG-004D.4c.1: local OCI export

The [inventory command](release.md) uses [Skopeo](https://github.com/containers/skopeo)
(Apache-2.0, Tier 2 host/CI tooling only). This avoids maintaining separate
Docker archive and Podman storage converters. Use the supported distribution
package and its signed security updates (local trial 1.22.4; CI uses the
Ubuntu 24.04 runner package). Record `skopeo --version` and the distribution
package graph before release use; the runner tool is not a release pin.
The tool has local engine privileges. Use only a trusted local build, no
registry pushes or production credentials. TangGuard maintainers track
distribution advisories and upstream containers/image updates. Check both
engine exports against the layer hashes after changes; replace with native
OCI export if both engines support the same workflow.

## Updating an admitted dependency

**Expedite only** compatible fixes from the recorded authority within the approved boundary, including distribution backports, toolchain security patches and HA-compatible fixes. Reuse the admission evidence. Require a maintainer decision, verified origin, advisory or changelog, dependency and SBOM diff, and all applicable [checks](secure-engineering.md). No unconditional auto-merge. Security fixes may skip a routine release-age delay, never verification.

Return to full review for new dependencies, major or incompatible versions, changed privileges or security behavior. Escalate ownership or signing changes, new native code or CGO, forks and untrusted channels for enhanced review. Changing the base distribution requires architecture review. If uncertain, do not expedite.

Compare license texts, notices, exceptions, packaging and actual linkage against the last approved artifact. Changes in terms or obligations, unresolved metadata or conflicting results always suspend expedited review. Record the evidence and decision under the [redistribution checks](licensing.md), including for backports and dependency-only releases.

Monitor upstream advisories, distribution trackers, HA constraints and resolved artifacts on a schedule, independently of release tags. Compare exact distribution revision, architecture and build linkage against vendor advisories. Record evidence and a recheck date for disputed scanner results. Triage privately per [SECURITY.md](../SECURITY.md).

**Example: JOSE backport.** Verify the signed repository metadata and fixed package revision against the distribution advisory. Update the reviewed package snapshot or pins, rebuild the image and confirm the fixed library is actually loaded. Run real disposable Tang/Clevis exchange and denial checks. After review, publish a new immutable image with updated inventory and provenance even if Tang and Go sources did not change. Existing deployments need the new image. A bundled or statically linked copy needs its own rebuild; updating the system package cannot patch it.

## Candidate review (SEC-ENG-003, 2026-12-15)

These are starting points for admission, not installation instructions. Compare release tags, not development branches. A small module graph says little about embedded code.

| Area | Evidence and provisional preference | Required before adoption |
|---|---|---|
| OCI / Tang | Debian 13 slim first: [RFC-001](../experiments/RFC-001/Containerfile) exercised `tang-common` 15-2 and JOSE 14-2. Compare Rocky/UBI Minimal for enterprise maintenance and Fedora Minimal for newer packages. | Verify availability, per-package support horizon, architecture, parser and crypto linkage, notices, footprint, digest and package snapshot. Repeat worker and Clevis tests. No requirement to match the host OS. |
| Python / HA | Compare HA-compatible `aiohttp` with `websockets` (RFC-005 used 16.0). Prefer one transport. Use `ssl` and HA Store/Repairs; evaluate `cryptography` for local CSRs. | Verify standalone wheel resolution and supported HA constraints independently, private contexts, cancellation and credential recovery. Research-only `securetar` use does not justify a runtime dependency. |
