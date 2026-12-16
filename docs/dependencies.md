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

For each admission add a record here or link a version-controlled record in the owning repository. **No third-party production Go modules are admitted.** Record:

- Name, purpose, use, tier, owner, privileges and access to secrets; alternatives, adoption, maintenance and security response history.
- Approved upstream owner, channel, supported range, exact pin/lock location, authenticity checks, license and redistribution obligations.
- Direct and transitive inventory reference including linked or bundled code, required regression tests, replacement strategy and approval link. Track exact resolved versions in the build inventory rather than copying every lock entry here.

### TG-002 YAML candidate — pending administrator approval

For [configuration v1](specifications/configuration.md), prefer **`go.yaml.in/yaml/v4` v4.0.0**, tier 2 runtime, maintained by the YAML organization. TangGuard server maintainers own updates. The parser runs in-process in the CLI and daemon, with the caller's privileges. Give it only bounded local configuration bytes, never PKI, device keys or network payloads. Treat even invalid input as sensitive. Keep the node-to-policy conversion separate so a replacement can run against the same fixtures.

Review on 2026-12-16:

- The [v4 documentation](https://github.com/yaml/go-yaml/blob/v4.0.0/README.md) describes a stable, actively maintained API, node inspection, single-document loading and built-in loader limits. [v3.0.6](https://github.com/yaml/go-yaml/blob/v3.0.6/go.mod) is security-fixes-only. [goccy v1.19.2](https://github.com/goccy/go-yaml/blob/v1.19.2/option.go) offers strict decoding under MIT, but v4 documents the depth controls we need. None of the three tagged `go.mod` files requires another module. Standard Go JSON alone cannot parse the documented YAML examples; a bespoke parser would make us responsible for YAML syntax and parser security.
- The [Go vulnerability index](https://vuln.go.dev/index/modules.json) listed no entries under these three module paths at review. Older related paths have advisories including [GO-2022-0603](https://pkg.go.dev/vuln/GO-2022-0603); absence of entries does not establish safety. Require byte and nesting limits, node-level checks before decoding, malformed-input fuzzing, redacted diagnostics and reachable vulnerability scans.
- Proposed upstream [tag](https://github.com/yaml/go-yaml/tree/v4.0.0) `f2f9563503f11b7a60da0c532175dcc693ce8d5a`; [checksum log](https://sum.golang.org/lookup/go.yaml.in/yaml/v4@v4.0.0). If approved, pin via `go.mod`/`go.sum`, verify through the Go checksum database and `go mod verify`, prepare offline builds and inspect both binary inventories. Review updates separately. Include Apache-2.0, the MIT terms for embedded libyaml ports and [NOTICE](https://github.com/yaml/go-yaml/blob/v4.0.0/NOTICE) in distribution artifacts. No additional plugin modules proposed.

Record explicit admission in [TG-002](https://github.com/tangguard/tangguard/issues/10) before adding any runtime module. This comparison is not approval.

### TG-001 build and verification inputs

The [development toolchain](../containers/Containerfile) and [workflow](../.github/workflows/ci.yml) pin the inputs for [TG-001](https://github.com/tangguard/tangguard/issues/9). Maintainers review changes in dedicated PRs. Build tools read source and can execute code; do not provide deployment credentials. The dev image is local only.

| Input | Purpose and terms |
|---|---|
| Go 1.27.5, tier 0 | Standard library only, including runtime and JSON encoder. BSD-3-Clause; copy the toolchain LICENSE with each binary set. No generated sources, embeds or CGO in these builds. |
| Official golang trixie multiarch image, tier 1 | Compiler, Git, Make, GCC and headers for race tests. Verify the manifest digest and both target platforms. Debian package terms remain separate. |
| Staticcheck 0.8.2, govulncheck 1.11.0, Gitleaks 8.30.1, tier 2 | MIT, BSD-3-Clause and MIT respectively. Supplement vet with static diagnostics, reachable vulnerability and secret checks. Install tagged Go modules with checksum database verification. Inspect each tool's module graph with `go version -m` in the dev image. |
| actions/checkout v7.0.1, tier 2 | MIT. GitHub-maintained checkout pinned to a full commit, read-only contents and no persisted credentials. |

These checks use replaceable command-line tools, not application imports. On updates inspect tool graphs and licenses, run the [shared checks](development.md) and compare cross-built metadata with the module inventory. No publishing of toolchain layers without a separate redistribution review.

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
| Go WebSocket | [Coder v1.8.16](https://github.com/coder/websocket/blob/v1.8.16/go.mod) and [Gorilla v1.5.3](https://github.com/gorilla/websocket/blob/v1.5.3/go.mod) declare no additional modules. Coder's context API and RFC-003 evidence favor it if Go 1.26+ is supported. Gorilla has broader adoption and older Go compatibility but needs explicit deadline management. | Compare cancellation, stalled peers, bounded reads, compression disabled, race-free teardown and mTLS interoperability. Keep one reader and serialized writes. |
| YAML | [YAML organization v4.0.0](https://github.com/yaml/go-yaml/releases/tag/v4.0.0) first for maintained configurable decoding; compare [goccy v1.19.2](https://github.com/goccy/go-yaml/blob/v1.19.2/go.mod). Neither tag declares other required modules. | Reject duplicates, unknown keys, aliases, merges, unsupported tags, ambiguous scalars and multiple documents. Bound nesting and input before expansion. Test diagnostics for leakage. |
| SQLite | [mattn v1.14.55](https://github.com/mattn/go-sqlite3/tree/v1.14.55) has RFC-004 evidence but uses CGO. Evaluate `libsqlite3` system linkage for distribution fixes versus bundled SQLite. [modernc v1.64.0](https://proxy.golang.org/modernc.org/sqlite/@v/v1.64.0.mod) avoids CGO but adds translated code and a larger module graph. | Confirm effective SQLite version, build flags, disabled extension loading, patch owner and platform builds. Repeat RFC-004 durability, concurrency and restore tests with the selected build. |
| Python / HA | Compare HA-compatible `aiohttp` with `websockets` (RFC-005 used 16.0). Prefer one transport. Use `ssl` and HA Store/Repairs; evaluate `cryptography` for local CSRs. | Verify standalone wheel resolution and supported HA constraints independently, private contexts, cancellation and credential recovery. Research-only `securetar` use does not justify a runtime dependency. |
