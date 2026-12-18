# TangGuard roadmap

GitHub Issues own status. Each milestone below states its exit criterion. Tasks can overlap when their linked dependencies permit. P0 blocks a core capability; P1 covers follow-up or release work. RFC issues require evidence and a documented decision.

## M0 — Feasibility

Record worker, boot, storage, certificate and trust-boundary findings before freezing interfaces.

- [RFC-001](https://github.com/tangguard/tangguard/issues/1) Evaluate upstream Tang worker models (P0)
- [RFC-003](https://github.com/tangguard/tangguard/issues/3) Validate native Go mTLS and private PKI for backend sessions (P0)
- [RFC-004](https://github.com/tangguard/tangguard/issues/4) Define configuration and durable state ownership (P0)
- [RFC-005](https://github.com/tangguard/home-assistant/issues/1) Evaluate HA client key storage and backup behavior (P0)
- [RFC-006](https://github.com/tangguard/tangguard/issues/5) Measure Clevis HTTP paths, optional HTTPS and boot retries (P0)
- [RFC-011](https://github.com/tangguard/tangguard/issues/23) Verify source address preservation across Podman network modes (P0)
- [RFC-012](https://github.com/tangguard/tangguard/issues/29) Verify high availability through independent Clevis bindings (P0)

## M1 — Foundations

Each repository has a repeatable build or package check and CI.

Start with [SEC-ENG · Shared secure engineering baseline](https://github.com/tangguard/tangguard/issues/33) (P0) before TG-001, PY-001 and HA-001. Apply the [standard](docs/secure-engineering.md) in each bootstrap. Admit dependencies [individually](docs/dependencies.md) before first production use; research versions are not approvals.

- [RFC-010](https://github.com/tangguard/tangguard/issues/8) Review licensing for all three repositories and OCI dependencies (P1)
- [TG-001](https://github.com/tangguard/tangguard/issues/9) Bootstrap the Go service and CI (P0)
- [PY-001](https://github.com/tangguard/python-tangguard/issues/1) Bootstrap the async client package and CI (P0)
- [HA-001](https://github.com/tangguard/home-assistant/issues/3) Bootstrap custom integration and HA test harness (P0)

## M2 — Managed Tang

Two isolated devices recover with real Clevis under local network policies.

- [TG-002](https://github.com/tangguard/tangguard/issues/10) Validate device registrations and declarative policies (P0)
- [TG-003](https://github.com/tangguard/tangguard/issues/11) Provision and inspect isolated key sets with the CLI (P0)
- [TG-004](https://github.com/tangguard/tangguard/issues/12) Supervise upstream workers in a minimal OCI image (P0)
- [TG-005](https://github.com/tangguard/tangguard/issues/13) Route advertisements and unattended recovery by device (P0)

## M3 — Authorization

Deterministic tests prove grant and outage invariants.

- [TG-006](https://github.com/tangguard/tangguard/issues/14) Implement expiring pending requests and atomic grants (P0)
- [TG-007](https://github.com/tangguard/tangguard/issues/15) Gate protected forwarding and bound notification retries (P0)

## M4 — Protocol

A reference backend authorizes a disposable recovery using mTLS and shared fixtures.

- [RFC-007](https://github.com/tangguard/tangguard/issues/6) Design single-use pairing and certificate renewal (P1)
- [RFC-008](https://github.com/tangguard/tangguard/issues/7) Define first-release permissions and deferred administration (P1)
- [TG-008](https://github.com/tangguard/tangguard/issues/16) Freeze a testable v1 wire contract and fixtures (P0)
- [TG-009](https://github.com/tangguard/tangguard/issues/17) Connect authenticated approval sessions to the server (P0)

## M5 — Python client

The async client passes conformance tests against the server.

- [PY-002](https://github.com/tangguard/python-tangguard/issues/2) Implement verified async transport and reconnect lifecycle (P0)
- [PY-003](https://github.com/tangguard/python-tangguard/issues/3) Expose typed approval and monitoring events (P0)

## M6 — Home Assistant

A locked phone can approve and deny a disposable recovery.

- [RFC-009](https://github.com/tangguard/home-assistant/issues/2) Confirm Marketplace distribution requirements (P1)
- [HA-002](https://github.com/tangguard/home-assistant/issues/4) Implement registration config flow and lifecycle (P0)
- [HA-003](https://github.com/tangguard/home-assistant/issues/5) Handle locked-phone decisions and terminal notifications (P0)
- [HA-004](https://github.com/tangguard/home-assistant/issues/6) Expose scoped read-only recovery entities and diagnostics (P1)

## M7 — Operations

Restore, migration and outage rehearsals pass on a disposable deployment.

- [TG-010](https://github.com/tangguard/tangguard/issues/18) Package Quadlets and rehearse isolated migration and restore (P0)
- [TG-011](https://github.com/tangguard/tangguard/issues/19) Commission the full boot and approval chain (P0)

## M8 — Distribution

An independent tester can install all three reviewed releases.

- [PY-004](https://github.com/tangguard/python-tangguard/issues/4) Prepare the client distribution and compatibility policy (P1)
- [HA-005](https://github.com/tangguard/home-assistant/issues/7) Prepare Marketplace release and operator setup guide (P1)
- [TG-013](https://github.com/tangguard/tangguard/issues/74) Qualify final runtime images and assemble verified release artifacts (P0)
- [TG-012](https://github.com/tangguard/tangguard/issues/20) Review the coordinated release and security disclosure process (P1)

## Beyond the first release

Consider online pairing, scoped remote suspension, conditional policies, quorum decisions and additional approval providers after reviewing the trust and recovery implications.
