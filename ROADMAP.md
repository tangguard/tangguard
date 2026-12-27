# TangGuard roadmap

GitHub Issues own status. Each milestone below states its exit criterion. Tasks can overlap when their linked dependencies permit. P0 blocks a core capability; P1 covers follow-up or release work. RFC issues require evidence and a documented decision.

## Path to the first release

Prioritize a working protected recovery from Clevis through Home Assistant.
Keep security, correctness, recoverability and demonstrated availability
problems on the implementation path. Carry remaining performance work from
the [authorization baseline](docs/research/TG-006-resources.md) into
[release qualification](https://github.com/tangguard/tangguard/issues/74).
The capacity limits remain provisional.

The server opens for experimental testing at Alpha 1. Public availability
does not authorize a production pilot. Keep the Python and Home Assistant
repositories private until separate reviews and owner decisions at their
respective milestones. Track exact component revisions for each candidate.
Links to issues in those private repositories are for coordination and
may return 404. Standalone server work is tracked in [server issues](https://github.com/tangguard/tangguard/issues).

| Target | Exit evidence |
|---|---|
| `v0.1.0-alpha.1` · M3 | A local CLI decision authorizes one later matching Clevis retry through the confined worker, including across restart. |
| `v0.1.0-alpha.2` · standalone UAT | Operators can initialize, start, administer and test local approval without a source checkout. |
| `v0.1.0-alpha.3` · M4–M5 | An enrolled backend and the standalone Python client interoperate over authenticated WSS, including reconnect and revocation. |
| `v0.1.0-alpha.4` · M6 | A Home Assistant phone decision completes or denies recovery; stale actions fail and all frontends converge. |
| `v1.0.0-beta.1` · M7 | Feature complete. Rehearse key rotation, updates, backup, restore, outages and manual recovery with disposable fixtures. |
| `v1.0.0-rc.1` · M8 | Qualify the integrated release and freeze exact artifacts for independent security review. |
| `v1.0.0-rc.2` or later | Fix material findings, retest and obtain review sign-off before any separately authorized operator pilot. Reopen review for material changes. |
| `v1.0.0` | Assess pilot feedback, verify final artifacts and obtain owner approval for coordinated public release. |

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

Deterministic tests prove grant and outage invariants. A disposable
protected recovery exercises the complete server path with the local CLI.

- [TG-006](https://github.com/tangguard/tangguard/issues/14) Implement expiring pending requests and atomic grants (P0)
- [TG-007](https://github.com/tangguard/tangguard/issues/15) Gate protected HTTP recovery with local CLI decisions (P0)

### M3 verification sequence

1. **TG-006C.4 — Durable worker admission.** Replace the boolean debit
   callback in [storage admission](internal/storage/admission.go) with a
   store-owned operation. Carry the exact validated exchange key from the
   prepared POST. Reserve capacity and verify the generation before debit.
   Recheck device, source, key, policy, session, time and remaining budget
   under serialization. Commit one permit before at most one worker attempt.
   Never refund after commit. Release the reservation before any failure
   path that drains workers; execute the worker outside the transaction.
   Race 100 contenders for one permit. Test wrong targets, capacity,
   damaged inventory, cancellation, delayed commits and uncertain writes.
2. **TG-006D — Interruption and restore.** Interrupt before and after
   commit and before worker launch. Reopen after process death, replacement
   and reboot. Require fresh readiness and scope checks; preserve original
   deadlines, spent permits, denials and delivery progress. Test uncertain
   clocks and fenced stale restores, including the documented pre-debit
   backup replay window.
3. **TG-007 — Protected HTTP and local decisions.** Return 403 while pending;
   never queue a recovery body. Exercise competing sources, stale IDs,
   explicit selection, audited denial and reversal using the
   [local CLI](docs/specifications/administration.md#local-recovery-decisions).
   Verify real disposable Clevis recovery after restart.

Use the [authorization contract](docs/specifications/authorization.md),
[source-scoped decisions](docs/decisions/0041-source-scoped-decisions.md)
and [verification gates](docs/testing.md) for all three steps.

## Public server Alpha 1

The [standalone decision](https://github.com/tangguard/tangguard/issues/117)
allows [experimental non-production bindings](docs/alpha.md#evaluate-a-non-production-volume)
based on [recovery trials](docs/research/TG-018.md) and the
[scoped risk acceptance](docs/security/accepted-risks.md). Prioritize key
rotation before beta. Rehearse the first meaningful upgrade against the
previous release and verify host startup during operations qualification.
Neither publication nor standalone evaluation authorizes a production pilot.

Before opening the repository, complete the [disclosure audit](https://github.com/tangguard/tangguard/issues/108)
and [private rehearsal](https://github.com/tangguard/tangguard/issues/102).
After owner approval, verify [public protections and reporting](https://github.com/tangguard/tangguard/issues/106)
and [publish verified source and images](https://github.com/tangguard/tangguard/issues/107).
Keep deployment qualification, independent security review and a separate
pilot decision mandatory before stable v1.

## Alpha 2 — standalone operator UAT

[Qualify fresh installations](https://github.com/tangguard/tangguard/issues/130)
with generated deployment files, local CLI help and host shell integration.
Verify protected retries and unattended source restrictions. Reassess
release-specific risks and [promotion continuity](https://github.com/tangguard/tangguard/issues/122).
This round does not qualify upgrades from Alpha 1.

## M4 — Protocol

A reference backend authorizes a disposable recovery using mTLS and shared fixtures.
Verify bounded notification delivery, silent reconciliation and continued
local authority during external outages.

- [RFC-007](https://github.com/tangguard/tangguard/issues/6) Design client-first pairing and managed certificate renewal (P1)
- [RFC-008](https://github.com/tangguard/tangguard/issues/7) Define first-release permissions and deferred administration (P1)
- [RFC-013](https://github.com/tangguard/tangguard/issues/153) Design unified recovery history and resumable observer delivery (P1)
- [RFC-014](https://github.com/tangguard/tangguard/issues/166) Qualify post-quantum backend authentication and key establishment (P0)
- [TG-019](https://github.com/tangguard/tangguard/issues/155) Implement bounded operational history and local inspection (P1)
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

## M8 — Release qualification, security review and distribution

An independent tester can install all three reviewed releases. Qualify
the integrated candidate before final security review. Development and
review use disposable fixtures only. A production pilot is a separate
operator decision after review, never a development test.

- [PY-004](https://github.com/tangguard/python-tangguard/issues/4) Prepare the client distribution and compatibility policy (P1)
- [HA-005](https://github.com/tangguard/home-assistant/issues/7) Prepare Marketplace release and operator setup guide (P1)
- [TG-013](https://github.com/tangguard/tangguard/issues/74) Qualify final runtime images and assemble verified release artifacts (P0)
- [TG-014](https://github.com/tangguard/tangguard/issues/97) Independently review all three components, remediate findings and retest before a pilot (P0)
- [TG-012](https://github.com/tangguard/tangguard/issues/20) Review the coordinated release and security disclosure process (P1)

## Beyond the first release

Consider online pairing, scoped remote suspension, conditional policies, quorum decisions and additional approval providers after reviewing the trust and recovery implications.
