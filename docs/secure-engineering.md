# Secure engineering standard

Applies to TangGuard, python-tangguard and the Home Assistant integration, including agent-authored changes. These are requirements for implementation, not a claim that CI or releases already exist. See [dependency admission](dependencies.md) and the [threat model](threat-model.md).

## Sustainable maintenance (MAINT-001)

For new dependencies, features and compatibility commitments, identify recurring work in the existing issue or PR: who supplies fixes, how regressions and support expiry reach a maintainer, and how to retire or replace the component safely. Prefer a single supported path and automate repeatable checks. If one volunteer cannot sustain the work, reduce scope before accepting it. [ADR-0033](decisions/0033-sustainable-maintenance.md) applies across all three projects.

## Coding and review (SEC-ENG-001)

Keep the path from input to authorization to worker short and reviewable. Use typed IDs, validated constructors and explicit errors. Default to denial. Keep policy in one state machine, not handlers or clients. Recheck eligibility and debit grants atomically before forwarding; do not hold state locks across network I/O. Use monotonic elapsed time for live deadlines.

Bound bytes, depth, queues, workers, retries and deadlines. Give each task an owner, cancellation path and tested shutdown. Treat authenticated input as untrusted. Enforce exact schema and field names, types, required fields and version rules; reject duplicate keys, trailing input and ambiguous encodings. Go's `DisallowUnknownFields` alone is insufficient. Canonicalize addresses at the trusted boundary. Use parameterized SQL, confined paths, restrictive permissions and fixed executable paths and arguments without a shell.

Allowlist log, diagnostic and error fields. Never dump raw requests, keys, authorization tokens, full recovery URLs, frames or configs. Test failures with synthetic canaries. Document any stored activity, purpose and retention. Never ignore errors affecting authority or durability.

### Security regression targets

Reference affected IDs in PRs and add executable tests as each path lands. Assert actual forward counts and resulting state, not just HTTP status. See [authorization](specifications/authorization.md) and [verification gates](testing.md).

| ID | Invariant and negative control |
|---|---|
| INV-001 | Protected forwarding requires a live matching grant. Change device, observed source or exchange key and expect zero forwards. |
| INV-002 | Concurrent retries cannot exceed the grant count. A failed worker does not refund a debit. |
| INV-003 | Revocation prevents new decisions and invalidates outstanding grants. Race revocation against consumption. |
| INV-004 | Restart preserves only revalidated server state within original bounds, never spent permits, sessions, actions or group windows. Test [recent backup rollback](decisions/0039-authorization-continuity.md) separately, including the original expiry boundary. |
| INV-005 | Neither time nor traffic clears a denial. Test restart, stale versions, scoped reversal and audited no-grant clear independently. |
| INV-006 | Missing or corrupt keys never trigger generation. Exercise advertisement as well as recovery. |
| INV-007 | One device cannot select another device's keys. Test swapped generation references. |
| INV-008 | An overdue recommendation alone neither blocks recovery nor changes key material. |
| INV-009 | Malformed or ambiguous input cannot authorize a forward. Fuzz parsers and replay regression cases. |
| INV-010 | Late callbacks and decisions from an old session cannot affect its replacement. |

## CI and release gates (SEC-ENG-004)

- **Every PR:** read-only permissions by default, actions pinned to full commit SHAs, no production secrets or privileged execution of untrusted code. Scan for secrets and check local Markdown targets. Run formatting, static analysis, tests and dependency checks unless every changed path qualifies for [lightweight verification](github-governance.md#selective-verification-gov-003). Use synthetic fixtures only. Report unavailable checks explicitly.
- **Go:** `gofmt`, `go vet`, Staticcheck, unit and race tests, `govulncheck`, committed `go.mod`/`go.sum`, `go mod verify` and clean `go mod tidy` diff. Justify project-owned `unsafe` or CGO in design review.
- **Python:** Ruff, strict typing, async lifecycle and failure tests, dependency audit, hashed reproducible development locks and clean wheel installation for the standalone client. Declare compatible direct requirements. Test HA manifest, supported APIs, setup/unload, event validation and redaction under supported Core constraints. Keep blocking work off the event loop.
- **Scheduled:** repeat vulnerability checks including toolchain and OS packages, propose updates, run extended fuzzing, state-machine sequences, fault injection and disposable Clevis compatibility checks. Assign findings to maintainers. Track changes in upstream support.
- **Release:** isolate publishing from PR code. Build from a reviewed revision with pinned inputs, base digest and authenticated package versions. No runtime self-updates. Scan final artifacts, generate a machine-readable SBOM, checksums and signed provenance bound to immutable artifact digests. Verify independently before promotion. Use protected environments, minimum job permissions and short-lived publishing credentials where supported.

For `tangguardctl version --json` expose build revision, TangGuard, Tang, JOSE, Go, effective SQLite and distribution versions and an SBOM reference for fleet inventory. Distinguish unknown values from verified ones. No credentials or device data.

Guidance: [NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final), [Go security practices](https://go.dev/doc/security/best-practices), [SLSA](https://slsa.dev/) and [GitHub Actions security](https://docs.github.com/en/actions/reference/security/secure-use). These are project gates, not certification claims.
