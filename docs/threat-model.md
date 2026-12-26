# Threat model

**Goal:** control when the network service performs a Tang exchange. A stolen disk, a public advertisement or a known endpoint alone must not grant protected recovery. This is neither hardware attestation nor protection from a compromised Tang host.

| Boundary | Risk | Required behavior |
|---|---|---|
| Network → recovery | Spoofed headers, alternate paths, request floods | Enforce source rules and limits in TangGuard. In proxy mode isolate the origin. No unguarded worker ports. |
| Client → device | URL disclosure, shared NAT, IP reuse | Treat IDs as public, scope grants to device, key and source. Same-source competition remains possible. |
| Device → worker | Wrong keys, stale volumes, path injection | Resolve registered IDs only; isolate directories; no fallback key set or regeneration on loss. |
| Backend → server | Forged, stale or excessive authority | Authenticate mTLS identity, check device permissions on every decision, reject replays and stale sessions. |
| Server backup → recovery | A recent snapshot may predate a permit debit or revocation | Fence, reconcile restrictions and verify time. [ADR-0039](decisions/0039-authorization-continuity.md) accepts possible repeat use of a restored grant only before its original deadline. A stale pending request needs separate reconciliation. |
| Phone → HA | Stolen registration, forged events | Validate actor, action and optional device; require unlocked actions. HA and its admins remain trusted. |
| Backend backup → approval | A readable archive can clone one or more live identities | Protect configuration and exports. Review restored permissions, invalidate runtime consent and revoke exposed pins on each installation. Duplicate-session rejection alone cannot prevent reuse. |
| Storage → operator | Lost keys or restored older slots | Protect backups and test recovery. An old LUKS header can restore an old binding. |
| Multiple bindings → one volume | A weaker slot bypasses a stronger policy; a stalled path blocks later slots | Verify each path independently. Apply incident restrictions to all registrations. Measure silent outages. |

**Independent authorities.** [Parallel bindings](decisions/0026-independent-bindings.md) are alternatives. Neither denial, revocation nor grant consumption propagates. Even equivalent policies expand the set of authorities that can facilitate recovery. Scope backend actions and notification cleanup to the issuing installation and session. Matching names or sources do not prove that two requests came from one machine.

**Grouped approval.** With copied binding material and the same observed source, another caller can race a single grant. With opt-in grouping both callers could succeed using different servers. A longer grant also leaves more time to use an unspent permit. Limit consent to explicit members, one exact source, existing sessions and one fixed deadline. Stopping further decisions cannot recall issued grants. Keep separate approvals when this trade-off is unacceptable.

**Recovery transport.** Verify Tang's signing thumbprint through an independent channel when binding. This authenticates the advertisement, not the HTTP connection. Plain HTTP reveals device URLs and allows an on-path party to block traffic or substitute a recovery request under a matching grant. Source restrictions and private backend mTLS do not prevent this. Prefer a protected tunnel or HTTPS through a trusted proxy on untrusted networks. HTTPS requires a suitable boot clock and initramfs trust roots; do not disable verification or downgrade on failure.

**SEC-001.** A compromised responder can decide for its assigned devices.
A compromised observer can learn inventory, recovery times and source
addresses, including retained events predating assignment. It cannot
authorize recovery by observing. Shared stream positions may reveal
aggregate activity even when payloads are filtered. Never disclose hidden
device identities in gap reports. Compute inventory tags from authorized
fields only; a matching tag grants no rights. Enforce [policy roles](decisions/0044-backend-permissions.md)
on each device, including during replay. Never trust a claimed actor,
requested scope or historical cursor as authority. A backend MUST NOT
change its own authority or an unattended boot policy. Credentials for
approval, CA issuance and server administration are separate.

**Private PKI.** [Managed issuance](decisions/0046-managed-backend-pki.md)
puts signing authority in the daemon and its backups. Require explicit
client leaf registration in addition to chain validation. Protect both
pairing transfers against substitution. A stolen client key can renew
itself while trusted; revoke the entire registration including staged
pins. A compromised issuer can impersonate the server to trusting clients.
Remove compromised trust independently on every peer and invalidate live
sessions; see [revocation guidance](deployment/private-pki.md#revocation-and-recovery).

**SEC-002.** Neither logs nor diagnostics may contain private keys, tokens, enrollment credentials, raw events, action IDs, full endpoint URLs or recovery payloads. Redact edge access logs too. Audit UTC time, device alias, backend, decision, reason and consumed count using a separate correlation ID. Bound repetitive denials.

**SEC-003.** A decision is not proof of physical presence or fresh biometrics. Notify only for recent demand. Show device name, observed source, original request time and any absolute expiry to the operator; avoid precise identifiers on a locked screen. Never infer disk state from permission to forward.

Each additional responder can independently approve a request. Multiple
channels improve availability, not assurance: compromising one suffices.
With `allow_override`, that responder can also reverse decisions by the
CLI and other responders within its current scope, but cannot lift local
disablement. Prefer local disablement for a lost device.

An eligible caller can keep a candidate alive indefinitely by default, exhaust candidate capacity or take over demand behind shared NAT. Recent traffic and a familiar network operator do not prove the original machine is present. Approve only an expected boot; configure an absolute cap where needed. Limit interaction churn across addresses, gaps and reconnects to reduce approval fatigue. Dismissal is not denial. A [source denial](decisions/0041-source-scoped-decisions.md) can block another user of the same address indefinitely and cannot follow a caller to a new address.

**Residual risk:** a privileged VPS operator controls policy and keys. A stolen backend credential can impersonate its holder until revoked. Blocking the network or exhausting notification limits can deny boot. Maintain tested local recovery independently.
