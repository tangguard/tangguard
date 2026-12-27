# TangGuard backend protocol — draft v1

Start with [local pairing](pairing.md), the [v1 session lifecycle and fixture runner](transport.md),
[credential maintenance](credentials.md) and [failure rules](errors.md).
These govern the handshake and managed identity; other application
examples remain provisional until their M4 fixtures exist. The server
owns policy, time and permits. A backend authenticates the operator locally.

[ADR-0041](../decisions/0041-source-scoped-decisions.md) requires candidate
identity and independent source decisions. The single-target examples below
predate that change. Never infer the selected IP from a device ID or list
position. Optional ASN and organization labels are display context only.

**PKI-001.** The backend initiates WSS to a dedicated native Go mTLS listener. Both peers MUST use explicitly provisioned private trust anchors, verify certificate purpose and validity, and reject untrusted chains without falling back to system roots. The backend verifies the server DNS name or IP against its SAN. TangGuard requires a distinct client certificate, mapped to an enabled registration. Never accept identity from a forwarded certificate header or a claimed JSON ID. No plaintext or insecure mode.

Follow [client-first pairing](../deployment/private-pki.md). Provision anchors through an authenticated channel **before** first connection. Generate keys locally and transfer only CSRs for signing. Require TLS 1.3, explicit server/client authentication purpose, server SAN matching and fresh handshakes without session tickets. After chain validation require the client leaf's SHA-256 DER fingerprint to map uniquely to an enabled registration before upgrade. Resolve permissions locally. Reject expired, retired and ambiguous pins.

Schedule closure at the earliest applicable chain or pin expiry. Check validity synchronously on dispatch, decision and consumption as well as on timer and trust changes. Treat the expiry boundary as invalid. On credential expiry, revocation, backend disablement or scope loss invalidate the affected presentations and grants, preserving shared pending demand for other authorized responders and the local CLI. Close invalid sessions. Ordinary transport loss suspends only the disconnected responder's authority. Neither a stale timer nor a late disconnect may invalidate a newer session. See [RFC-003](../research/RFC-003.md). The local administrative socket is not part of this protocol.

**PROTO-001.** Negotiate `tangguard.v1`. Exchange UTF-8 JSON objects. Require authenticated `hello` → `welcome` → [inventory sync for observers](observation.md) → `ready` before approval dispatch. Backend sends `ready` only after local handlers work. One live session per backend registration; reject duplicates while healthy. Server binds each decision to the current session generation. Never transfer frames or client actions between connections.

For [multiple responders](../decisions/0044-backend-permissions.md#one-decision-across-multiple-channels),
present one shared review independently on each authorized session.
Scope `approval.dispatched`, retries and reconnect progress to the
authenticated recipient. An acknowledgement is not a decision or a
presentation to another recipient. After commit, publish the current
version and recipient-specific actions to every eligible responder.
Never use an offline peer's acknowledgement or wait for consensus.

On fresh readiness [reconcile suspended server state](../decisions/0039-authorization-continuity.md).
TG-008 must distinguish silent reconciliation from new notification dispatch.
Re-present eligible pending IDs with original timestamps and delivery state;
accept decisions only after presentation on this session. Mint fresh local
actions bound to this session. A stable request ID is not an action token.
Do not alert again after acknowledgement or treat reconciliation as new
group demand. If silent replacement is unavailable, expose the pending item
in the backend UI. Never replay a client decision or refresh an issued grant.
Require the original capability and clock checks for bounded grants.

```json
{"type":"hello","version":1,"capabilities":["approval"]}
{"type":"welcome","version":1,"backend_id":"AAAAAAAAAAAAAAAAAAAAAA","session_id":"AAAAAAAAAAAAAAAAAAAAAQ","installation_id":"550e8400-e29b-41d4-a716-446655440000","capabilities":["approval"]}
{"type":"ready"}
{"type":"approval.request","request_id":"example-request","version":1,"device":{"id":"example-registration","name":"laptop"},"source":"192.0.2.9","requested_at":"2030-01-10T12:00:00Z","expires_at":null}
{"type":"approval.dispatched","request_id":"example-request","version":1}
{"type":"approval.decision","request_id":"example-request","expected_version":1,"decision":"approve","actor":{"id":"example-operator"}}
{"type":"approval.updated","request_id":"example-request","version":2,"state":"approved","approved_at":"2030-01-10T12:00:05Z","grant_expires_at":"2030-01-10T12:02:05Z","remaining_recoveries":1}
{"type":"approval.updated","request_id":"example-request","version":3,"state":"consumed","consumed_at":"2030-01-10T12:00:12Z","remaining_recoveries":0}
```

Each line illustrates a draft frame for a responder without observation. IDs above are placeholders. `approval.dispatched` reports submission, not delivery or consent. A valid decision may precede the acknowledgement once the server dispatched the request. A late acknowledgement never rolls back a decision. Actor is an audit assertion. Never label consumption as a successful disk unlock.

Both request time fields are required. `requested_at` is the original interaction start in UTC (RFC 3339). `expires_at` is either `null` (no absolute pending cap) or a later UTC timestamp for that cap. Neither field slides. The server alone tracks inactivity; no frame is sent per retry. A disconnected backend must discard local actions even without a result.

`device.id` is immutable for the registration and scoped to the authenticated installation. Renaming does not change it. Never reuse it for a replacement. `source` is the canonical observed IP, not a backend assertion. Neither value identifies a boot.

## Interaction updates

Follow [ADR-0040](../decisions/0040-reversible-decisions.md). Publish scoped
snapshots on readiness and ordered `approval.updated` events after commit,
including changes from other frontends. Show authorized actor, decision
origin and timestamps, remaining permits and grant deadline when applicable.
Track partial consumption as approved with fewer permits. Denied has no
expiry; expose recent matching demand and last activity separately. Send
changes in action availability, not a stream of retries. Cleared, consumed,
expired and cancelled are terminal. Recent terminal summaries are read-only.

Bind actions to installation, device, session, interaction ID and displayed
version. Advance version on decision, debit, expiry and changes to actionable
demand, not routine activity checkpoints. Reject missing or stale
`expected_version` and incompatible transitions. On conflict return current
scoped state, never automatically retry. Retire superseded actions. Ignore
duplicates and reconcile gaps before enabling new actions.

## Optional bounded approval

Negotiate `bounded-grant` in `hello` and confirm it in `welcome.capabilities` before using this form. It only restricts an individual approval; no server receives group membership. For example, an operator decision at 12:00:05 sets a fixed deadline:

```json
{"type":"approval.decision","request_id":"example-request","expected_version":1,"decision":"approve","actor":{"id":"example-operator"},"grant_not_after":"2030-01-10T12:02:05Z"}
```

For this form require one forward, a valid pending request and an RFC 3339 UTC deadline. Reject unnegotiated, malformed, expired or deny-with-cap decisions; never ignore the cap or retry uncapped. At acceptance use the lesser of the policy TTL and remaining time to the deadline, subtracting the conservative bound on clock difference between backend and server. Reject nonpositive budgets or uncertain clock bounds. Enforce that budget monotonically and check the absolute deadline again before forwarding. Clock adjustments must never lengthen it. This requires bounded clock error on the two approval peers only, not the boot client. If unavailable, use separately authorized ordinary requests instead.

M4 fixtures must cover negotiation, immutable IDs, delay in transit, skew and rollback, exact expiry, unsupported policies and no downgrade. The Python client must expose the capability, ID and cap without interpreting groups.

## Session limits and permissions

**PROTO-002.** Enforce bounded frames, outstanding work, read/write deadlines and heartbeat failure detection. Reject invalid version, malformed or ambiguous messages and unexpected direction without granting. Disconnect on protocol failure, certificate expiry or revocation; reconnect with bounded jittered backoff and fresh session state. Never queue offline decisions.

**PERM-001.** Authorize every message against backend identity, operation and assigned devices. `approval.respond` does not confer `device.read` or administrative rights. Minimize status data. Management operations are deferred; reserve explicit scopes, never arbitrary CLI invocation. An actor field cannot expand backend scope.

Follow the [per-device matrix](../decisions/0044-backend-permissions.md#operation-by-device-matrix).
TG-008 must convey per-device permitted actions, not a session-wide union.

- `approval.read`: scoped interaction snapshots, updates and delivery
  acknowledgements. Reconciliation does not confer history access.
- `approval.respond`: with read, approve or deny presented pending work
  and reverse the same responder's decisions within this assignment.
- `approval.override`: with read and respond, additionally reverse a
  decision by the CLI or another responder within the current assignment.
- `recovery.observe`: receive minimal current inventory, [Tang key
  advisories](#key-maintenance-status) and retained or live `recovery.*`
  and `requests.*` facts for currently observed devices, unattended or
  protected. No general `device.read` or decision rights.

Recheck scope at presentation, send, replay, decision and grant use.
Withdraw affected state and controls on loss of access. Never queue
decisions for replay or wait for observer delivery on the recovery path.
Observer messages cannot acknowledge an approval presentation.
See [RFC-013 inventory, checkpoints and gaps](observation.md).

M4 must define field constraints, errors, close behavior, compatibility rules and shared positive and negative fixtures before client releases. Pin a reviewed protocol revision across repositories.

## Managed credential maintenance

[ADR-0046](../decisions/0046-managed-backend-pki.md) permits maintenance
of the authenticated registration only, even without device roles. No
network pairing, replacement of lost credentials or general signing API.
The [maintenance contract](credentials.md) specifies bounded frames,
timeouts and errors for these steps:

1. On a ready session the server requests renewal for the current pin.
   Bind the exchange to installation, registration, old pin and a unique
   renewal ID with a fixed deadline. The client generates and securely
   stages a new key and returns its CSR. Never accept a client-selected
   target, profile or validity period.
2. Verify the CSR and recheck current credential and registration status
   at commit. Stage at most one replacement pin. Retrying the same exchange
   with the same CSR returns the same committed result; reject conflicting,
   superseded or revoked work. After reconnect reconcile durable renewal
   state under fresh authentication, never replay old session frames.
3. The client verifies the chain, purpose, validity and new key match,
   stores the complete replacement alongside the original and verifies
   durable read-back. Only then close the old session and authenticate
   afresh with the replacement. No simultaneous live sessions. A staged
   pin permits only renewal confirmation before the normal `hello` and
   `welcome` exchange; disclose no inventory or stream position yet.
   Confirmation on the new session promotes its pin and retires the old
   one atomically. Reconcile a lost confirmation response by current pin.
4. Bound staging to seven days or earlier credential expiry. An unconfirmed
   replacement confers no device authority. If staging expires, discard
   that pin and retry only under a still-valid original; never extend its
   expiry or restore a retired pin. Revocation cancels both. After promotion
   require fresh presentations, never transfer pending client actions or
   resume an old pin's grant under the replacement.

For [CA rotation](../deployment/private-pki.md#renewal-and-rotation),
announce the successor anchor and retirement deadline under existing
verified trust. Require explicit durable acknowledgement per registration.
Reject rollback, conflicting generations and unauthenticated trust changes.
The client must never install system-wide trust or transmit private keys.

## Key maintenance status

Draft per-device status fragment, shared with CLI JSON. Under
[ADR-0047](../decisions/0047-observer-key-maintenance.md), require
`recovery.observe` for this registration. Do not attach status to approval
requests. No key material, thumbprints, recovery URLs or usage history.

Send current status after `ready` even on an inventory cache hit, then
for newly visible devices and on changes including warning, due and review
boundaries. Use bounded messages and recheck scope at send. Drop queued
updates on withdrawal. Remove status with the device and mark it unavailable
on disconnect. No event subscription is required.

```json
{"device_id":"example-registration","key_maintenance":{"signing":{"state":"upcoming","due_at":"2030-01-31T00:00:00Z"},"exchange":{"state":"upcoming","due_at":"2030-01-31T00:00:00Z"},"retained_exchange_count":1,"review_due_count":0,"earliest_review_at":"2030-02-01T00:00:00Z"}}
```

Use the [server's policy states](../security-defaults.md). Timestamps are RFC 3339 UTC or null when unknown, disabled or inapplicable. `review_due_count` is null for disabled or indeterminate review, zero for known none due. Never infer retirement eligibility. These fields grant no authority to rotate keys.
