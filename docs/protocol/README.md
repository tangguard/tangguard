# TangGuard backend protocol — draft v1

This is the shared design contract. Message names and fields remain provisional until M4 fixtures and compatibility tests exist. The server owns policy, time and permits. A backend authenticates the operator locally.

**PKI-001.** The backend initiates WSS to a dedicated native Go mTLS listener. Both peers MUST use explicitly provisioned private trust anchors, verify certificate purpose and validity, and reject untrusted chains without falling back to system roots. The backend verifies the server DNS name or IP against its SAN. TangGuard requires a distinct client certificate, mapped to an enabled registration. Never accept identity from a forwarded certificate header or a claimed JSON ID. No plaintext or insecure mode.

Provision trust anchors through an authenticated channel **before** first connection. For manual enrollment the backend generates its own private key and submits only a CSR. Keep CA signing keys offline and out of the serving container. Terminate active sessions on certificate expiry or registration revocation; invalidate associated pending requests and grants. RFC-003 validates lifecycle behavior; RFC-007 covers future invitations and renewal. The local administrative socket is not part of this protocol.

**PROTO-001.** Negotiate `tangguard.v1`. Exchange UTF-8 JSON objects. Require authenticated `hello` → `welcome` → `ready` before dispatch. Backend sends `ready` only after local handlers work. One live session per registration; reject duplicates while healthy. Server binds each decision to the current session generation. Never transfer outstanding requests between connections.

```json
{"type":"hello","version":1,"capabilities":["approval"]}
{"type":"welcome","version":1,"backend_id":"home","session_id":"example-session","permissions":["approval.respond"]}
{"type":"ready"}
{"type":"approval.request","request_id":"example-request","device":{"name":"laptop"},"source":"192.0.2.9","requested_at":"2030-01-10T12:00:00Z","expires_at":null}
{"type":"approval.dispatched","request_id":"example-request"}
{"type":"approval.decision","request_id":"example-request","decision":"approve","actor":{"id":"example-operator"}}
{"type":"approval.result","request_id":"example-request","status":"consumed"}
```

Each line illustrates a separate frame. IDs above are placeholders. `approval.dispatched` reports submission, not delivery or consent. A valid decision may precede the acknowledgement once the server dispatched the request. Decisions are `approve` or `deny`; actor is an audit assertion. Results include approved, denied, expired, cancelled and consumed. Never label consumption as a successful disk unlock.

Both time fields are required. `requested_at` is the original interaction start in UTC (RFC 3339). `expires_at` is either `null` (no absolute cap) or a later UTC timestamp for that cap. Neither field slides. The server alone tracks inactivity; no frame is sent per retry. Report `approval.result` with `expired` for either timeout and `cancelled` for other invalidation while connected. Retire actions on decision, expiry, cancellation or session loss. A disconnected backend must discard local actions even without a result. There is no remote denial reset.

**PROTO-002.** Enforce bounded frames, outstanding work, read/write deadlines and heartbeat failure detection. Reject invalid version, malformed or ambiguous messages and unexpected direction without granting. Disconnect on protocol failure, certificate expiry or revocation; reconnect with bounded jittered backoff and fresh session state. Never queue offline decisions.

**PERM-001.** Authorize every message against backend identity, operation and assigned devices. `approval.respond` does not confer `device.read` or administrative rights. Minimize status data. Management operations are deferred; reserve explicit scopes, never arbitrary CLI invocation. An actor field cannot expand backend scope.

M4 must define field constraints, errors, close behavior, compatibility rules and shared positive and negative fixtures before client releases. Pin a reviewed protocol revision across repositories.
