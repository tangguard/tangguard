# TangGuard backend protocol — draft v1

This is the shared design contract. Message names and fields remain provisional until M4 fixtures and compatibility tests exist. The server owns policy, time and permits. A backend authenticates the operator locally.

**PKI-001.** Connect outbound from the backend using WSS, verified server certificate and hostname, and a distinct client certificate. Map verified identity to an enabled registration. Never trust a claimed ID in JSON. Resolve direct TLS versus a private verified proxy boundary in RFC-003. Keep the CA signing key offline for manual issuance. Client generates its own key and sends only a CSR. Enrollment invitations and renewal are future work (RFC-007).

**PROTO-001.** Negotiate `tangguard.v1`. Exchange UTF-8 JSON objects. Require authenticated `hello` → `welcome` → `ready` before dispatch. Backend sends `ready` only after local handlers work. One live session per registration; reject duplicates while healthy. Server binds each decision to the current session generation. Never transfer outstanding requests between connections.

```json
{"type":"hello","version":1,"capabilities":["approval"]}
{"type":"welcome","version":1,"backend_id":"home","session_id":"example-session","permissions":["approval.respond"]}
{"type":"ready"}
{"type":"approval.request","request_id":"example-request","device":{"name":"laptop"},"source":"192.0.2.9","expires_at":"2030-01-10T12:05:00Z"}
{"type":"approval.dispatched","request_id":"example-request"}
{"type":"approval.decision","request_id":"example-request","decision":"approve","actor":{"id":"example-operator"}}
{"type":"approval.result","request_id":"example-request","status":"consumed"}
```

Each line illustrates a separate frame. IDs above are placeholders. `approval.dispatched` reports submission, not delivery or consent. A valid decision may precede the acknowledgement once the server dispatched the request. Decisions are `approve` or `deny`; actor is an audit assertion. Results include approved, denied, expired, cancelled and consumed. Never label consumption as a successful disk unlock.

**PROTO-002.** Enforce bounded frames, outstanding work, read/write deadlines and heartbeat failure detection. Reject invalid version, malformed or ambiguous messages and unexpected direction without granting. Disconnect on protocol failure, expiry or revocation; reconnect with bounded jittered backoff and fresh session state. Never queue offline decisions.

**PERM-001.** Authorize every message against backend identity, operation and assigned devices. `approval.respond` does not confer `device.read` or administrative rights. Minimize status data. Management operations are deferred; reserve explicit scopes, never arbitrary CLI invocation. An actor field cannot expand backend scope.

M4 must define field constraints, errors, close behavior, compatibility rules and shared positive and negative fixtures before client releases. Pin a reviewed protocol revision across repositories.
