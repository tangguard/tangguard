# Tang Auth — implementation specification

**Status:** Ready for implementation; deployment-specific values to be supplied by the operator.  
**Project name:** `tang-auth` (working name)  
**Target:** Go service, Docker deployment, existing Nginx reverse proxy, Home Assistant Companion app.

## 1. Context and objective

The operator currently unlocks LUKS-encrypted Linux disks at boot using Clevis, Dracut and an internet-accessible Tang server running in Docker behind Nginx. Nginx restricts access to individual, known IPv6 addresses. Each client has its own stable IPv6 address, so shared NAT addresses are not a concern. The installed Dracut/Clevis setup retries failed recovery attempts indefinitely while awaiting disk unlock.

Add human approval to Tang recovery for selected machines: when a registered client attempts recovery, send an actionable Home Assistant notification to the operator's phone. Approving the notification must require the phone to be unlocked. Permit the next matching recovery request (or a small configured number of requests) for a short period. No changes to Clevis, Dracut, LUKS or Tang protocol implementations should be needed beyond changing the Tang binding URL for protected machines.

The Home Assistant host is an explicit exception: it auto-updates and reboots unattended, and must continue to unlock based on its existing IPv6 allowlist even when Home Assistant itself or the new authorization service is down. The external server can reach Home Assistant.

### Requirements language

MUST / MUST NOT are acceptance requirements. SHOULD denotes a preferred default; deviations must be documented. MAY denotes optional work. The sample names, ports, addresses and IDs are placeholders. Do not invent production values or deploy changes automatically.

### Non-goals

- Implementing new cryptography, handling LUKS secrets, replacing Tang, or adding custom initramfs code.
- Building a public approval API, custom Home Assistant integration, HA automation, Slack integration, web UI, or database.
- Proving hardware identity or boot integrity using IPv6; adding TPM2 or mTLS is a possible future enhancement, not part of v1.
- Detecting whether a LUKS volume actually unlocked, tracking uptime, or managing encrypted disks remotely.

## 2. Architecture and trust boundaries

```mermaid
flowchart TD
  HAHost[Home Assistant host / Clevis] --> N[Nginx: TLS and exact IPv6 allowlists]
  Clients[Protected hosts / Clevis] --> N
  N -->|Existing automatic vhost| A[Tang auto: existing keys]
  N -->|Protected vhost: GET advertisement| P[Tang protected: independent keys]
  N -->|Protected vhost: POST recovery auth subrequest| S[tang-auth]
  S -->|204: permit or 403: deny| N
  N -->|Recovery only after 204| P
  S <-->|Outbound authenticated WebSocket| H[Home Assistant]
  H <-->|Actionable notification and event| Phone[Companion app on phone]
```

### 2.1 Key isolation (mandatory)

- Preserve the existing Tang instance and its keys for Home Assistant. Its Nginx virtual host MUST allow only the HA host's exact IPv6 address in the final configuration. Its recovery path MUST NOT call `tang-auth` or depend on HA availability.
- Deploy a second Tang instance with independently generated signing and exchange keys in its own persistent key volume. Never copy or mount the existing instance's keys into this instance.
- All protected hosts bind to the new instance; the old automatic binding MUST be removed from each protected volume after the new binding and manual recovery are verified.
- Both Tang backends MUST be unreachable from untrusted networks except through their intended Nginx routes. No other reverse proxy, port publication, default vhost or fallback route may expose the protected recovery endpoint without authorization.
- Shared keys between automatic and protected endpoints would defeat the separation: a Tang exchange key is not tied to a specific disk or client. A client with access to a recovery service using that key can use it with any compatible binding if it has the relevant encrypted material.

### 2.2 Responsibility split

| Component | Responsibility |
|---|---|
| Nginx | Existing TLS, authoritative transport peer IP, IP allowlists, route/method filtering, authorization subrequest, forwarding original Tang request/response |
| tang-auth | Validate trusted Nginx requests, enforce configured client allowlist, manage pending approvals and grants, send HA notifications, validate HA events, audit decisions |
| Tang | Existing unmodified advertisement and recovery protocol |
| Home Assistant | Authenticated event transport and notification delivery |
| Companion app | Require unlocked device for approval action and return action event |

### 2.3 Security model and limitations

- Exact IPv6 addresses identify configured clients operationally, not cryptographically. Local network address takeover, on-path interference, compromised clients and source-IP reuse remain risks. Use stable boot-time IPv6 source addresses, not privacy addresses; use /128 restrictions, never broad prefixes.
- `kid` in `/rec/{kid}` identifies a Tang exchange key, NOT a client or a LUKS volume. Recovery attempts can use fresh ephemeral material. Do not identify retries by hashing the request body.
- An approval authorizes subsequent matching recovery attempts, not the precise original cryptographic request. A different request from the same authorized IP/key could consume the grant. Approval does not prove a specific disk unlocked. The operator should only approve expected boot activity.
- The HA instance, its admins, the notification registration credentials, and the authorization service are trusted. A compromised HA instance or sufficiently privileged event sender may forge an approval. HA event fields are not a cryptographic attestation of device unlock. The Companion app's `authenticationRequired` option requires an unlocked device; it is not guaranteed to prompt for fresh biometrics if already unlocked. Verify it on the actual device (Android 12+ or supported iOS).
- Compromise of Tang private keys or the reverse proxy/authorization host is outside the protection of this design. Preserve key backups securely. A valid manual LUKS passphrase remains necessary for outages.
- Fail closed for protected clients. Never implement an automatic bypass if HA is unreachable or the service fails. HA's separate auto route is the only intentional exception.

## 3. Implementation deliverables

Inspect the local repository first and follow its conventions for language versions, package layout, logging, CI and container builds. If no existing conventions apply, implement a small standalone Go module with standard-library HTTP, `net/netip`, `crypto/rand`, `log/slog` and synchronization; use a maintained WebSocket library and a maintained strict YAML parser. Avoid unnecessary frameworks. Use a supported Go version and pinned module dependencies.

Suggested layout (adapt to repository conventions):

```text
cmd/tang-auth/main.go
internal/config/
internal/authorization/
internal/homeassistant/
internal/httpapi/
Dockerfile
compose.example.yaml
config.example.yaml
nginx/tang.example.conf
README.md
```

Deliver complete implementation, unit and integration tests, deployment examples, configuration reference, setup and migration instructions. No real credentials or client addresses in source control. Do not modify real infrastructure or LUKS devices as part of implementation.

## 4. Configuration contract

Example `config.yaml`:

```yaml
listen: ":8080"

home_assistant:
  url: "wss://ha.example.com/api/websocket"
  token_file: "/run/secrets/ha_token"
  notify_service: "notify.mobile_app_your_phone"
  allowed_user_ids:
    - "REPLACE_WITH_HA_USER_ID"
  # Optional additional restriction; validate actual event schema before enabling.
  allowed_device_ids: []
  connect_timeout: 10s
  command_timeout: 5s

authorization:
  request_timeout: 5m
  approval_timeout: 30s
  request_activity_timeout: 15s
  deny_cooldown: 5m
  notification_repeat_interval: 10m
  notification_retry_interval: 10s

clients:
  - name: desktop
    ip: "2001:db8::20"
    max_recoveries: 1
  - name: backup-server
    ip: "2001:db8::30"
    max_recoveries: 1
```

- HA automatic clients do not appear in this configuration. No automatic policy exists in the service itself.
- Parse IPv6 via `netip.ParseAddr`; require an unzoned IPv6 address, reject IPv4-mapped addresses and prefixes, and normalize for equality. Reject duplicate addresses and duplicate names. Names must be short, safe identifiers (e.g. `[A-Za-z0-9_-]{1,64}`) suitable for stable notification tags. Reject unspecified, multicast and loopback client addresses. Accept exact /128 rules in Nginx, not in this YAML field.
- Reject unknown YAML keys, missing required values, empty allowlists, invalid or non-positive durations, invalid HA URLs, invalid service names and invalid recovery limits. Validate `request_activity_timeout <= request_timeout`; approval TTL SHOULD be no longer than request TTL. Require `notification_repeat_interval >= request_timeout`. Document all defaults and reasonable upper bounds (e.g. `max_recoveries` 1–10, approval TTL <= 2 minutes). Use explicit defaults, not zero-value unlimited semantics.
- Require `wss://` with standard certificate and hostname verification. A trusted local CA MAY be supported; never offer an insecure TLS switch. No token in the URL or logs. Read the HA token from the mounted secret file (trim surrounding whitespace); fail startup for missing/empty token. Reject URLs containing userinfo, query or fragment. Require `notify_service` in the `notify.mobile_app_*` namespace.
- Require non-empty HA user ID allowlist. If optional device IDs are configured, an event without a matching device ID MUST be rejected. Check real phone event schema during commissioning; never silently disable these checks.
- Fixed `authenticationRequired: true` for both notification actions; not an option to disable in v1.
- Configuration is loaded and validated at startup. No hot reload required; restart invalidates all grants and pending request IDs. Do not store authorization state on disk.

## 5. Nginx integration and HTTP API

### 5.1 Public Tang routes

Allow only `GET /adv`, `GET /adv/{kid}` and `POST /rec/{kid}`. Advertisement requests need no human approval but remain IP-restricted. Recovery needs BOTH IP permission and successful external authorization for the protected vhost. Reject all other routes and methods. Treat `kid` as an opaque, bounded URL-safe identifier; support `[A-Za-z0-9_-]{1,128}` (confirm actual Tang image compatibility). No queries or encoded/noncanonical paths are needed by standard Clevis.

Example Nginx config (Nginx assumed on the host; adapt network targets if it runs inside Docker). Reuse actual TLS and listener configuration. The `map` belongs in the `http` context. Keep the existing automatic vhost separate, with equivalent route restrictions but no `auth_request`; allow only the HA host in that vhost after migration. Verify default and alternate vhosts cannot route to protected Tang.

```nginx
map $request_uri $tang_route {
    default invalid;
    ~^/adv$ advertisement;
    "~^/adv/[A-Za-z0-9_-]{1,128}$" advertisement;
    "~^/rec/[A-Za-z0-9_-]{1,128}$" recovery;
}

server {
    listen [::]:443 ssl;
    server_name tang-protected.example.com;
    # Insert actual ssl_certificate and ssl_certificate_key settings.

    satisfy all;
    allow 2001:db8::20/128;
    allow 2001:db8::30/128;
    deny all;

    location ~ ^/adv(?:/|$) {
        if ($tang_route != advertisement) { return 404; }
        if ($request_method != GET) { return 405; }
        proxy_cache off;
        proxy_pass http://127.0.0.1:8081;
    }

    location ^~ /rec/ {
        if ($tang_route != recovery) { return 404; }
        if ($request_method != POST) { return 405; }
        auth_request /_tang_auth;
        proxy_cache off;
        proxy_next_upstream off;
        proxy_pass http://127.0.0.1:8081;
    }

    location = /_tang_auth {
        internal;
        auth_request off;
        proxy_pass http://127.0.0.1:8082/authorize;
        proxy_method GET;
        proxy_pass_request_body off;
        proxy_pass_request_headers off;
        proxy_set_header Content-Length "";
        proxy_set_header X-Tang-Client-IP $remote_addr;
        proxy_set_header X-Tang-Original-URI $request_uri;
        proxy_cache off;
        proxy_next_upstream off;
        proxy_connect_timeout 2s;
        proxy_send_timeout 2s;
        proxy_read_timeout 2s;
    }

    location / { return 404; }
}
```

- Use `nginx -V` to verify `http_auth_request_module` is available; `nginx -t` must succeed before reload. Validate sample using the actual Nginx version, including quoted regex map syntax and IPv6 peer visibility.
- Use the actual TCP peer `$remote_addr`, not `$http_x_forwarded_for` or client-controlled forwarding headers. If real-IP rewriting is already configured, audit trusted proxies and ensure a verified original peer is used. Do not trust public forwarding headers. Never weaken `satisfy all` to `satisfy any` on the protected route.
- Nginx access and auth module order can vary with configuration; the service MUST independently enforce its own exact allowlist before notifying. Overwrite authorization headers and do not pass arbitrary client headers or body. Keep the auth endpoint internal in Nginx and the service listener private to the trusted proxy/network.
- No caching of auth decisions or recovery responses, no alternate unauthenticated upstream, and no retry of a recovery to another upstream. Audit inherited Nginx config, redirects, error handlers, internal rewrites, caching/CDN layers, and any route that could bypass the authorization check. Use reasonable request size, connection and rate limits appropriate for Clevis retry traffic; do not introduce approval starvation.
- Nginx forwards original Tang protocol bytes unchanged for allowed requests. The auth service never receives the original recovery request body or the Tang response. The sample assumes direct public IPv6 connections and a TLS certificate that Clevis can verify at boot.

### 5.2 Authorization endpoint

`GET /authorize` is a private endpoint called by Nginx. Required headers:

| Header | Meaning |
|---|---|
| `X-Tang-Client-IP` | Canonicalizable source IPv6 address taken from trusted Nginx peer metadata |
| `X-Tang-Original-URI` | Original raw request URI; must exactly match `/rec/{kid}` |

No query, request body, public credentials or other input is needed. The service trusts these headers ONLY because the caller is isolated/trusted; it MUST NOT be published publicly. Reject missing, repeated, comma-separated, oversized or malformed values, non-recovery URIs, and unknown clients. Do not create state or notifications for invalid requests. Use anchored ASCII route matching, no URI decoding, and bounded header sizes. Return generic responses without approval IDs or sensitive information.

| Outcome | HTTP response |
|---|---|
| Valid unexpired grant for exact client IP and key, consumed atomically | 204, empty body |
| Unknown client, invalid headers/path, pending, expired, denied, no HA readiness, exhausted grant | 403, generic empty response |
| Wrong endpoint/method | 404/405 |
| Internal/unavailable condition | 503 (Nginx treats non-2xx/non-401/non-403 as an error; never forwards) |

Return promptly, without waiting on HA network I/O or for user action; target <50 ms locally under expected load. Set `Cache-Control: no-store`. Never return 2xx for an authorization request except after successful grant consumption. No public approve/deny endpoint.

Expose private `GET /healthz` for process liveness and `GET /readyz` for valid configuration plus HA authentication and active subscription. Use 200/503 for readiness as appropriate. These endpoints MUST NOT be referenced by `auth_request` or reveal client state/secrets. HA failure does not require restarting a healthy process; reconnect in place.

## 6. Authorization state machine

### 6.1 State and invariants

Keep bounded in-memory state per configured client, keyed by parsed IPv6 address, under a mutex (or equivalent serialized actor). Use monotonic elapsed time for durations and UTC timestamps for display/logging. Inject a clock for deterministic tests.

State includes: client identity, current exchange key ID, pending ID, creation/expiry/last-seen times, notification attempt/success state, HA connection generation, grant expiry and remaining count, denial cooldown, repeat-notification cooldown. Generate a fresh unpredictable identifier using at least 128 bits of `crypto/rand` entropy for each new pending request. Never expose it in public HTTP responses or logs. IDs are scoped to one client, one key and one pending generation; they are not reusable. Keep at most one pending request or grant per client and bound all queues/timers by configured client count.

| State | Recovery request handling | Allowed transition |
|---|---|---|
| Idle | If eligible, create pending request and schedule notification; return 403 | Pending |
| Pending | Refresh last-seen only for matching client/key; return 403; do not repeatedly notify | Approved, Denied, Idle on expiry/inactivity |
| Approved | If key matches, HA ready and grant unexpired, atomically decrement counter and return 204 | Approved with remaining count, or Idle when exhausted |
| Denied | Return 403, no notification during cooldown | Idle after cooldown |

Use a separate per-client notification cooldown so state returning to Idle cannot cause notification floods. Expiry is enforced synchronously at every relevant state access, not solely by cleanup timers.

### 6.2 Processing a recovery request

1. Validate the private endpoint, headers, client and key before allocating state. Purge expired state under synchronization.
2. If HA is not ready, record bounded current demand/last-seen for a valid client; return 403. Do not grant recovery or accumulate a queue of old requests. Active demand may be notified after reconnect.
3. If in denial cooldown, return 403. If an active grant matches client/key, consume one permit under the lock before returning 204. No rollback on failed downstream recovery; concurrent attempts must never exceed the configured allowance. A different key cannot consume the grant or replace it.
4. If pending for same key and still active, update last-seen; return 403. If pending for a different key, deny without changing its identity or refreshing its activity. Once inactive/expired, a different key may become pending. This v1 design serializes different exchange keys per client; document for multi-volume hosts and key rotation.
5. If idle and HA ready, create a pending request only when notification cooldown allows. Schedule a notification asynchronously. Return 403. If cooldown is active, record demand but do not grant; a later retry can create pending state when cooldown expires.
6. Expire a pending request after `request_timeout` from creation (not extended by retries) OR if no matching attempt has arrived for `request_activity_timeout`. A later request requires a new random ID. Do not resurrect old approvals. The grant expiry is measured from the instant an approval is accepted.

`max_recoveries` counts successful authorization subrequests, not successful Tang operations or decrypted volumes. Default one. If multiple disks share the same exchange key, a configured bounded allowance can cover multiple recovery attempts during the same window. If they use different keys, they need separate approvals in v1. After consumption, additional requests are denied until a new pending request is eligible; do not suppress a necessary new request forever. The repeat cooldown can delay additional notifications, including when a single-use grant was consumed by a failed request. Document this explicitly.

### 6.3 Notification scheduling, expiry and denial

- Send once per pending generation after HA subscription succeeds. Set the normal per-client cooldown from the successful notification service acknowledgment; enforce a separate bounded retry backoff for failures (default 10s). While pending, do not resend merely because recovery is retried.
- A failed notification attempt MAY be retried with the same IDs and tag within the existing pending lifetime, subject to backoff and recent matching demand. A service response does not prove delivery to the phone. Do not extend expiry to compensate for failures. Bound retries and never spawn a goroutine per recovery attempt.
- If a request expires, clear pending state and remove/replace the notification best-effort. The client must still be actively retrying and the repeat interval must have elapsed before sending a fresh notification. Default: 5-minute request lifetime, at most one new successfully sent notification per client per 10 minutes, except a fresh notification after a previously approved/exhausted grant MAY be allowed only if documented and explicitly rate-limited (prefer strict cooldown for v1).
- Denial invalidates the pending ID and sets `deny_cooldown` from the decision; ordinary repeat cooldown also applies. Notification dismissal is not approval; do not infer a denial from dismissal in v1.
- If HA disconnects, invalidate all pending action IDs and all unconsumed grants, retain bounded demand and cooldowns. On reconnection, send fresh notifications with fresh IDs only for recent demand, respecting cooldowns (an interrupted notification that was never acknowledged can be retried after retry backoff). Do not replay old events. An already authorized Nginx request cannot be revoked retroactively; this is acceptable.
- Terminal notification updates must be best-effort and must not affect decisions. Use a single stable per-client tag and serialize notifications/updates per client or enforce generation checks so an old terminal update cannot overwrite a newer pending notification.

## 7. Home Assistant integration

### 7.1 WebSocket protocol

Use one outbound persistent authenticated connection to the configured HA `/api/websocket` endpoint. No inbound HA callback, new automation, custom integration or MQTT needed.

1. Connect with bounded timeout and verified TLS; receive `auth_required`.
2. Send `{"type":"auth","access_token":"..."}` and require `auth_ok`. Handle `auth_invalid` without exposing token.
3. Subscribe to `mobile_app_notification_action` using `{"id":1,"type":"subscribe_events","event_type":"mobile_app_notification_action"}`. Require successful `result` acknowledgment; only then set HA readiness true.
4. Send notifications using `call_service` (domain `notify`, service derived by splitting the configured full service name). Use unique numeric command IDs per connection, correlate results and bound outstanding commands. Handle asynchronous event messages interleaved with command results. Support `ping`/`pong` and detect connection loss/read timeout.
5. Reconnect automatically using bounded exponential backoff with jitter (e.g. 1s–60s), repeating authentication and subscription. Invalidate old connection generations on failure. Keep the auth HTTP server running while disconnected. Cancel stale work on reconnect or shutdown.

Use one reader and serialized writer (or library-safe equivalent); never hold the authorization mutex during WebSocket I/O. Use context cancellation, bounded frame sizes, queue sizes, write/read deadlines and command timeouts. Avoid unbounded goroutine growth. Any HA message processing failure must not accidentally authorize requests.

Create a dedicated HA account/token for the service, with the minimum permissions that actually support event subscriptions and mobile notify calls. Some HA versions require admin privileges for event subscriptions; verify in the deployed version, document if required, and protect the token as highly privileged. The token's account is not automatically an approved user. Prefer a distinct operator user ID for approvals.

### 7.2 Notification payload

Example actual WebSocket JSON request (placeholder IDs):

```json
{
  "id": 2,
  "type": "call_service",
  "domain": "notify",
  "service": "mobile_app_your_phone",
  "service_data": {
    "title": "Disk unlock requested",
    "message": "desktop (2001:db8::20) is waiting for recovery approval. Approve only if you expect this boot. Expires at 20:30 UTC.",
    "data": {
      "tag": "tang-auth-desktop",
      "priority": "high",
      "ttl": 0,
      "actions": [
        {
          "action": "TANG_APPROVE_<random-id>",
          "title": "Approve unlock",
          "authenticationRequired": true
        },
        {
          "action": "TANG_DENY_<random-id>",
          "title": "Deny",
          "authenticationRequired": true
        }
      ]
    }
  }
}
```

Include the configured name, source IPv6, request time/expiry with explicit timezone, and a reminder to approve only expected boots. `priority: high` and `ttl: 0` are Android delivery hints, not the security expiration mechanism; server-side expiry is authoritative. Avoid displaying secrets or complete event metadata. Use the supported Companion platform's notification privacy settings where appropriate.

Before processing an action, the matching pending ID must already have been made eligible for notification and the notification call must have been dispatched to HA on the current subscribed connection. Mark dispatch under synchronized state, then send without holding the state lock; if delivery fails, safely retry or invalidate without granting access. An HA command acknowledgment alone is never authorization. If a valid action event arrives before the notification command result, it can be accepted if all validation checks pass; do not undo a valid decision based solely on a late command failure.

### 7.3 Approval event validation

Accept only a Home Assistant WebSocket subscription event whose subscription ID and connection generation match the current authenticated active subscription. Validate:

- `type == "event"` and nested `event.event_type == "mobile_app_notification_action"`.
- `event.data.action` matches exactly one pending action (`TANG_APPROVE_<id>` or `TANG_DENY_<id>`); no fuzzy matching or wildcard prefix alone. Reject other event types/actions, unknown IDs and malformed values.
- `event.context.user_id` exists and exactly matches configured operator allowlist. Reject null/missing/mismatched users. If configured, validate `event.data.device_id` against the device allowlist as well. The `origin` field or tag alone is not proof of authenticity.
- Pending state, matching generation, dispatch eligibility, expiration, recent matching recovery activity, and absence of prior decisions are all checked atomically at event receipt. Do not authorize solely based on HA `time_fired`; local expiry controls the decision. Record event timestamp if available and safe, not as the authoritative clock.
- Approve: transition once to a short grant for exactly the pending client IP and exchange key ID with configured count. Deny: invalidate pending and enter cooldown. A duplicate, delayed, replayed or conflicting action must be a no-op. No manual service endpoint to inject decisions.

The exact user/device event fields must be verified by observing a real action event during commissioning. Do not relax checks when a real device emits a different schema; report incompatibility and resolve it before enabling protected recovery. Treat mobile registration webhook IDs and HA event payloads as sensitive; never dump raw events into logs.

### 7.4 User feedback

Replace the original tagged notification or clear it best-effort when no longer actionable. Remove action buttons in terminal updates. Suggested statuses:

- `Approval received — recovery permitted for 30 seconds` (if grant still active).
- `Recovery authorization consumed` (when Nginx permission was granted; **not** `Disk unlocked`).
- `Unlock request denied`.
- `Unlock request expired` or `Approval expired before use`.

Use current state/generation checks to avoid displaying stale updates; loss of feedback never changes authorization. Do not send periodic informational messages for HA's own automatic unlocks in v1: that path intentionally does not involve this service. Nginx access logs can be used to audit automatic recovery.

## 8. Deployment and operations

Example Compose fragment for two new containers, assuming host Nginx and an existing automatic Tang container. The actual Tang image, listen port, persistent key directory and initialization procedure are unknown and MUST be checked against the existing deployment. Use the same supported image/version if appropriate, but independent key storage. Pin images to tested versions/digests in real deployment.

```yaml
services:
  tang-protected:
    image: ${TANG_IMAGE:?set tested Tang image}
    restart: unless-stopped
    ports:
      - "127.0.0.1:8081:8080" # adapt internal port
    volumes:
      - tang-protected-keys:/var/db/tang # adapt key directory

  tang-auth:
    build: .
    restart: unless-stopped
    ports:
      - "127.0.0.1:8082:8080"
    volumes:
      - ./config.yaml:/etc/tang-auth/config.yaml:ro
    secrets:
      - ha_token
    read_only: true
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
    # Image must run as non-root; secret must be readable by that UID.

volumes:
  tang-protected-keys:

secrets:
  ha_token:
    file: ./secrets/ha_token
```

- Build a multi-stage image, minimal runtime with CA certificates, non-root user, no unnecessary utilities or writable mounts. Default config path `/etc/tang-auth/config.yaml`; support `--config` if consistent with repo conventions. Handle SIGTERM with bounded graceful shutdown.
- Store real HA token outside git with restrictive host permissions. Verify Docker Compose's actual secret file ownership/mode works for the non-root UID (file-backed secrets can preserve host permissions). Never put secrets into image layers or environment logs.
- If Nginx runs in Docker, use a dedicated private Docker network with Nginx and each backend as appropriate; no public host port publication for protected Tang or auth. Restrict other containers from reaching these services. If host loopback publications are used, verify Docker version/network/firewall behavior and test from outside the host, including IPv6; do not assume port binding alone guarantees isolation on every Docker version.
- Retain the existing HA auto Tang listener independently; Nginx remains the only public entrypoint. Keep key backups and verify persistence across container recreate; a lost Tang exchange key can prevent automatic disk recovery.
- Configure HA connectivity from the external server and phone connectivity to HA, both during normal operation and while other protected machines are down. Verify DNS, network routes, certificates and notification transport do not depend on a protected client. Home Assistant starting automatically does not guarantee phone push delivery during an internet outage.
- Use structured logs (`slog`) with bounded verbosity. Audit client name/IP, exchange key ID, decision/result, UTC time, approved HA user ID, permit count and failure reason. Use an independent non-secret correlation ID if desired. Never log random action IDs, HA token, full HA event, recovery body, LUKS data, raw untrusted headers, or notification payload containing IDs. Rate-limit repeated denied/pending-request log entries. Log HA connect/disconnect and significant state transitions.
- Set HTTP header/body/time limits, bounded outbound notification queues, and reasonable process resource limits. Do not expose debug/pprof endpoints. Metrics are optional; if implemented keep private and low-cardinality, with no secrets or approval IDs.

## 9. Verification and acceptance tests

Use Go unit tests with fake clock, `httptest` and fake HA transport. Use deterministic tests rather than long sleeps. Test real Nginx and mock or real Tang in a disposable integration environment; never touch production disks. Run `go test ./...`, `go test -race ./...`, `go vet ./...` and container build. If the repository has other checks, run them. Document exactly which tests could not run and why.

### 9.1 Unit / service tests (mandatory)

| Case | Expected outcome |
|---|---|
| Valid protected IP, first recovery | 403 promptly; exactly one pending generation/notification |
| Hundreds of matching retries while pending | All 403; one notification; bounded memory/work; activity refreshed |
| Unknown IP or malformed/duplicate headers | 403; no pending state or notification |
| Equivalent IPv6 text representations | Same normalized client; invalid IPv4/mapped/scoped address denied |
| Invalid or noncanonical URI / extra query / wrong method | Denied; no notification |
| Correct authenticated HA event, active request | Grant created once; matching next request receives 204 |
| Wrong or missing user/device (when required), subscription ID, connection generation, event type or action ID | No grant |
| Notification not dispatched / stale generation | No grant |
| Deny then approve same ID (and reverse) | First valid decision wins; replay has no effect |
| Old action after pending expiration or inactivity | Denied; cannot approve newly created request |
| Grant expired before retry | 403; no permit consumed |
| Different IP or key after approval | 403; grant remains scoped to original IP/key |
| 100 concurrent matching requests for a one-use grant | Exactly one 204; rest 403 |
| Configured grant count >1 | At most configured number of 204 responses before expiry |
| Grant consumed but downstream fails (simulated) | No refund; fresh approval required after cooldown |
| Deny/repeat cooldown and notification send failures | Bounded retries; no notification flood; no implicit grant |
| HA unavailable, auth rejected, subscription failed, socket disconnected | No grant; protected recovery fails closed |
| Reconnect while recent demand remains | Fresh action IDs when cooldown permits; no old event accepted |
| Service restart | All pending IDs and grants invalid; new approval required |
| Concurrent expiry/approval/consumption/HA disconnect | No data race or unauthorized 204 |
| Invalid config or missing token | Startup fails; no permissive defaults; no secrets in errors |
| HA response timeout or malformed/oversize frame | Bounded work; readiness cleared when connection invalid; fail closed |
| Old notification update races with new pending request | New generation notification not overwritten by stale update |

### 9.2 Nginx / container integration tests (mandatory)

- Validate `nginx -t` and actual availability of `auth_request`. Exercise the real Nginx configuration, including IPv6 peer address handling.
- Allowlisted protected IP can fetch valid advertisements without notification. Unauthorized IP cannot fetch advertisements or recover; no notification from unauthorized peer.
- Before approval, protected POST recovery never reaches Tang. After approval, exactly the allowed number of POSTs reach Tang and original method/body/content type are preserved. Verify responses are not cached and no auth result is reused.
- Verify original source address and URI are provided correctly in subrequest. Public requests with forged `X-Tang-Client-IP`, `X-Tang-Original-URI`, `X-Forwarded-For` or `Forwarded` cannot affect authorization. Public `/_tang_auth` is inaccessible.
- Test encoded paths, dot segments, doubled slashes, query strings, unexpected methods, unknown paths, inherited config, alternate Host/default vhost, and direct backend ports. No route may reach protected recovery without both allowlist and grant.
- Shut down `tang-auth`; protected recovery fails, while HA automatic recovery continues independently. Shut down HA; same result. Restart both and verify no previous grants survive.
- Confirm automatic and protected instances advertise different exchange keys and cannot recover each other's bindings. Verify only HA IP can access automatic endpoint in final config. Test both IPv4 and IPv6 external reachability of backend ports, including from an adjacent network if relevant.

### 9.3 Operator commissioning tests (before production rollout)

1. Create a test notification, lock the actual phone, tap approve, and verify device unlock is required; confirm the real event includes expected operator ID and optional device ID. Test deny, expired action, action after HA reboot and notification update. A successful notify service response is not proof of delivery or correct lockscreen enforcement.
2. Test `clevis encrypt tang` / `clevis decrypt` with disposable plaintext and trusted new advertisement. Confirm decryption fails before approval, succeeds after approval, and requires a new approval on the next attempt. Verify actual installed Clevis/Dracut retry behavior on HTTP 403 (and transient Nginx errors) rather than assuming all versions retry indefinitely.
3. Test an expendable LUKS volume or VM boot with the new binding, a locked phone, denied request, delayed approval and manual recovery. Confirm boot-time IPv6 address and certificate trust. Test multiple volumes if applicable.
4. Reboot HA host with auth service offline; verify it unlocks without notification or operator input. Test full dependency chain and simulated power outage, including router/DNS/HA readiness. Do not intentionally take production infrastructure offline without operator approval.

## 10. Migration and rollback runbook

The implementation agent should produce an operator-reviewed runbook, not execute these steps against real machines. Preserve access throughout.

1. Inventory existing Tang image, keys/volume, Nginx vhost, boot-time IPv6s, LUKS devices and slots, and current Clevis/Dracut versions. Confirm a tested manual recovery passphrase and secure LUKS header backup for each protected disk. Protect header backups as sensitive: older backups may restore older keyslots.
2. Deploy new independent Tang container and private auth service. Verify HA connection, protected Nginx routes and backend isolation before creating production bindings. Verify the new Tang signing-key thumbprint via a trusted channel; avoid blindly accepting an unverified advertisement. Ensure trusted CA is available in initramfs if HTTPS is used.
3. For one test machine, add a new Clevis binding to the protected endpoint in a free slot, preserving manual recovery and the old binding temporarily. Use the installed `clevis luks` tooling; list slots before/after and confirm the exact old slot. Rebuild initramfs if required by the distribution and verify boot config. Example commands are illustrative, never run automatically:

   ```bash
   clevis luks list -d /dev/EXAMPLE
   clevis luks bind -d /dev/EXAMPLE tang \
     '{"url":"https://tang-protected.example.com","thp":"VERIFIED_SIGNING_THUMBPRINT"}'
   # If supported, test the exact new binding; use a disposable boot test.
   # After validation, remove ONLY the old automatic Clevis slot:
   clevis luks unbind -d /dev/EXAMPLE -s OLD_SLOT_NUMBER
   # Rebuild initramfs as needed (e.g. dracut --force on applicable systems).
   ```

4. Important: while both bindings exist, a successful boot does NOT prove the protected one worked. Test the new slot explicitly (use version-appropriate Clevis tooling without printing secrets) and/or temporarily block the test client's old endpoint access, then verify denial/approval behavior and manual passphrase. Restore access if necessary. After successful testing, remove the old binding and retest. Never remove the manual recovery slot or the last working recovery method.
5. Repeat for all protected disks. Once all are migrated, restrict the old Nginx endpoint to only HA's /128; validate no other bindings or automatic paths remain. Confirm HA continues to reboot unattended.
6. Rollback: use manual passphrase if protected authorization is unavailable; fix service/Nginx/HA without enabling a bypass. Reverting to an automatic binding is a deliberate operator-approved reduction of security, not an automatic fallback. Preserve independent key volumes through redeployments. Do not restore an old LUKS header casually; it may re-enable old bindings.

## 11. Implementation completion criteria

The agent must produce code and tests satisfying sections 2–9, README/runbook with the concrete config instructions, example Docker/Nginx assets, and a final summary of design deviations, test results, security limitations and any unresolved deployment assumptions. No production deployment is authorized by this specification.

Required operator-supplied values: actual Tang image/port/key directory, existing Nginx topology and TLS configuration, protected and HA IPv6 addresses, protected DNS hostname, HA WebSocket URL and token, mobile notification service, verified operator user ID (and device ID if used), number of recovery attempts per host, and confirmation of boot retry timing. These are configuration/commissioning inputs, not blockers to implementing with placeholders and test fixtures.

## 12. References

Use upstream documentation and the installed versions as the final protocol authority:

- Tang protocol and key management: https://github.com/latchset/tang
- Clevis Tang pin and trusted signing key configuration: https://github.com/latchset/clevis/blob/master/src/pins/tang/clevis-encrypt-tang.1.adoc
- Clevis source and distribution-specific boot integration: https://github.com/latchset/clevis
- Nginx external authorization: https://nginx.org/en/docs/http/ngx_http_auth_request_module.html
- Nginx access and satisfy: https://nginx.org/en/docs/http/ngx_http_access_module.html and https://nginx.org/en/docs/http/ngx_http_core_module.html#satisfy
- Home Assistant WebSocket API: https://developers.home-assistant.io/docs/api/websocket/
- Home Assistant actionable notifications (action event structure and authenticationRequired): https://companion.home-assistant.io/docs/notifications/actionable-notifications/
- Home Assistant notification delivery: https://companion.home-assistant.io/docs/notifications/notifications-basic/

