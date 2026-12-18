# Recovery policy and grants

**POL-001.** Require a registered enabled device, an explicit source match and a valid policy. Combine conditions with AND. An unattended policy explicitly says `none`; it MUST work without an approval connection. For protected v1 select exactly one authorized backend. No fallback from protected to unattended.

**AUTH-001.** Serialize transitions per device. Keep at most one pending request or grant per device, scoped to device ID, observed canonical source and exchange key. Use monotonic time and check expiry synchronously. A mismatched source or key cannot replace, refresh or consume live state. Clients behind one NAT remain distinct by device. Document first-request contention and possible starvation.

| State | Input | Effect |
|---|---|---|
| Idle | Eligible POST, backend ready, cooldown elapsed | Commit ≥128-bit random ID and scope, schedule asynchronous delivery on current session, return 403 |
| Pending | Eligible matching retry before expiry | Update last activity only, 403 |
| Pending | Valid approval after dispatch | Invalidate ID; start bounded grant now |
| Pending | Valid denial after dispatch | Invalidate ID; persist device denial deadline |
| Pending | Inactive or absolute cap reached | Invalidate ID; report expired, no denial cooldown |
| Denied | Any recovery POST | Return 403 without notification; never extend deadline |
| Denied | Deadline reached or local reset | Idle; require a new eligible POST and fresh approval |
| Granted | Matching eligible POST | Durably debit before forwarding; idle on exhaustion |
| Granted | Expired | Discard remaining permits |
| Pending or granted | Disconnect or restart | Suspend without extending deadlines; reject protected POSTs |
| Suspended | Same backend freshly ready | Recheck eligibility and expiry; resume valid state without repeating acknowledged alerts |
| Idle | Backend unavailable | Reject; retain at most bounded recent demand and cooldowns |

**AUTH-002.** A grant MUST have a positive TTL and count (default 120 seconds, one forward; maximum 120 seconds and ten forwards). No refund on downstream failure. A grant uses its own fixed TTL after approval; retries cannot extend it. Recheck backend readiness and current policy atomically with consumption.

**AUTH-003.** First valid committed decision wins. Follow [ADR-0039](../decisions/0039-authorization-continuity.md) for restart, disconnect, time and restore. Invalidate old sessions immediately. A plain reconnect can resume the same interaction ID or remaining grant only after fresh authentication, readiness and scope checks. No traffic refreshes suspended work. Relevant policy or permission changes, credential invalidation, revocation and disablement retire affected positive state. An exchange already forwarded cannot be recalled. Explicit denial survives disconnect and restart; see [STATE-001](operations.md).

**AUTH-004.** Bound timers and queues by registrations and enforce global, per-device and per-source limits, including new interactions after inactivity or reconnect. No per-retry goroutines or network calls under state locks. Dispatch once per pending interaction; no periodic reminders. For failed or ambiguous delivery use a finite attempt budget per ID, ten seconds apart, with the same ID and stable tag. Matching POSTs cannot replenish the budget. Stop on acknowledgement, exhaustion, invalidation or decision. A late failure cannot undo an accepted decision. Serialize terminal updates and clear notifications best-effort without clearing newer actions.

Per [ADR-0025](../decisions/0025-recovery-request-lifecycle.md) and [ADR-0031](../decisions/0031-protected-retry-window.md), expire at the earlier of last matching activity + configured inactivity timeout (default 120 seconds) or an optional absolute cap from creation (off by default). At or beyond either deadline, expire **before** processing a retry or decision, even if cleanup has not run. Recheck eligibility and session synchronously. A later interaction gets a new ID. Only explicit denial starts the device-wide cooldown (default 12 hours); inactivity, dismissal and delivery failure do not.

The same defaults apply to [redundant recovery](../deployment/independent-bindings.md). A negotiated [bounded approval](../protocol/README.md#optional-bounded-approval) can only shorten that grant. No backend decision can revive an expired request, bypass cooldown or issue a permit for another registration.
