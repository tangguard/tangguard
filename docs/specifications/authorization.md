# Recovery policy and grants

**POL-001.** Require a registered enabled device, an explicit source match and a valid policy. Combine conditions with AND. An unattended policy explicitly says `none`; it MUST work without an approval connection. For protected v1 select exactly one authorized backend. No fallback from protected to unattended.

**AUTH-001.** Serialize transitions per device. Keep at most one pending request or grant per device, scoped to device ID, observed canonical source and exchange key. Use monotonic time and check expiry synchronously. A mismatched source or key cannot replace, refresh or consume live state. Clients behind one NAT remain distinct by device. Document first-request contention and possible starvation.

| State | Input | Effect |
|---|---|---|
| Idle | Eligible POST, backend ready, cooldown elapsed | Generate ≥128 random bits, bind to session, schedule asynchronous delivery, return 403 |
| Pending | Matching retry | Refresh activity only, 403 |
| Pending | Valid approval after dispatch | Invalidate ID; start bounded grant now |
| Pending | Valid denial | Invalidate ID; start denial cooldown |
| Pending | Inactive or expired | Invalidate ID; best-effort clear notification |
| Granted | Matching eligible POST | Debit before forwarding; idle on exhaustion |
| Granted | Expired | Discard remaining permits |
| Any protected | Backend unavailable | Reject; retain at most bounded recent demand and cooldowns |

**AUTH-002.** A grant MUST have a positive TTL and count (default 30 seconds, one forward; maximum two minutes and ten forwards). No refund on downstream failure. A grant uses its own TTL after approval. Recheck backend readiness and current policy atomically with consumption.

**AUTH-003.** First valid decision wins. Disconnect, session replacement, revocation, disable or restart invalidates applicable pending IDs and grants. An exchange already forwarded cannot be recalled. Never persist pending requests or grants. On reconnection issue fresh IDs only for recent demand when cooldown permits.

**AUTH-004.** Bound timers and queues by registrations and enforce global, per-device and per-source limits. No per-retry goroutines or network calls under state locks. Start repeat suppression on dispatch acknowledgement; keep failure backoff separate. Retry ambiguous delivery only within the original lifetime with the same ID and stable notification tag. A late failure cannot undo an accepted decision. Serialize updates so old terminal messages cannot clear new actions.

Initial timing per [ADR-0025](../decisions/0025-recovery-request-lifecycle.md): five-minute absolute pending lifetime, 30-second inactivity cutoff, five-minute denial and repeat windows, ten-second delivery retry. Inactivity does not start a denial cooldown. Document the cooldown cost after a lost downstream response and for multi-volume hosts. Revisit before shipping defaults.
