# Recovery policy and grants

**POL-001.** Require a registered enabled device, an explicit source match and a valid policy. Combine conditions with AND. An unattended policy explicitly says `none`; it MUST work without an approval connection. Protected policies allow [local decisions](administration.md#local-recovery-decisions) and any [assigned responder](../decisions/0044-backend-permissions.md) to decide the same pending review. No fallback from protected to unattended.

**AUTH-001.** Serialize transitions per device. Follow [ADR-0041](../decisions/0041-source-scoped-decisions.md) for independently expiring source/key candidates, one grant per device and coexisting exact-IP denials. The table describes the affected target unless stated otherwise. Use monotonic time and check expiry synchronously. A mismatched source or key cannot replace, refresh or consume live state. Clients behind one NAT remain distinct by device.

| State | Input | Effect |
|---|---|---|
| Idle | Eligible POST within limits | Commit ≥128-bit random ID and scope, schedule delivery to each ready responder, return 403 |
| Pending | Eligible matching retry before expiry | Update last activity only, 403 |
| Pending | Local approval or valid presented remote approval | Advance version; grant only the selected target and cancel competing candidates |
| Pending | Local denial or valid presented remote denial | Advance version; deny this device/IP indefinitely across keys; retain unrelated candidates |
| Pending | Inactive or absolute cap reached | Retire ID; report expired |
| Denied | Recovery POST | Return 403 silently; only matching eligible demand can renew the option to approve |
| Denied | Authorized clear | Remove this IP's denial only; no grant, prompt or replay |
| Denied | Authorized approval with recent matching demand | Atomically replace denial with a bounded grant for remaining budget |
| Granted | Authorized denial before exhaustion | Revoke remaining permits and persist indefinite denial for this IP |
| Granted | Matching eligible POST | Durably debit before forwarding; idle on exhaustion |
| Granted | Expired | Discard remaining permits |
| Remote grant | Issuer disconnect | Discard session actions; preserve original issuer, scope, budget and deadline |
| Committed grant | Ordinary restart | Revalidate locally before use, without waiting for a responder |
| Local grant | CLI disconnect or backend outage | Preserve original scope, budget and deadline |
| Any, including denied or suspended | Local device disable | End interaction, revoke unused permits and clear all source denials atomically; block advertisements and recovery |
| Disabled | Valid local enable | Idle under current policy; no grant or replay |

**AUTH-002.** A grant MUST have a positive TTL (default and maximum 120 seconds) and a forward budget equal to the device's configured volume count (1–255). No refund on downstream failure. A grant uses its own fixed TTL after approval; retries cannot extend it. Recheck current policy and issuer eligibility atomically with consumption. For a remote grant verify the original registration, credential validity and continuous response rights [independently of connectivity](../decisions/0050-committed-grant-continuity.md).

Use [synchronized host UTC](operations.md#host-time) for persistent
deadlines and Linux `CLOCK_BOOTTIME` for suspend-aware elapsed time.
Expire at equality. Never rebuild a deadline from the restart time.
An unusable clock denies positive authority without clearing denials.

**AUTH-003.** First valid committed change per displayed version wins. Apply [ADR-0040](../decisions/0040-reversible-decisions.md) for reversals and [ADR-0039](../decisions/0039-authorization-continuity.md) for restart, disconnect, time and restore. Invalidate old sessions immediately. Require fresh authentication, readiness and scope checks before remote reconciliation, decisions or reversals. Reconnection cannot refresh a grant. Relevant policy or permission changes, credential invalidation, revocation and disablement retire affected positive state. An exchange already forwarded cannot be recalled. Explicit denial survives disconnect and restart; see [STATE-001](operations.md).

**AUTH-004.** Bound timers and queues by registrations and enforce global, per-device and per-source limits, including new interactions after inactivity or reconnect. No per-retry goroutines or network calls under state locks. Dispatch once per pending interaction per responder; no periodic reminders. For failed or ambiguous delivery use a finite attempt budget per recipient and ID, ten seconds apart, with the same ID and stable tag. Matching POSTs cannot replenish the budget. Stop that recipient's attempts on acknowledgement, exhaustion or loss of access. Stop all obsolete attempts on a decision. A late failure cannot undo an accepted decision. Serialize terminal updates and clear notifications best-effort without clearing newer actions.

Per [ADR-0025](../decisions/0025-recovery-request-lifecycle.md) and [ADR-0031](../decisions/0031-protected-retry-window.md), expire pending work at the earlier of last matching activity + configured inactivity timeout (default 120 seconds) or an optional absolute cap from creation (off by default). At or beyond either deadline, expire **before** processing a retry or decision, even if cleanup has not run. Recheck eligibility and session synchronously. A later interaction gets a new ID. Inactivity, dismissal and delivery failure neither create nor clear a denial.

The same defaults apply to [redundant recovery](../deployment/independent-bindings.md). A negotiated [bounded approval](../protocol/README.md#optional-bounded-approval) can only shorten that grant. No backend decision can revive an expired request, bypass local restrictions or issue a permit for another registration.

## Device review (TG-006C.3c)

The [device engine](../../internal/authorization/device.go) stages target
changes under a single registration lock. One review version covers the
displayed set. Session actions must identify both that version and an
exact target ID/version. A membership change or decision invalidates prior
presentations, including single-source shortcuts. Activity checkpoints and
delivery progress do not. Resolve all eligibility and inventory changes
under the same ownership; never accept an arbitrary caller-supplied target.

Within each responder, the notification ID, attempt count, retry deadline and
acknowledgement are shared while any pending candidate survives. Removing the original candidate
does not reset them. Present the updated review silently. Eight live
source/key pairs are the provisional limit: expire first, then reject
additional candidates without displacement. A denial removes all pending
keys for that address. An approval retires every competing pending target.
Neither action clears unrelated prohibitions.

The [storage adapter](../../internal/storage/authorization.go) can record
eligible demand without returning a review. Successful observation alone
never authorizes forwarding or notification dispatch. The store may reuse
its private view under the store lock. A review returned to a caller must
remain independent of both subsequent transitions and the admission cache.

The [denial index](../../internal/authorization/denial.go) belongs to the
same serialized device review. Keep exact IP enforcement independent of
the current exchange key, policy and session. A compact denial must
reconstruct the complete committed preimage, including historical policy,
decision actor, consumed permits and the previous activity timestamp if
a checkpoint is outstanding. Only identical immutable metadata within a
device may be shared. Reuse the normal conditional transitions for
activity, expiry of recent demand, reversals and local administration.
Session changes discard presentation and recent demand, never restrictions.

Compare the durable review and target preimages and commit all changes as
one batch. A failed batch blocks the whole device until reconciliation.
[Schema 7](storage.md#server-approval-records) validates complete reviews.
The [SQLite writer](../../internal/storage/authorization_write.go) compares
the entire review header, including delivery progress, and each changed
target's last committed record. A stale precondition aborts the transaction.
After a write failure discard the pinned owner and reload before serving.
On restart restore the surviving set, not just the first candidate. Neither
presentation nor session authority is restored. A fresh ready session can
silently present a still-valid review without another acknowledged alert.

## Target engine boundary (TG-006B)

[`internal/authorization`](../../internal/authorization/engine.go) owns one serialized
slot per target. The owner must supply current eligibility, a never-reused
ready session with read/respond permission for remote decisions, separately
checked reversal authority based on [decision origin](../decisions/0044-backend-permissions.md#which-decisions-can-change)
and a binding covering all relevant policy and credential changes.
Serialize administrative changes with the slot. Apply invalidation before
releasing a changed assignment. Check denials even on unattended assignments.
Only pass already eligible, canonical demand to `Observe`.

Reserve at most three delivery attempts per responder and ID, including ambiguous writes
to the transport. `Present` records actual presentation on the current
session, including silent reconciliation. Only `Send` permits a new alert.
Only `Forward` permits one immediate worker attempt under the verified lease.
`Debited` alone records consumption. Recheck the session for delivery.
Recheck issuer eligibility, policy, deadline and cancellation after
the debit commits; suppress forwarding without refund
if a check fails. The policy compares device, backend and timing directly
and binds installation ID, generation, signing and exchange thumbprints,
policy name and effective source prefixes by a SHA-256 digest. The resolver
and admission must derive the same binding. Renames do not change it.
Never queue or replay either effect. A commit error blocks the slot until
exclusive reconciliation. The writer compares the last durable record and
commits audit and terminal outcomes alongside replacement or removal.
Session loss suspends remote actions only. Terminal events retire the
record and convey no reusable authority.
