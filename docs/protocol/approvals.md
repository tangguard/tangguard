# Protected recovery reviews — v1

These six [messages](../../schemas/protocol/v1) require an active
[session](transport.md) with `approval` selected. A capability describes
support, not authority. Require current `respond` on the **specific
protected device** for every presentation and operation. No `observe`,
inventory cache or event subscription is needed. Unattended recovery
produces [observation events](observation.md), never an approval prompt.

| Type | Sender | Effect |
|---|---|---|
| `approval.review` | Server | Replace one device's entire current review |
| `approvals.synced` | Server | End initial reconciliation, even when empty |
| `approval.dispatched` | Client | Acknowledge notification submission |
| `approval.decision` | Client | Request one conditional action |
| `approval.result` | Server | Correlate a decision outcome |
| `approval.withdrawn` | Server | Forget a previously visible review |

## Presentation and reconciliation

After `ready`, invalidate all prior session controls. Stage at most one
`reconcile` review per currently visible device with work or a recent
summary. Send `approvals.synced` once, within 30 seconds of readiness.
An empty set still gets the marker if `approval` was selected. Otherwise
send none of these messages. Replace the previous set at the marker,
drop missing reviews and mint fresh local actions. Never let a cached
notification act on a fresh session. Discard interrupted state.

Stream up to 1,024 reviews under the [queue and message limits](transport.md#resource-bounds).
Do not hold the authorization lock across I/O. Capture changes across
the initial snapshot boundary and publish them in order after the marker.
Recheck visibility immediately before each write. On impossible catch-up,
lost snapshot scope or overflow, close and reconcile afresh. Setup
timeout is `timeout`. Never delay another responder, CLI decision or
recovery while waiting. Before the marker, accept no client approval
messages. The marker is independent of `devices.synced`.

Thereafter send a complete review after each relevant commit, including
local changes, other responders, partial consumption and expiry. No
per-retry stream. Send `approval.withdrawn` with only `device_id` besides
`type` when the last visible state disappears or access ends. Drop queued
state, controls and notifications immediately on withdrawal. If another
notification cannot be updated silently, show current state in the
authenticated UI. Closing a session always invalidates its actions.

## Review

The [review schema](../../schemas/protocol/v1/approval.review.schema.json)
is closed. `device` contains immutable `id`, current `name` and
`volumes` (1–255). `review_version` and each `target_version` are positive
integers through 2^63−1. Never round, wrap or reuse versions. Use
[v1 IDs, timestamps and canonical addresses](transport.md#encoding).

Example (one text message, formatted for reading):

```json
{
  "type": "approval.review",
  "device": {"id":"AAAAAAAAAAAAAAAAAAAABA","name":"laptop","volumes":1},
  "review_version": 1,
  "delivery": "notify",
  "notice": {"id":"AAAAAAAAAAAAAAAAAAAABQ","attempts":1,"acknowledged":false},
  "targets": [{
    "target_id":"AAAAAAAAAAAAAAAAAAAABg","target_version":1,
    "source":"192.0.2.9","key_id":"AAAAAAAAAAAAAAAAAAAACg",
    "requested_at":"2030-01-02T00:00:00Z","last_activity_at":"2030-01-02T00:00:01Z",
    "state":"pending","expires_at":null,"actions":["approve","deny"]
  }],
  "terminal": null
}
```

Each target has a distinct server-generated `target_id` bound to the
original source, exchange key, generation and effective authorization
scope. `key_id` is an opaque 16-byte discriminator stable for that
device/key, distinct across keys. Never expose a key, recovery URL or
binding digest. Keep the 32-byte policy binding and authenticated backend
identities on the server. Never infer identity from array order, device
name, IP alone or a supplied actor. Optional network labels are
[frontend context only](../decisions/0041-source-scoped-decisions.md#what-the-operator-sees).

- **Pending:** at most eight distinct `(source,key_id)` pairs. Both
  original `requested_at` and nullable `expires_at` are mandatory.
  Null means no absolute cap. A fixed cap is strictly after creation
  and `last_activity_at`. Only matching eligible traffic updates activity.
  At the earlier of inactivity (default 120 seconds) or the fixed cap,
  expire **before** refresh or action, including at equality. A second
  source cannot prolong the first. With multiple candidates require
  explicit selection, never an old single-candidate shortcut.
- **Approved:** at most one, mutually exclusive with pending. Include
  `grant_expires_at` (strictly after `decided_at`, at most 120 seconds
  later) and `suspended`. Only matching retries may spend it. Debit
  before forwarding, never refund. Partial consumption leaves the same
  ID and deadline, advances versions and reduces remaining permits.
- **Denied:** at most 64 distinct IPs. Each blocks **all keys** at
  that IP indefinitely; no coexisting positive target there. Include
  `recent` for eligible matching demand, no expiry. Other IPs can remain
  pending, approved or denied. Clear only the selected prohibition.
  Inherited restrictions cannot be lifted remotely.
- Both decided states include `decided_at`, `origin`, `spent_permits`
  and `remaining_permits`. Their sum is the original volume budget;
  for live grants it equals current `volumes`. On a denial, remaining
  means unspent, **not usable**. A later policy change cannot replenish
  it. Origin is `"local"` or `{"backend_id":"…","actor":{"id":"…"}}`.
  The server sets backend identity; actor is a bounded audit assertion.
- `terminal` is null or the latest visible read-only summary, retained
  at most 24 hours. `consumed`, `expired`, `cancelled` and `cleared`
  carry the retired target reference, `ended_at`, spent count and
  origin (null if none). It cannot address a live target, supply
  actions or prove that a disk unlocked. Keep at least one target or
  a summary; otherwise withdraw.

Advance the device version on changed membership, decisions, debits and
changed actionable demand. Advance the affected target version on
decisions and debits. Stable IDs never retarget. Routine activity,
presentation and delivery progress alone do not invalidate versions.
An equal-version snapshot may refresh display or recipient permissions;
replace controls accordingly. On inconsistent state, discard actions and
reconnect. Compact unescaped ASCII fits the frame budget even for the
[capacity fixture](../../testdata/protocol/v1/approval-max.json); never
truncate a review to make it fit.

## Notification delivery

`notice` is null exactly when no pending target exists. While any pending
candidate survives, retain the same notice ID and progress per immutable
recipient and device. An ID is a replacement tag, never an action token.

| `delivery` | Client behavior |
|---|---|
| `reconcile` | Restore silently during initial sync, never new group demand |
| `update` | Replace controls or retire an obsolete notification silently |
| `notify` | Submit one actionable notification using the stable tag |

Use durable attempts 0–3 and `acknowledged` per recipient. Only `notify`
authorizes an alert. Reserve each attempt before writing, including
ambiguous sends. Send the first eligible alert after sync; retry only
unacknowledged delivery, at least ten seconds apart. No reminders. Preserve
attempts across source churn, restart and reconnect. If alerts are
suppressed or exhausted keep the review accessible. Do not lose an
undelivered first notification merely because reconciliation occurred.

After submission, send `approval.dispatched` with `session_id`,
`device_id` and `notice_id`. Require actual notification presentation on
this session and current scope; acknowledgement is idempotent and only
stops that responder's attempts. Ignore unknown, retired, stale and late
acknowledgements without disclosing state. They cannot grant, roll back
or delay a decision. A presented decision may precede acknowledgement.

## Conditional actions

Display only `actions` on the selected target. The server computes this
set per recipient and rechecks every condition under serialization.
An empty list is read-only. No action may disable a device, edit a
policy, clear all denials or authorize a group.

| Target | Possible actions | Effect |
|---|---|---|
| Pending | `approve`, `deny` | Approve only that pair and cancel competitors, or deny that IP and retire its pending keys |
| Approved | `deny` | Revoke only unspent permits and persist the IP denial |
| Denied | `clear`, `approve` | Clear without granting, or replace with a grant for remaining budget after recent matching demand and explicit review |

For reversals require the same continuous responder assignment since
the last decision. Only the original immutable responder may reverse
its own decision without `allow_override`; local or other origins also
require override. A new assignment cannot inherit reversal rights.
Denied approval needs the original eligible scope, no active grant and
fresh demand after inactivity, disconnect or restart. No action reverses
a terminal result. See [ADR-0044](../decisions/0044-backend-permissions.md).

```json
{"type":"approval.decision","session_id":"AAAAAAAAAAAAAAAAAAAAAQ","decision_id":"AAAAAAAAAAAAAAAAAAAAHg","device_id":"AAAAAAAAAAAAAAAAAAAABA","review_version":1,"target_id":"AAAAAAAAAAAAAAAAAAAABg","target_version":1,"decision":"approve","actor":{"id":"operator-1"}}
```

Require actual presentation of that device, review and target on the
current session. An authenticated operator action creates a fresh random
`decision_id`. Bind the exact displayed versions; never send an address,
CLI selector or claimed backend. `actor.id` is an opaque backend-local
identifier, 1–128 ASCII characters matching `[A-Za-z0-9][A-Za-z0-9_.:@-]*`.
Never treat it as authority. A backend must retire local action tokens on
version or session change. No offline queue or automatic resubmission.

Serialize with expiry, assignment changes, local decisions and debit.
First valid commit per version wins, including against an override.
Send `approval.result` with only the same `decision_id` and `status`
besides `type`. Correlate within this session. Keep one unresolved
submission per device. A second outstanding submission for that device
or reuse of an outstanding ID is `unexpected_message`. An uncorrelated
result is `invalid_message`. Stop waiting after 30 seconds and reconcile by
reconnecting. A timeout or disconnect is not proof of failure.

| Status | Meaning |
|---|---|
| `accepted` | Durable decision committed; await updated review before further action |
| `unavailable` | Unknown, withdrawn, unpresented device or insufficient current authority |
| `stale` | Old session action, duplicate or superseded displayed reference |
| `expired` | Presented eligible target expired at commit |
| `capacity` | Cannot persist another denial; inspect current permits and consider local disablement |
| `invalid_bound` | Unsupported or unsafe bounded approval; no uncapped retry |

Never distinguish missing from unauthorized devices. Check visibility
first. Return current state separately if still authorized; do not
include hidden details in a result. A new version may race a result.
Stop obsolete retries and publish committed updates independently to
all eligible responders, without waiting for acknowledgements or quorum.
On uncertain commit fail closed and reconcile; never report success early.

Transport loss invalidates session actions, not committed grants. A matching
retry can consume a grant after local revalidation even before reconnect.
Keep the original issuer, credential, deadline and remaining budget.
`suspended` describes a hold on use, never mere issuer disconnection.
The revision 4 `other-offline` transcript tests client handling of a
suspended snapshot, not a required server transition on transport loss.
Suspension by an administrator, revocation,
credential replacement or responder removal invalidates the affected
authority. Preserve denials and local decisions. Observation withdrawal
alone does not remove response rights.

## Bounded approval

Optional `grant_not_after` is an absolute UTC ceiling, only on `approve`
for a pending one-volume target with `bounded-grant` negotiated. No group
identifiers. Require a verified relative clock error bound. At commit
use the lesser of policy TTL and remaining UTC time less that error.
Reject uncertainty or a nonpositive interval. Track the elapsed budget
monotonically and recheck absolute time before forwarding. Delay and
forward clock jumps can only shorten it; rollback cannot replenish it.
Never silently drop the cap, transfer it to a new request or retry a
rejected decision. A separate ordinary decision needs fresh consent.
