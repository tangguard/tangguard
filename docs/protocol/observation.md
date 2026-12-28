# Inventory and operational event delivery

[ADR-0045](../decisions/0045-observer-history.md) · v1 contract for
[TG-008](https://github.com/tangguard/tangguard/issues/16). See the
[schemas](../../schemas/protocol/v1) and [executable examples](../../testdata/protocol/v1/observation.json).
Not implemented in the standalone releases.

Require selected `observe` and current observation rights. Recheck
scope before each write. Current rights include retained events from
before assignment, not historical device names. `respond` alone confers
none of this access. [Approval reviews](approvals.md), credential
maintenance and observation proceed independently on the same connection.

| Frame | Sender | Allowed phase |
|---|---|---|
| `device`, `devices.synced` | Server | Replacement inventory only |
| `device.added`, `device.updated`, `device.removed` | Server | Awaiting `ready` or active |
| `device.maintenance` | Server | Active |
| `events.subscribe`, `events.unsubscribe` | Client | Active |
| `events.result`, `event`, `event.gap` | Server | Active |

## Inventory before readiness

Use the authenticated [backend connection](README.md). An observer may
send one opaque `inventory_etag` in `hello` only if it has the complete
corresponding cache for this installation and backend. Omit it on first
use or if the cache is suspect. The server returns its current tag in
`welcome`. A missing or different client tag triggers full replacement:

```json
{"type":"hello","version":1,"capabilities":["observe"]}
{"type":"welcome","version":1,"installation_id":"550e8400-e29b-41d4-a716-446655440000","backend_id":"AAAAAAAAAAAAAAAAAAAAAA","session_id":"AAAAAAAAAAAAAAAAAAAAAQ","capabilities":["observe"],"stream_id":"550e8400-e29b-41d4-a716-446655440001","current_event_id":1052,"inventory_etag":"eoGAMfMIk9D1ASvnhv1barCtF1R4RMfV8gNJllbMUu8"}
{"type":"device","device":{"id":"AAAAAAAAAAAAAAAAAAAABA","name":"laptop","enabled":true,"volumes":1,"approval":"required","permissions":{"observe":true,"respond":true,"allow_override":false}}}
{"type":"device","device":{"id":"AAAAAAAAAAAAAAAAAAAAAw","name":"ha-server","enabled":true,"volumes":1,"approval":"none","permissions":{"observe":true,"respond":false,"allow_override":false}}}
{"type":"devices.synced"}
{"type":"ready"}
{"type":"events.subscribe","devices":{"AAAAAAAAAAAAAAAAAAAAAw":1052}}
```

On an exact match, skip both `device` and `devices.synced`. Initialize
from the verified cache. Resume each device from its own saved position:

```json
{"type":"hello","version":1,"capabilities":["observe"],"inventory_etag":"eoGAMfMIk9D1ASvnhv1barCtF1R4RMfV8gNJllbMUu8"}
{"type":"welcome","version":1,"installation_id":"550e8400-e29b-41d4-a716-446655440000","backend_id":"AAAAAAAAAAAAAAAAAAAAAA","session_id":"AAAAAAAAAAAAAAAAAAAACQ","capabilities":["observe"],"stream_id":"550e8400-e29b-41d4-a716-446655440001","current_event_id":1055,"inventory_etag":"eoGAMfMIk9D1ASvnhv1barCtF1R4RMfV8gNJllbMUu8"}
{"type":"ready"}
{"type":"events.subscribe","devices":{"AAAAAAAAAAAAAAAAAAAAAw":1052}}
{"type":"events.result","operation":"subscribe","devices":{"AAAAAAAAAAAAAAAAAAAAAw":"subscribed"},"current_event_id":1055}
{"type":"event","device_id":"AAAAAAAAAAAAAAAAAAAAAw","event_id":1053,"occurred_at":"2030-01-02T00:00:03Z","source":"2001:db8::1","event":"recovery.succeeded","replayed":true,"mode":"none"}
```

The server independently selects registrations with current `observe`
rights, including disabled devices. Compute one deterministic tag scoped
to the installation and backend over a versioned canonical encoding of
the complete visible objects above, sorted by immutable ID. Include
effective permissions. Exclude hidden data, requests, history, activity
times and session state. The tag is never authorization evidence.

Hash the ASCII JSON array `["tangguard.v1",installation_id,backend_id,devices]`
with SHA-256 and encode the digest as canonical unpadded Base64URL.
Use inner `device` objects sorted by ASCII ID string, not decoded bytes.
Sort object keys recursively by ASCII bytes. No whitespace, escapes,
BOM or newline; all strings are restricted to safe ASCII. Use lowercase
booleans and minimal decimal integers. Wire ordering itself is immaterial.
The example above gives a known answer for two devices. Include all three
effective policy flags even without negotiated `approval`. Require
`observe: true`, override only with response, response only on `required`.

[Tang key maintenance status](README.md#key-maintenance-status) uses the
same observation permission but arrives separately after readiness.
Advisory changes do not invalidate `inventory_etag`, advance the event
sequence or require history replay.

For replacement, stage a fresh inventory, one bounded `device` frame
per registration. Enforce time, byte and entry limits sized for 1,024
devices. Reject duplicate IDs and malformed or out-of-order frames.
Only at `devices.synced` verify the full tag and atomically replace the cache and tag, removing
entities absent from the snapshot. Discard interrupted snapshots. If a
matching cache proves unusable, reconnect without a tag. On either path
initialize entities and handlers before sending `ready`.

### Live inventory changes

Capture changes from the same snapshot boundary used for the welcome
tag. Deliver them in order after `devices.synced` (after `welcome` on
a match), even while awaiting `ready`. Recheck access at send. If loss
of access prevents completing the advertised snapshot, or the bounded
queue overflows, abort and resynchronize. Never hold a lock across I/O.

Use `device.added` and `device.updated` with a full `device` object,
and `device.removed` with only `device_id` for purge or lost visibility.
Apply by immutable ID. Invalidate the stored tag before or atomically
with each live change. Keep the updated view for this session and omit
the tag on the next connection. Inventory replacement and renames do
not reset saved device cursors. Include the committed `current_event_id`
at the visibility change in `device.added`, outside the cached object:

```json
{"type":"device.added","device":{"id":"AAAAAAAAAAAAAAAAAAAABQ","name":"nas","enabled":true,"volumes":1,"approval":"none","permissions":{"observe":true,"respond":false,"allow_override":false}},"current_event_id":1053}
```

Without observation rights, omit the welcome tag and stream metadata,
clear any cached view and proceed directly to `ready`. On loss of the
last observer permission, clear the view and stop all subscriptions.
On gaining the first observer role, require a fresh handshake.
Add requires an absent ID, update and removal a visible ID. Bound each
full inventory frame to 1,024 bytes including its envelope. An addition's
position cannot precede the welcome boundary.

## Maintenance updates

Send a complete `device.maintenance` for each visible registration within
30 seconds of readiness or active addition, even on a cache hit, then on
change including [clock boundaries](../security-defaults.md). Treat a
missing initial status at the deadline as `timeout`. Discard queued
status on removal. Mark disconnected status unavailable.

```json
{"type":"device.maintenance","device_id":"AAAAAAAAAAAAAAAAAAAAAw","key_maintenance":{"signing":{"state":"upcoming","due_at":"2030-01-03T00:00:00Z"},"exchange":{"state":"upcoming","due_at":"2030-01-03T00:00:00Z"},"retained_exchange_count":1,"review_due_count":0,"earliest_review_at":"2030-01-03T00:00:00Z"}}
```

`current`, `upcoming` and `due` require a UTC due date. `unknown` and
`disabled` require null. Counts are 0 through 2^63−1. Due count cannot
exceed retained count; null means review disabled or indeterminate.
Earliest outstanding review is null if absent, disabled or unknown.
With retained keys and a known due count require a date. With no retained
keys require no date. Never derive retirement authority from these data.

## Per-device event subscriptions

`current_event_id` is the highest committed operational ID at the welcome
snapshot, zero on a new stream. It is not the latest event authorized
for this caller. Only a consumer with observation access receives it.
After `ready`, send one or more bounded `events.subscribe` maps keyed
by immutable device ID. Omitted devices are unaffected. For example,
resume the host, import the laptop and start the NAS live.
Then stop just the host subscription:

```json
{"type":"events.subscribe","devices":{"AAAAAAAAAAAAAAAAAAAAAw":1052,"AAAAAAAAAAAAAAAAAAAABA":0,"AAAAAAAAAAAAAAAAAAAABQ":null}}
{"type":"events.result","operation":"subscribe","devices":{"AAAAAAAAAAAAAAAAAAAAAw":"subscribed","AAAAAAAAAAAAAAAAAAAABA":"subscribed","AAAAAAAAAAAAAAAAAAAABQ":"subscribed"},"current_event_id":1055}
{"type":"events.unsubscribe","devices":["AAAAAAAAAAAAAAAAAAAAAw"]}
{"type":"events.result","operation":"unsubscribe","devices":{"AAAAAAAAAAAAAAAAAAAAAw":"unsubscribed"}}
```

| Consumer intent | Map value |
|---|---|
| Live only, no supplied event number | `null`: start strictly after the committed position at subscription |
| All retained history, then live | `0` |
| Resume or start from a known boundary | Positive global event ID, exclusive; need not belong to this device |

Use the same map for a single device. Require 1–128 distinct IDs per
batch and one outstanding control batch per session across both operations.
Apply [frame limits](transport.md#resource-bounds) and bound
total active subscriptions (at most one per visible device, up to 1,024).
Reject malformed batches and duplicate IDs before applying them. Check
each entry independently; give unknown and unauthorized IDs the same
unavailable result. Reject an already subscribed entry without rewinding
it. To change position, unsubscribe first. On unsubscribe or scope loss,
cancel that device's replay and live delivery and drop queued results.
Never transfer subscriptions across sessions or automatically resume
them on reauthorization. These controls do not affect approval delivery.

Return one `events.result` within 30 seconds or close with `timeout`.
Echo the operation without `events.` and exactly the requested IDs as
keys. Serialize the result with inventory changes. If removal races a
pending operation, return `unavailable` for that entry even if later
re-added. Resolve visibility before disclosing subscription state:

| Operation | Status | Effect |
|---|---|---|
| Either | `unavailable` | Unknown, unauthorized or absent subscription on unsubscribe |
| Subscribe | `already_subscribed` | Keep original cursor and replay boundary |
| Subscribe | `cursor_ahead` | Supplied position exceeds committed high-water mark; require reset |
| Subscribe | `subscribed` | Start strictly after effective position |
| Unsubscribe | `unsubscribed` | Cancel replay and live delivery |

Include `current_event_id` exactly when at least one entry is `subscribed`.
It is the common committed replay boundary for those entries only, never
a checkpoint for other devices. Send the result before new events or
gaps. An already in-flight event may arrive before the unsubscribe
result; none may follow for that subscription. Unrelated delivery
continues while a batch is outstanding.

Store checkpoints by installation, backend, stream and immutable device
ID. Home Assistant defaults to new events only: for each new device save
and send `welcome.current_event_id` or the live `device.added` position
before initialization work, even if no event ever arrives. Unlike `null`,
this covers events committed during setup and provides a durable starting
point for reconnect. Never overwrite an existing checkpoint with a newer
welcome position. The first-setup default skips earlier notifications;
optional initial import populates history without firing old automations.
Normal reconnect catch-up can trigger automations. Use the consumer's
setup mode and the captured welcome position to distinguish these cases.
Persist the initial import boundary with its checkpoint across interrupted
imports. Suppress only events through that boundary, not later events
received during catch-up. Never treat `replayed` alone as a reason to
suppress a notification.

## Event projection

Require the seven common fields `type`, `device_id`, positive `event_id`,
UTC `occurred_at`, canonical observed IP `source`, `event` and boolean
`replayed`. Project only the following additional fields from
[recorded facts](../specifications/storage.md#facts-and-ordering):

| Event | Additional fields |
|---|---|
| `requests.created`, `requests.cancelled` | None |
| `requests.approved` | `origin`, remaining `permits` |
| `requests.denied`, `requests.cleared` | `origin` |
| `requests.expired` | Remaining `permits` for a grant only |
| `requests.revoked` | Remaining `permits`, `origin` only for a decision |
| `requests.consumed` | Total spent `permits` |
| `recovery.succeeded`, `recovery.failed` | `mode` at occurrence: `none` or `required` |

`origin` is `local` or `backend`, never an alias or actor. `permits`
is 1–255. A successful operation does not prove a disk unlocked.
Neither current policy nor current volume count rewrites old events.

```json
{"type":"event","device_id":"AAAAAAAAAAAAAAAAAAAABA","event_id":1001,"occurred_at":"2030-01-02T00:00:03Z","source":"192.0.2.9","event":"requests.approved","replayed":true,"origin":"backend","permits":1}
```

Capture a committed upper bound at subscription. For each device deliver
retained events
through that bound with `replayed: true`, then newer events with `false`.
Read each device in ascending global ID order using pages of at most
128 facts; pause before the session queue fills. There
is no cross-device delivery order. Continue from the same
sequence for live delivery. A wakeup is a hint, not a second source of
events. Check for eviction between pages. Never skip events committed
during catch-up or require a `recovery.synced` frame. Disconnect slow
consumers rather than block recovery. No server-side durable delivery
checkpoint or per-event acknowledgement.

Delivery is at least once within retained, authorized history on resume.
Deduplicate by installation, stream and event ID. Process in order and
advance only that device's cursor after handling each event. A crash
before saving can repeat it. External side effects are not exactly once. Recheck current
observation rights before sending each event. Newly granted visibility
does not rewind other cursors; subscribe with `0` for that device to rebuild.
Never apply historical fields to current inventory or convert a historical
request into a button, notification for consent or protocol acknowledgement.

### Gaps and restore

Compare each effective starting position and subsequent page position
with that device's `discarded_through` in the same read snapshot. If
strictly behind, signal a device-specific gap before continuing with the
retained suffix. Evictions elsewhere and filtered ID jumps are normal.
A saved zero and a full import look identical: report truncation for
both, but an intentional importer can treat it as informational. Report
further loss during replay even for an import. A gap on one subscription
does not interrupt the others.
If the server knows recording failed, signal `event.gap` with reason
`recording` without inventing a missing ID range. Never advance the
checkpoint beyond unprocessed events.

```json
{"type":"event.gap","device_id":"AAAAAAAAAAAAAAAAAAAAAw","reason":"retention","requested_after":1052,"discarded_through":1054}
{"type":"event.gap","device_id":"AAAAAAAAAAAAAAAAAAAAAw","reason":"recording"}
```

For retention require `requested_after` equal to the last delivered
position (initially the effective cursor) and `discarded_through`
strictly greater. Continue exclusively after that marker. Consumers may
checkpoint the marker after handling the gap and all prior events.
Recording gaps carry neither number and never advance positions. Report
only affected authorized subscriptions; do not broadcast private failures.

A cursor ahead of the committed position, an unexpected installation or
changed stream means the checkpoint cannot be trusted. Surface the reset,
discard incompatible state and require explicit reinitialization, not a
silent skip to “now”. A fenced restore must rotate the stream identity
even if the numeric sequence has already caught up. Never reuse approval
actions or infer consent across a restore.
