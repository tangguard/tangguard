# Inventory and operational event delivery

[ADR-0045](../decisions/0045-observer-history.md) · M4 design for
[TG-008](https://github.com/tangguard/tangguard/issues/16). Examples use
placeholder identifiers. Not implemented in the standalone releases.

## Inventory before readiness

Use the authenticated [backend connection](README.md). An observer may
send one opaque `inventory_etag` in `hello` only if it has the complete
corresponding cache for this installation and backend. Omit it on first
use or if the cache is suspect. The server returns its current tag in
`welcome`. A missing or different client tag triggers full replacement:

```json
{"type":"hello","version":1,"capabilities":["approval","observe"]}
{"type":"welcome","version":1,"backend_id":"AAAAAAAAAAAAAAAAAAAAAA","session_id":"AAAAAAAAAAAAAAAAAAAAAg","installation_id":"550e8400-e29b-41d4-a716-446655440000","capabilities":["approval","observe"],"stream_id":"550e8400-e29b-41d4-a716-446655440001","current_event_id":1052,"inventory_etag":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
{"type":"device","device":{"id":"host-id","name":"ha-server","enabled":true,"volumes":1,"approval":"none","permissions":{"observe":true,"respond":false,"allow_override":false}}}
{"type":"device","device":{"id":"laptop-id","name":"laptop","enabled":true,"volumes":2,"approval":"required","permissions":{"observe":true,"respond":true,"allow_override":false}}}
{"type":"devices.synced"}
{"type":"ready"}
{"type":"events.subscribe","devices":{"host-id":1052,"laptop-id":1052}}
```

On an exact match, skip both `device` and `devices.synced`. Initialize
from the verified cache. Resume each device from its own saved position:

```json
{"type":"hello","version":1,"capabilities":["approval","observe"],"inventory_etag":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
{"type":"welcome","version":1,"backend_id":"AAAAAAAAAAAAAAAAAAAAAA","session_id":"AAAAAAAAAAAAAAAAAAAAAw","installation_id":"550e8400-e29b-41d4-a716-446655440000","capabilities":["approval","observe"],"stream_id":"550e8400-e29b-41d4-a716-446655440001","current_event_id":1087,"inventory_etag":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
{"type":"ready"}
{"type":"events.subscribe","devices":{"host-id":1052,"laptop-id":1075}}
```

The server independently selects registrations with current `observe`
rights, including disabled devices. Compute one deterministic tag scoped
to the installation and backend over a versioned canonical encoding of
the complete visible objects above, sorted by immutable ID. Include
effective permissions. Exclude hidden data, requests, history, activity
times and session state. The tag is never authorization evidence.

[Tang key maintenance status](README.md#key-maintenance-status) uses the
same observation permission but arrives separately after readiness.
Advisory changes do not invalidate `inventory_etag`, advance the event
sequence or require history replay.

For replacement, stage a fresh inventory, one bounded `device` frame
per registration. Enforce time, byte and entry limits sized for 1,024
devices. Reject duplicate IDs and malformed or out-of-order frames.
Only at `devices.synced` atomically replace the cache and tag, removing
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
{"type":"device.added","current_event_id":1088,"device":{"id":"workstation-id","name":"workstation","enabled":true,"volumes":1,"approval":"none","permissions":{"observe":true,"respond":false,"allow_override":false}}}
```

Without observation rights, omit the welcome tag and stream metadata,
clear any cached view and proceed directly to `ready`. On loss of the
last observer permission, clear the view and stop all subscriptions.
On gaining the first observer role, require a fresh handshake.

## Per-device event subscriptions

`current_event_id` is the highest committed operational ID at the welcome
snapshot, zero on a new stream. It is not the latest event authorized
for this caller. Only a consumer with observation access receives it.
After `ready`, send one or more bounded `events.subscribe` maps keyed
by immutable device ID. Omitted devices are unaffected. For example,
resume the host, import the laptop and start the workstation live.
The second frame shows how to stop just the laptop subscription later:

```json
{"type":"events.subscribe","devices":{"host-id":1052,"laptop-id":0,"workstation-id":null}}
{"type":"events.unsubscribe","devices":["laptop-id"]}
```

| Consumer intent | Map value |
|---|---|
| Live only, no supplied event number | `null`: start strictly after the committed position at subscription |
| All retained history, then live | `0` |
| Resume or start from a known boundary | Positive global event ID, exclusive; need not belong to this device |

Use the same map for a single device. Bound frame size, batch size and
total active subscriptions (at most one per visible device, up to 1,024).
Reject malformed batches and duplicate IDs before applying them. Check
each entry independently; give unknown and unauthorized IDs the same
unavailable result. Reject an already subscribed entry without rewinding
it. To change position, unsubscribe first. On unsubscribe or scope loss,
cancel that device's replay and live delivery and drop queued results.
Never transfer subscriptions across sessions or automatically resume
them on reauthorization. These controls do not affect approval delivery.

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

```json
{"type":"event","event_id":1053,"occurred_at":"2026-12-22T08:15:32Z","event":"requests.approved","device_id":"laptop-id","source":"192.0.2.15","origin":"local","permits":2,"replayed":true}
{"type":"event","event_id":1054,"occurred_at":"2026-12-22T08:15:34Z","event":"recovery.succeeded","device_id":"laptop-id","source":"192.0.2.15","mode":"required","replayed":false}
```

Capture a committed upper bound at subscription. For each device deliver
retained events
through that bound with `replayed: true`, then newer events with `false`.
Read each device in ascending global ID order using bounded pages. There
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
{"type":"event.gap","device_id":"host-id","reason":"retention","requested_after":1052,"discarded_through":2400}
```

A cursor ahead of the committed position, an unexpected installation or
changed stream means the checkpoint cannot be trusted. Surface the reset,
discard incompatible state and require explicit reinitialization, not a
silent skip to “now”. A fenced restore must rotate the stream identity
even if the numeric sequence has already caught up. Never reuse approval
actions or infer consent across a restore.
