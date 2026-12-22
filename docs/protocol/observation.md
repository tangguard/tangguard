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
{"type":"welcome","version":1,"backend_id":"home","session_id":"session-2","installation_id":"server-a","stream_id":"stream-a","current_event_id":1052,"discarded_through":0,"inventory_etag":"fleet-a"}
{"type":"device","device":{"id":"host-id","name":"ha-server","enabled":true,"volumes":1,"approval":"none","permissions":{"observe":true,"respond":false,"allow_override":false}}}
{"type":"device","device":{"id":"laptop-id","name":"laptop","enabled":true,"volumes":2,"approval":"required","permissions":{"observe":true,"respond":true,"allow_override":false}}}
{"type":"devices.synced"}
{"type":"ready"}
{"type":"subscribe","after":1052}
```

On an exact match, skip both `device` and `devices.synced`. Initialize
from the verified cache. The saved event cursor remains independent:

```json
{"type":"hello","version":1,"capabilities":["approval","observe"],"inventory_etag":"fleet-a"}
{"type":"welcome","version":1,"backend_id":"home","session_id":"session-3","installation_id":"server-a","stream_id":"stream-a","current_event_id":1087,"discarded_through":0,"inventory_etag":"fleet-a"}
{"type":"ready"}
{"type":"subscribe","after":1052}
```

The server independently selects registrations with current `observe`
rights, including disabled devices. Compute one deterministic tag scoped
to the installation and backend over a versioned canonical encoding of
the complete visible objects above, sorted by immutable ID. Include
effective permissions. Exclude hidden data, requests, history, activity
times and session state. The tag is never authorization evidence.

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
the tag on the next connection. Never reset the event cursor for a
device change.

Without observation rights, omit the welcome tag and stream metadata,
clear any cached view and proceed directly to `ready`. On loss of the
last observer permission, clear the view and stop the subscription.
On gaining the first observer role, require a fresh handshake.

## Event subscription

`current_event_id` is the highest committed operational ID at the welcome
snapshot, zero on a new stream. It is not the latest event authorized
for this caller. Only a consumer with observation access receives it.
Use nonnegative integer cursors, exclusive of the supplied ID:

| Consumer intent | `subscribe.after` |
|---|---|
| New events only | Save and send `welcome.current_event_id` on first setup |
| All retained, currently authorized events | `0` |
| Resume | Last durably processed ID for this installation, backend and stream |

Require an explicit cursor. Home Assistant saves its initial position
even if no event ever arrives. Never overwrite an existing checkpoint
with a newer welcome position. Events committed during inventory sync
must remain eligible. The first-setup default skips earlier notifications;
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

Capture a committed upper bound at subscription. Deliver retained events
through that bound with `replayed: true`, then newer events with `false`.
Read in ascending ID order using bounded pages, continuing from the same
sequence for live delivery. A wakeup is a hint, not a second source of
events. Check for eviction between pages. Never skip events committed
during catch-up or require a `recovery.synced` frame. Disconnect slow
consumers rather than block recovery. No server-side durable delivery
checkpoint or per-event acknowledgement.

Delivery is at least once within retained, authorized history on resume.
Deduplicate by installation, stream and event ID. Process in order and
save progress only after handling each event; a crash before saving can
repeat it. External side effects are not exactly once. Recheck current
observation rights before sending each event. Newly granted visibility
does not rewind the cursor; request `after: 0` explicitly to rebuild.
Never apply historical fields to current inventory or convert a historical
request into a button, notification for consent or protocol acknowledgement.

### Gaps and restore

If a nonzero cursor precedes the highest evicted ID, report a possible
retention gap, then continue with the retained suffix. This is a global
boundary, not evidence that this observer missed a particular device.
`after: 0` requests only what remains. A saved zero from an initially
empty stream and an explicit full import look identical on the wire.
Include the current `discarded_through` in the observer welcome so a
returning consumer can detect truncation even with a saved zero. Report
additional eviction past the requested position during inventory sync
or replay, including for zero. Filtered ID jumps are normal.
If the server knows recording failed, signal `event.gap` with reason
`recording` without inventing a missing ID range. Never advance the
checkpoint beyond unprocessed events.

```json
{"type":"event.gap","reason":"retention","requested_after":1052,"discarded_through":2400}
```

A cursor ahead of the committed position, an unexpected installation or
changed stream means the checkpoint cannot be trusted. Surface the reset,
discard incompatible state and require explicit reinitialization, not a
silent skip to “now”. A fenced restore must rotate the stream identity
even if the numeric sequence has already caught up. Never reuse approval
actions or infer consent across a restore.
