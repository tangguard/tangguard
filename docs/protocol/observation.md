# Inventory and operational event delivery

[ADR-0045](../decisions/0045-observer-history.md) · M4 design for
[TG-008](https://github.com/tangguard/tangguard/issues/16). Examples use
placeholder identifiers. Not implemented in the standalone releases.

## Inventory before readiness

Use the existing authenticated [backend connection](README.md). For an
observer, exchange these frames in order; an empty client cache skips
`devices.known`. A responder without observation goes directly from
`welcome` to `ready` and has no access to the stream or fleet position.

```json
{"type":"hello","version":1,"capabilities":["approval","observe"]}
{"type":"welcome","version":1,"backend_id":"home","session_id":"session-2","installation_id":"server-a","stream_id":"stream-a","current_event_id":1052,"discarded_through":0}
{"type":"devices.known","devices":{"laptop-id":"old-tag","retired-id":"other-tag"}}
{"type":"devices.known.complete"}
{"type":"device.removed","device_id":"retired-id"}
{"type":"device.updated","etag":"new-tag","device":{"id":"laptop-id","name":"laptop","enabled":true,"volumes":2,"approval":"required","permissions":{"observe":true,"respond":true,"allow_override":false}}}
{"type":"device.added","etag":"host-tag","device":{"id":"host-id","name":"ha-server","enabled":true,"volumes":1,"approval":"none","permissions":{"observe":true,"respond":false,"allow_override":false}}}
{"type":"devices.synced"}
{"type":"ready"}
{"type":"subscribe","after":1052}
```

1. Bind cached state to installation and authenticated backend identity.
   Never send another installation's IDs. Discard missing, corrupt or
   mismatched caches. A cache entry includes the complete representation
   and its server-issued `etag`, never just the tag. Treat it as unverified
   until synchronization completes.
2. Keep `hello` small. Send zero or more bounded `devices.known` maps,
   then exactly one completion marker. Enforce frame, total byte, time
   and entry limits (at most 1,024 IDs across batches). Reject duplicate
   IDs even across frames, invalid shapes, excess or out-of-order input.
   The protocol freeze must size bounds for a maximum valid inventory.
3. The server independently selects devices with current `observe` rights,
   including disabled but still assigned registrations. Compute an opaque
   deterministic fingerprint over a versioned, canonical encoding of the
   visible fields shown above. Include effective permissions, never secrets,
   hidden properties or volatile timestamps. Tags are comparison hints,
   not credentials, grants or decision versions.
4. Send nothing for matches. Send full current objects individually for
   missing or changed entries. For each supplied ID outside the visible
   set return the same ID-only withdrawal whether unknown, purged or no
   longer authorized. No counts or reasons identifying hidden devices.
5. Serialize the comparison with a consistent inventory snapshot and
   capture concurrent changes. Recheck access at send. Drain changes
   through a defined boundary before `devices.synced`, then continue
   on the same ordered channel, including while awaiting `ready`. Never
   hold a state lock during network I/O. On overflow or interrupted sync,
   discard the partial view and resynchronize rather than omit a change.
6. Client applies updates idempotently and commits its reconciled cache
   at `devices.synced`. Initialize entities and handlers before `ready`.
   Treat changes to policy visibility as additions or withdrawals and
   renames as replacements by immutable ID. A withdrawal removes the
   entity, not the underlying registration. A disabled device remains
   visible with `enabled: false`. On loss of the last observer permission,
   clear the observer view and stop the subscription. A reconnect without
   observation must also clear any stale view. If the first observer
   role is granted on a responder-only session, renegotiate through a
   fresh handshake before starting inventory or event delivery.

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
