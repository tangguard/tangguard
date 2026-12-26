# ADR-0045: Separate inventory, operational history and approval actions

Accepted design · 2026-12-22 · [RFC-013](https://github.com/tangguard/tangguard/issues/153)
· [Implementation scope](https://github.com/tangguard/tangguard/issues/155)

## Context

Home Assistant can be offline while Clevis recovers its host. The integration
needs to learn about that recovery after reconnecting, even if it has never
received a live event. A large installation also needs to reconcile device
changes without resending the complete fleet on every connection.

## Decision

Keep four responsibilities separate:

| Responsibility | Authority and lifetime | Synchronization |
|---|---|---|
| Administrative audit | Permanent local record of administrative changes | Existing contiguous administrative revisions; no remote feed |
| Device inventory | Current observable registrations | Validate one inventory ETag or replace the snapshot, then send live changes |
| Approval actions | Current eligible interactions | Present afresh on each ready session; check target and version |
| Operational history | Bounded facts about requests and recovery | Global event IDs and consumer-owned per-device checkpoints |

Keep `administrative_events` intact. Its primary key is the administrative
revision. [Startup](../../internal/storage/schema.go) checks the count and
maximum against the instance revision. [Purge recovery](../../internal/storage/purge.go)
relies on retained records. Adding a separate nullable revision to a unified
log would require rebuilding those relationships, distinguishing deletable
rows in every integrity check and separating private comments from remote
queries. Advancing the revision on every recovery would also invalidate
unrelated administrative work. Neither cost buys a shared replay requirement.

Instead, use `operational_events` in the same SQLite database with its own
sequence. Record outcomes for **all** devices, even without any backend.
Limit logical event bytes to `history.max_size` (default `10MiB`), with no
age or count limit. A busy device can displace an infrequent device's
history. Keep the existing interaction summaries and authoritative decisions
independent of retention. Historical facts cannot recreate authority.

### Current access governs replay

This supersedes the continuous observation requirement in
[ADR-0044](0044-backend-permissions.md). `observe: true` grants a minimal
current inventory and **all retained operational history for that device**,
including events before assignment and during gaps in access. Changing YAML
can therefore expose old recovery times and addresses. Check effective
permission at delivery, including queued results. Revocation stops access;
it cannot retract copies. A purged registration has no current observer.
Reusing a name never transfers history to a different device ID.

Keep identity pinning and continuous responder assignment for decision
reversals. Neither `respond` nor `allow_override` grants observation.
Conversely, an observer gets no actionable requests or administrative log.

### Synchronization

Use the [observer protocol](../protocol/observation.md). Compare one
`inventory_etag` in `hello` and `welcome` for the backend's entire visible
inventory. Expect configuration changes to be rare. Unchanged reconnects
exchange no device lists; even one offline change costs a full replacement,
one device per frame followed by `devices.synced`. This avoids per-device
comparison and client batching. Live changes remain incremental and
invalidate the cached tag for the next connection. No lifecycle event IDs.

Keep one installation-wide event sequence. Consumers subscribe and
unsubscribe independently by immutable device ID in bounded batches.
Guarantee ordering within each device. A newly visible device can import
retained history with `0` without rewinding any other subscription.
`null` starts live at subscription. Home Assistant defaults to **new
events only**, saving `welcome.current_event_id` or the `device.added`
position for each new device so setup cannot miss a recovery. Resume
each device independently on reconnect. Track eviction per device,
not per consumer. No history synchronization message or durable
server-side consumer cursor.

## Consequences

An observer can rebuild retained history but cannot reconstruct the entire
device lifecycle from it. Inventory remains authoritative even if every
event has expired. Global event numbers can reveal aggregate activity;
never infer a missing authorized event solely from a jump in IDs.
The [storage contract](../specifications/storage.md#operational-history-m4-design)
defines failure boundaries. Replay covers recorded facts, not every possible
exchange during a crash. A Tang response is not proof of receipt, a distinct
volume unlock or a completed boot.
