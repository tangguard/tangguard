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
| Device inventory | Current observable registrations | Compare per-device fingerprints, then send live changes |
| Approval actions | Current eligible interactions | Present afresh on each ready session; check target and version |
| Operational history | Bounded facts about requests and recovery | Ordered event IDs and consumer-owned checkpoints |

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

Use the [observer protocol](../protocol/observation.md). Compare only
the current representation visible to the authenticated backend. An
opaque per-device fingerprint captures YAML and permission changes without
persisting another revision counter. Clients send bounded batches of IDs
and fingerprints; the server returns individual additions, replacements
and withdrawals followed by `devices.synced`. No lifecycle event IDs.
An empty cache requests a full inventory. Defer a whole-inventory fingerprint
until measurements justify an additional negotiation path.

`welcome.current_event_id` gives a new consumer a race-free starting
position. Home Assistant defaults to **new events only**, saving that
position before service begins. Resume from the last processed event on
reconnect. Explicit `after: 0` imports all available authorized history.
No separate history synchronization message or server-side consumer cursor.

## Consequences

An observer can rebuild retained history but cannot reconstruct the entire
device lifecycle from it. Inventory remains authoritative even if every
event has expired. Global event numbers can reveal aggregate activity;
never infer a missing authorized event solely from a jump in IDs.
The [storage contract](../specifications/storage.md#operational-history-m4-design)
defines failure boundaries. Replay covers recorded facts, not every possible
exchange during a crash. A Tang response is not proof of receipt, a distinct
volume unlock or a completed boot.
