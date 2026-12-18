# ADR-0025: Return immediately and authorize a later retry

Accepted · 2026-12-15 · [RFC-006](../research/RFC-006.md)

**Timing defaults superseded by [ADR-0031](0031-protected-retry-window.md).** The original 30-second settings below are historical.
The timed denial and local-only reset below are superseded by [ADR-0040](0040-reversible-decisions.md).

## Context

The tested systemd password agents keep retrying while a request is outstanding. One-shot decrypt commands do not. Holding a request would tie up a connection per waiter and rely on client and proxy timeouts outside our control.

## Decision

Return 403 immediately while pending. Notify once per pending interaction and consume a permit only on a subsequent eligible POST. Do not retain recovery bodies or turn a retry into a new notification. A permit binds to the registered device, observed source and exchange key, not to the original TCP connection.

For the four tested stacks, start with these defaults:

- Expire after **30 seconds of inactivity**. No absolute lifetime by default; allow a per-device cap from creation. Only eligible retries matching device, canonical source and exchange key refresh activity. Check expiry before refreshing or accepting a decision.
- One forward within 30 seconds of approval. Debit before forwarding, even if the response is lost. No refund; additional volumes may need separate registrations or explicitly bounded extra permits.
- No periodic reminders. Bound failed or ambiguous dispatch retries independently of request lifetime, using the same ID and tag with ten seconds between attempts. Dismissal is not a decision.
- Explicit denial suppresses new requests for that device for 12 hours by default. Persist the deadline across restart. Only a local administrator can clear it early; this never grants recovery.

## Consequences

Continued activity indicates demand, not continuity of physical identity. An eligible caller can occupy the device's only pending slot. Show the original request time and source. Rate-limit new interactions across inactivity gaps and reconnects. A lost response can require fresh approval; keep manual unlock available. See [authorization](../specifications/authorization.md) and [storage and CLI](../specifications/operations.md). The inactivity margin reflects observed retries; the denial duration is an operator policy, not a measured boot deadline.
