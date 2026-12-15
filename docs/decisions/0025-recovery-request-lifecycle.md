# ADR-0025: Return immediately and authorize a later retry

Accepted · 2026-12-15 · [RFC-006](../research/RFC-006.md)

## Context

The tested systemd password agents keep retrying while a request is outstanding. One-shot decrypt commands do not. Holding a request would tie up a connection per waiter and rely on client and proxy timeouts outside our control.

## Decision

Return 403 immediately while pending. Notify once per pending interaction and consume a permit only on a subsequent eligible POST. Do not retain recovery bodies or turn a retry into a new notification. A permit binds to the registered device, observed source and exchange key, not to the original TCP connection.

For the four tested stacks, start with these defaults:

- Five minutes absolute pending lifetime, **30 seconds inactivity**. Matching retries update activity only. The cutoff leaves substantial margin over observed retry gaps. Recheck current policy, activity and expiry before accepting a decision.
- One forward within 30 seconds of approval. Debit before forwarding, even if the response is lost. No refund; additional volumes may need separate registrations or explicitly bounded extra permits.
- Five minutes of suppression after explicit denial and a five-minute repeat interval from dispatch acknowledgement. Retry ambiguous notification delivery after ten seconds under the original ID and deadline. Never restart suppression on each POST. Do not treat inactivity as an explicit denial.

## Consequences

Allow for continuous retries, including bursts faster than software emulation. Apply resource limits independently of notification frequency. If a response is lost, the remaining repeat window can delay a fresh prompt; manual unlock must remain available. Verify delivery, cooldown boundaries, multi-volume behavior and platform-specific boot deadlines during commissioning. These are starting values, not inferred client deadlines.
