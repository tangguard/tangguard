# ADR-0047: Include Tang key maintenance status in observation

Accepted design · 2026-12-27 · [TG-008](https://github.com/tangguard/tangguard/issues/16)

Supersedes only the exclusion of read-only Tang key maintenance status
in [ADR-0044](0044-backend-permissions.md). Applies to the planned backend
protocol, not the published standalone alphas.

## Context

An operator monitoring a device needs to know when its keys are due for
rotation or review. The draft required `device.read`, but no policy role
grants that permission. Granting general device access would reveal more
than the advisory requires. A separate flag adds another permission to
configure and test; keeping the information CLI-only prevents a monitoring
backend from reporting it.

## Decision

`observe: true` includes the server-calculated [key maintenance status](../protocol/README.md#key-maintenance-status)
for that immutable registration, whether unattended or protected.
`respond` and `allow_override` alone grant none of it. No new YAML flag.

Expose only signing and exchange advisory states and due dates, retained
exchange count, review count and earliest review date. These can reveal
maintenance schedules. Never include key material, identifiers for
individual keys, binding URLs or administrative comments. No permission
to rotate, retire or delete keys, change policy or decide requests follows.

## Consequences

Treat advisories as current state, independent of event subscriptions,
approval delivery and inventory caching. Refresh on readiness and change,
including clock boundaries. Recheck observation rights before sending;
discard queued updates and withdraw status on scope loss. Clients must
not infer safe key retirement from age or invent a second schedule.

Renewal of the backend's own TLS credentials remains independent of
device permissions under [ADR-0046](0046-managed-backend-pki.md).
