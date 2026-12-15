# ADR-0024: Prefer explicit rootless pasta and verify source preservation

Accepted · 2026-12-15 · Refines [ADR-0023](0023-standalone-transport.md)

## Context

Source rules and short-lived grants depend on the address visible inside the serving process. A port forwarder that replaces all peers with one address can silently collapse unrelated callers. [RFC-011](../research/RFC-011.md) compared three Podman modes and a shared-NAT control.

## Decision

Use explicit rootless `Network=pasta` with port publication as the reference standalone topology. It preserved both address families without requiring a rootful engine or sharing the host network namespace. A rootful deployment may use a named dual-stack bridge. Reserve host networking for operators who accept the reduced isolation.

Apply [commissioning checks](../deployment/podman-networking.md) before relying on source restrictions and after changes to networking. If addresses collapse, change the topology. Never grant a shared gateway the rights of an individual client or enable forwarded headers as an automatic workaround.

## Consequences

Report application readiness rather than relying on an open forwarding port. Normalize socket addresses before policy matching. Proxy trust remains explicit and restricted to a private origin. Shared NAT still requires device-specific keys and does not provide physical client identity.
