# ADR-0009: Outbound backend sessions

Accepted · 2026-12-14

## Context

A VPS connection to the HA API would require a powerful HA credential on the VPS.

## Decision

Let the approval provider initiate a persistent bidirectional WebSocket over TLS.

## Consequences

No inbound home endpoint. Session readiness, heartbeats and reconnects become protocol concerns.
