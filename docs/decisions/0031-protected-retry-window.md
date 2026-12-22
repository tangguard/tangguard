# ADR-0031: Use a two-minute retry window for protected recovery

Accepted · 2026-12-16 · Supersedes only the timing defaults in [ADR-0025](0025-recovery-request-lifecycle.md) and the separate timing profile in [ADR-0026](0026-independent-bindings.md).

[ADR-0040](0040-reversible-decisions.md) replaces the 12-hour denial below.
[ADR-0043](0043-device-volumes.md) replaces the forward count. Pending and grant timing remain unchanged.

## Context

[RFC-012](../research/RFC-012.md) measured a roughly 75-second gap while a second binding stalled. A 30-second grant expired before the next retry. All eight early and late approval trials with 120-second settings succeeded. This was a particular multi-slot experiment, not a universal TCP deadline. An interruption **after** the first eligible request can also delay a single-server retry. An initial connection stall before any request starts neither timer.

## Decision

For all protected policies default to 120 seconds of inactivity from the last eligible matching request, then **one forward within 120 seconds from approval**. These are independent clocks. Check expiry before refreshing or deciding, including exactly at the deadline. Never refresh a grant on retry. Keep the 120-second grant ceiling, optional absolute pending cap (off by default), 12-hour explicit denial and all existing scope, invalidation and debit rules. Preserve explicit shorter settings. An absolute cap below 120 seconds requires a correspondingly shorter inactivity setting.

Use the same defaults on independent servers. Home Assistant grouping remains opt-in: the original group deadline can shorten, never extend, a local grant. A second request needing fresh consent after a recent approval should look distinct from a retry or reminder. Never infer successful unlock or reuse consent from notification history.

## Consequences

Keeping 30 seconds or requiring a special redundant policy risks normalizing repeated approvals during ordinary retry gaps. We judge that avoiding unnecessary prompts justifies up to 90 extra seconds of exposure for an **unused** default grant. This is a security judgment, not a measured reduction in approval fatigue. A requester matching the registration, observed source and exchange key could consume it; a shared NAT does not prove physical identity. A stale pending request can also remain actionable longer and occupy the device's only slot.

Use explicit shorter settings where that exposure is unacceptable. A lost response after debit still requires fresh consent. Neither timer changes client deadlines, guarantees failover or replaces manual recovery.
