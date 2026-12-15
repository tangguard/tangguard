# ADR-0010: Mutual TLS identities

Accepted · 2026-12-14

## Context

A backend name in JSON is not authenticated. Shared bearer secrets complicate attribution.

## Decision

Give each backend its own verified client certificate and verify the server hostname.

## Consequences

[ADR-0023](0023-standalone-transport.md) selects native Go termination. [ADR-0027](0027-private-backend-pki.md) defines issuance, registration, rotation and active revocation.
