# ADR-0010: Mutual TLS identities

Accepted · 2026-12-14

## Context

A backend name in JSON is not authenticated. Shared bearer secrets complicate attribution.

## Decision

Give each backend its own verified client certificate and verify the server hostname.

## Consequences

Define issuance, rotation and active revocation. Termination location remains open in RFC-003.
