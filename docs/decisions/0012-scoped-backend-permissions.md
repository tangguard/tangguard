# ADR-0012: Scoped backend permissions

Accepted · 2026-12-14

## Context

An authenticated connector need not control every device.

## Decision

Enforce assigned device and operation scopes at the server on each message.

## Consequences

Read access and decisions can differ. The exact v1 operation matrix is under RFC-008.
