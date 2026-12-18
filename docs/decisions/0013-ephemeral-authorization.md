# ADR-0013: Ephemeral authorization

Superseded by [ADR-0039](0039-authorization-continuity.md) · Originally accepted 2026-12-14

## Context

Restoring pending approvals after downtime risks accepting old operator intent.

## Decision

Keep pending IDs and grants in memory, scoped to a live session, with monotonic deadlines.

## Consequences

Restarts require fresh approval. Debits are final even when downstream recovery fails.
