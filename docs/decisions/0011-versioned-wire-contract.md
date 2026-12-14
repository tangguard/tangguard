# ADR-0011: Versioned wire contract

Accepted · 2026-12-14

## Context

Go and Python release independently and community clients may follow.

## Decision

Negotiate a versioned JSON protocol with shared transcripts in the server repository.

## Consequences

Reject incompatible peers explicitly. Contract changes require coordinated compatibility checks.
