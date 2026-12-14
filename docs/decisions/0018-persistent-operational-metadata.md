# ADR-0018: Persistent operational metadata

Proposed · 2026-12-14

## Context

Configuration may be read-only while registration revocations and future suspensions must survive restart.

## Decision

Evaluate SQLite or atomic file metadata alongside declarative YAML. Never persist pending decisions.

## Consequences

RFC-004 must settle precedence, restore consistency and failure behavior before selecting a store.
