# ADR-0020: Local administrative authority

Accepted · 2026-12-14

## Context

A lost or compromised backend must not take control of server trust roots.

## Decision

Retain local CLI authority over registrations, CA trust and private key operations.

## Consequences

Plan local recovery access. Future remote controls must be typed, scoped and auditable.
