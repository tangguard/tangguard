# ADR-0019: One-time pairing invitations

Proposed · 2026-12-14

## Context

Copying certificate requests manually makes integration setup harder.

## Decision

Consider expiring single-use invitations for a locally generated key, alongside manual enrollment.

## Consequences

RFC-007 must resolve online signing, replay, renewal and revocation before exposing enrollment.
