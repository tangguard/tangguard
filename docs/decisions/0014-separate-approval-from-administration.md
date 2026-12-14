# ADR-0014: Separate approval from administration

Accepted · 2026-12-14

## Context

Allowing policy edits with an approval identity could bypass approval itself.

## Decision

Keep writes local in the first release. Any future management capability requires explicit separate authorization.

## Consequences

Management UI work can follow without giving every integration administrative access.
