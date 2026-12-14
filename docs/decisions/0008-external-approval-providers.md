# ADR-0008: External approval providers

Accepted · 2026-12-14

## Context

Loading plugins into the key-holding service shares privileges and ties releases to one language.

## Decision

Use independently deployed providers speaking a documented protocol.

## Consequences

Providers need compatibility tests and revocation. A compromised provider can approve within its scope.
