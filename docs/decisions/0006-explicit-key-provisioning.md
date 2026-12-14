# ADR-0006: Explicit key provisioning

Accepted · 2026-12-14

## Context

Automatic initialization on a missing mount could silently strand existing bindings.

## Decision

Provision with a local administrative action and preserve keys separately from configuration.

## Consequences

Disabling or removing a registration does not erase key material; operators must back it up.
