# ADR-0015: Native Home Assistant integration

Accepted · 2026-12-14

## Context

Supervisor apps exclude HA Container and an external connector needs its own API credential.

## Decision

Run a native Python integration using the HA event bus and notification services.

## Consequences

Support both installation models. Code runs inside HA and must respect its async lifecycle and secret handling.
