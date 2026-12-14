# ADR-0016: Independent async Python client

Accepted · 2026-12-14

## Context

Protocol logic embedded in Home Assistant would be difficult to reuse and test outside HA.

## Decision

Build a typed async client with no HA imports.

## Consequences

Maintain a separate package, version policy and wire compatibility tests.
