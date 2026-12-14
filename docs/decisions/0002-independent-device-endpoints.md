# ADR-0002: Independent device endpoints

Accepted · 2026-12-14

## Context

A single exchange key serves every compatible binding regardless of client label.

## Decision

Assign each device a random base path and independent signing and exchange keys.

## Consequences

More backups and rotation work, but separate recovery domains even behind one NAT.
