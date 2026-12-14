# ADR-0005: Server owns recovery routing

Accepted · 2026-12-14

## Context

Nginx auth subrequests would duplicate device registration and routing rules.

## Decision

Use one TangGuard proxy to check policy and select workers. Keep public TLS and coarse limits at the edge.

## Consequences

TangGuard sees the exchange bytes and must relay them without storing them.
