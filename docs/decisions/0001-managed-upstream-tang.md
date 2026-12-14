# ADR-0001: Managed upstream Tang

Accepted · 2026-12-14

## Context

A container per disk complicates onboarding, while a new cryptographic implementation increases review cost.

## Decision

Bundle upstream Tang tooling in the server image. Keep the protocol implementation upstream.

## Consequences

The server now shares the key trust boundary. RFC-001 must validate the worker model before implementation.
