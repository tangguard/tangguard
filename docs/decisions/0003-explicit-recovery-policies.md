# ADR-0003: Explicit recovery policies

Accepted · 2026-12-14

[ADR-0042](0042-local-recovery-decisions.md) supersedes the requirement for an external backend.
[ADR-0044](0044-backend-permissions.md) permits multiple responders.

## Context

Some infrastructure must boot before any human approval service exists.

## Decision

Require explicit source rules and a named policy with either unattended recovery or one approval backend.

## Consequences

An unattended device tolerates backend outages but still needs TangGuard itself.
