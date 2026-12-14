# ADR-0021: Invoke upstream tangd on demand

Accepted · 2026-12-14 · Refines [ADR-0001](0001-managed-upstream-tang.md)

## Context

[RFC-001](../research/RFC-001.md) verified both stdin/stdout and listener modes against unmodified Tang 15. Listeners were faster under load, but fork for every connection, bind wildcard ports and require one supervised service per device. Most protected retries do not need an exchange.

## Decision

Start one `tangd` directly per admitted advertisement or authorized recovery. Pass a registered read-only directory as its only argument. Send a single bounded HTTP request on stdin, close it, parse a bounded stdout response and reap the child. No shell, port or persistent worker. Validate storage independently before serving. Separate admission from execution so local saturation cannot spend a grant.

## Consequences

Idle Tang resource use is independent of device count. Limit simultaneous workers and protect unattended capacity. A process per request costs CPU; measure again on the intended VPS. If measured demand makes exec infeasible, revisit supervised `tangd -l` instances with private network isolation, explicit port assignment and process-group cleanup in a new ADR. Never retry a failed recovery through another mode.
