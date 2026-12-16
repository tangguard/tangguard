# ADR-0033: Design for one volunteer maintainer

Accepted · 2026-12-16 · [Decision record](https://github.com/tangguard/tangguard/issues/11#issuecomment-7781605690)

## Context

TangGuard must remain practical to maintain by a single volunteer without dedicated funding, infrastructure or an operational support team. A small initial implementation can still impose years of patching, compatibility testing and incident response.

## Decision

Apply [MAINT-001](../secure-engineering.md#sustainable-maintenance-maint-001) across the server, Python client and Home Assistant integration. Prefer existing upstream maintenance channels, stable interfaces and automated checks. Spend engineering time once to reduce repeated manual work. Avoid parallel implementations, permanent forks, project-hosted services and additional support matrices unless their benefit justifies the recurring work.

For example, use the same Debian security channel for SQLite and Tang. Accept a native compiler and linkage checks rather than maintaining an embedded database engine alongside distribution packages. Keep one supported runtime image across host distributions.

## Consequences

Support is best effort. Do not promise continuous staffing, response times or a fixed release cadence. Batch routine compatible updates, surface actionable failures and expedite applicable security fixes under [ADR-0029](0029-upstream-maintenance.md). A distribution decision is evidence for triage, not a substitute for checking shipped artifacts.

If maintenance capacity falls short, defer features or narrow future commitments explicitly. Preserve existing recovery paths, migration guarantees, security checks and redistribution obligations. Document an exit path before adding a service or dependency that would be difficult to replace.
