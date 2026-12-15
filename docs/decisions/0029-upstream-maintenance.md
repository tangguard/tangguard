# ADR-0029: Minimize dependencies and prefer upstream-aligned maintenance

Accepted · 2026-12-15 · [SEC-ENG](https://github.com/tangguard/tangguard/issues/33)

## Context

[Tang v16](https://github.com/latchset/tang/blob/v16/meson.build) requires JOSE ≥8 and supports llhttp or http-parser. These are compatibility constraints, not an exact tested lock or a promise to release Tang whenever a library changes. A distribution can backport a JOSE fix without changing Tang or even JOSE's upstream version.

## Decision

Prefer supported standard libraries, then suitable existing dependencies. Keep Tang unmodified and prefer a coherent set of signed packages from one supported distribution. Respect Home Assistant constraints while keeping the Python client independently installable. Do not write custom crypto or protocol parsers to meet a dependency count target.

Approve a component, maintenance authority, update channel and compatibility boundary together. Upstream acceptance is evidence for faster review, not blanket authorization. Follow the [shared register and review rules](../dependencies.md) for all three repositories.

## Consequences

Monitor each shipped component independently. A distribution fix can trigger a dependency-only image release. Waiting for Tang alone misses fixes; tracking every dependency's newest upstream version discards distribution testing and backports. Pin reviewed build inputs and refresh them deliberately. If the selected channel stops providing fixes, reassess it rather than silently mixing repositories or maintaining a fork.
