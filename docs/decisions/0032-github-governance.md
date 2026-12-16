# ADR-0032: Share GitHub policy across public repositories

Accepted · 2026-12-16 · [GOV-001](https://github.com/tangguard/tangguard/issues/43)

## Context

The three projects ship independently but share a supply chain. A successful CI run is evidence, not a merge restriction. The public v1 baseline must work on GitHub Free with one maintainer.

## Decision

Maintain [reviewed settings and rulesets](../../.github/governance/) in the server repository. Apply organization controls centrally and the same repository rulesets to each public repository. Require squash PRs, resolved conversations and current, successful CI without standing bypasses. Start with zero mandatory approvals because authors cannot approve their own PRs. Require independent review once a second trusted maintainer can provide it.

Require secure 2FA and immutable releases across the organization. Stage and verify complete release assets before publishing; never replace a version. Protect release tags separately from release assets.

## Consequences

The owner must [commission and verify](../github-governance.md) each repository, including new ones. A repository ruleset avoids a paid organization ruleset, but does not propagate changes automatically. A local merge script cannot enforce policy against direct pushes or web merges. CI checks alone cannot stop a writer from weakening the workflow; minimize write access and review workflow changes. Live settings and evidence of enforcement are distinct from these desired-state files.
