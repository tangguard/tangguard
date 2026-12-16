# ADR-0032: Share GitHub policy across public repositories

Accepted · 2026-12-16 · [GOV-001](https://github.com/tangguard/tangguard/issues/43)

## Context

The three projects ship independently but share a supply chain. A successful CI run is evidence, not a merge restriction. New repositories must inherit the same protections without relying on an owner to copy rules.

## Decision

Maintain [reviewed settings and rulesets](../../.github/governance/) in the server repository. Target every existing and future repository with organization rulesets. Require squash PRs, resolved conversations and the GitHub Actions `ci-required` check on an up-to-date branch without standing bypasses. Start with zero mandatory approvals because authors cannot approve their own PRs. Require independent review once a second trusted maintainer can provide it.

Require secure 2FA and immutable releases across the organization. Stage and verify complete release assets before publishing; never replace a version. Protect release tags separately from release assets.

## Consequences

The owner must [commission and verify](../github-governance.md) each repository, including new ones. Bootstrap CI before the first protected merge. The inventory tracks repository settings; it never limits ruleset coverage. Missing enforcement remains outstanding regardless of subscription. CI checks alone cannot stop a writer from weakening the workflow; minimize write access and review workflow changes.
