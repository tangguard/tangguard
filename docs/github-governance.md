# GitHub governance for the public v1 launch

[GOV-001](decisions/0032-github-governance.md) defines the target state for `tangguard/tangguard`, `tangguard/python-tangguard` and `tangguard/home-assistant` on GitHub.com Free. This is an owner runbook, not a report of current settings.

**Visibility is per repository.** Making organization membership or a profile public does not publish the repositories. When v1 is ready, review and change each repository separately. No template changes visibility or publishes software.

## Before opening access

1. Review the complete history, branches, tags, issues, PRs, attachments, Actions logs and artifacts for private material. Resolve disclosure, credential and [redistribution](licensing.md) issues first. Verify a private reporting channel and update each `SECURITY.md` with supported versions and reporting instructions.
2. In **Organization settings → Authentication security**, verify owner recovery codes, a backup authentication method and affected members, collaborators and bots. Require 2FA and **only secure methods**. Prefer passkeys or hardware security keys for maintainers. Verify access after enforcement.
3. Under **Member privileges**, set base permissions to **None**. Reserve repository creation, visibility changes, deletion and transfer for owners. Grant only necessary access per repository or team. Review owners, outside collaborators, installed apps and token permissions before launch and on access changes.
4. Under **Actions → General**, allow only reviewed actions and reusable workflows (initially `actions/checkout`), require full commit SHA pins where available, select read-only default token permissions and disable Actions approval of PRs. Require approval for all outside collaborators' fork workflows. Use GitHub-hosted runners and read-only `pull_request` jobs without secrets. Do not execute untrusted checkout code under `pull_request_target`. Inspect workflow changes before approving a run. Keep credentials and publication in separate jobs outside PR verification.
5. Under **Repository → General → Releases**, select **All repositories** for [immutable releases](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/establish-provenance-and-integrity/prevent-release-changes) before publishing anything, including prereleases. This applies only to future releases.

## Prepare the merge gate

Run CI on every PR to the default branch. The intended stable check is `ci-required`, from GitHub Actions (GitHub.com app ID `15368`). Before enabling a rule, verify that the exact check exists on a recent PR and is unique across workflows. **Do not require a check that has not been installed.** A missing check can block every merge; a skipped job can count as success.

For workflows with a single `verify` job or matrix, add this sibling under `jobs` when standardizing CI:

```yaml
ci-required:
  name: ci-required
  needs: [verify]
  if: ${{ always() }}
  runs-on: ubuntu-24.04
  permissions: {}
  steps:
    - name: Require successful verification
      run: test "${{ needs.verify.result }}" = success
```

Keep required matrix legs unconditional, with no `continue-on-error`. Include every additional mandatory job in `needs` and explicitly test each result. A matrix result alone cannot detect a missing interpreter; review the matrix against the supported versions. Test failed, cancelled and skipped dependencies on disposable PRs.

If the aggregate is not installed at launch, replace the template's `required_status_checks` list with **all** current GitHub Actions checks for that repository. At drafting these were `verify` for Go and Home Assistant, and `verify (3.13)`, `verify (3.14)` and `verify (3.15)` for Python. Recheck names and sources at launch. Require the aggregate only after it has passed and its failure behavior is verified.

## Configure each public repository

Pause merges during the visibility change and complete these steps before accepting contributions. GitHub Free supports [repository rulesets for public repositories](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets). Repeat for each new repository; do not assume organization-wide branch enforcement.

| Settings | Required outcome |
|---|---|
| General → Pull Requests | [Repository settings](../.github/governance/repository.json): squash only, PR title and description, delete merged branches. Preserve contributor attribution and [DCO evidence](../CONTRIBUTING.md). Link the owning issue. |
| Rules → Rulesets → Branch | [Default branch](../.github/governance/rulesets/default-branch.json): active, target the default branch, require PRs, resolved conversations, linear history, up-to-date branch and successful checks. Block deletion and force pushes. No bypass list. |
| Rules → Rulesets → Tag | [Release tags](../.github/governance/rulesets/release-tags.json): active, block updates and deletion of `v*` tags. This does **not** restrict creation. Before delegating write access, restrict creation separately to authorized release actors; never give them a bypass on the update/deletion rule. |
| Security settings | Enable private vulnerability reporting, dependency graph, Dependabot alerts and security update PRs, secret scanning and push protection. Enable code scanning for supported languages. Verify delivery to a monitored account. Retain independent [engineering checks](secure-engineering.md). |

The JSON files are REST request bodies for [repository settings](https://docs.github.com/en/rest/repos/repos#update-a-repository) and [repository rulesets](https://docs.github.com/en/rest/repos/rules#create-a-repository-ruleset). Review the effective settings before applying. Update existing rules by ID rather than creating duplicate rules. Confirm that repository Actions settings inherit the intended restrictions. Do not auto-merge dependency PRs.

With one maintainer require a PR but zero approvals. When a second trusted maintainer joins, require at least one independent approval, dismiss stale approvals, require approval of the latest push and assign reviewers for workflows, governance and release tooling. Record exceptions and restoration evidence in an issue.

## Verify enforcement

Run these read-only checks with an authorized account. Inspect returned rules and compare their parameters, target, enforcement and bypass actors against the templates. Permission errors mean **unverified**, not compliant.

```sh
gh api orgs/tangguard/settings/immutable-releases --jq .enforced_repositories
for repo in tangguard python-tangguard home-assistant; do
  base="repos/tangguard/$repo"
  gh api "$base" --jq '{full_name,visibility,default_branch,allow_squash_merge,allow_merge_commit,allow_rebase_merge,squash_merge_commit_title,squash_merge_commit_message,delete_branch_on_merge}'
  gh api "$base/immutable-releases"
  gh api "$base/actions/permissions/workflow"
  gh api "$base/commits/main/check-runs" --jq '.check_runs[] | [.name,.app.id,.conclusion]'
  gh api "$base/rules/branches/main"
  gh api "$base/rulesets" --paginate --jq '.[].id' |
    while read -r id; do gh api "$base/rulesets/$id"; done
done
```

Expect `all` at organization level and both `enabled` and `enforced_by_owner` true on each repository. Confirm effective protections as a maintainer using a disposable public test repository with identical settings. Verify direct pushes, force pushes, tag changes and merges with pending or failed CI are rejected. Verify a current green PR can squash-merge. Record the date, ruleset IDs, check names, evidence and gaps in the owning issue. Recheck on workflow, membership, visibility or plan changes and before release.

## Publish once

Create a draft from the reviewed commit. Attach and independently verify every artifact, checksum, SBOM, signed provenance, license, notice and required corresponding source before publishing. Verify the [immutable release and attestation](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases) after publication. Published tag and assets are locked; release notes remain editable. Treat deletion as an exceptional incident, not a correction mechanism. Correct artifacts with a new version.

GitHub release protection does not lock external registries. Record and sign OCI digests, never repoint version tags, use unique PyPI versions with trusted publishing, and match the Home Assistant manifest version to its release. Follow the [release gates](secure-engineering.md#ci-and-release-gates-sec-eng-004).
