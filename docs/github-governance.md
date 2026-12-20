# GitHub governance for public repositories

[GOV-001](decisions/0032-github-governance.md) applies to **every existing and future repository** in the public TangGuard organization. The [organization policy](../.github/governance/organization.json) and organization rulesets define the target state. The [repository inventory](../.github/governance/repositories.json) tracks individual settings and CI readiness; it is not a ruleset allowlist.

**Visibility is per repository.** The server opens for experimental testing
at Alpha 1. Review and approve each companion separately. The organization
project stays private. No template changes visibility or publishes software.

## Before opening access

1. Review the complete history, branches, tags, issues, PRs, attachments, Actions logs and artifacts for private material. Resolve disclosure, credential and [redistribution](licensing.md) issues first. Verify a private reporting channel and update each `SECURITY.md` with supported versions and reporting instructions.
2. In **Organization settings → Authentication security**, verify owner recovery codes, a backup authentication method and affected members, collaborators and bots. Require 2FA and **only secure methods**. Prefer passkeys or hardware security keys for maintainers. Verify access after enforcement.
3. Under **Member privileges**, set base permissions to **None**. Reserve repository creation, visibility changes, deletion and transfer for owners. Grant only necessary access per repository or team. Review owners, outside collaborators, installed apps and token permissions before launch and on access changes.
4. Under **Actions → General**, use the reviewed action pins in the organization policy, require full commit SHA pins, select read-only default token permissions and disable Actions approval of PRs. Require approval for all external contributors' fork workflows. Use GitHub-hosted runners and read-only `pull_request` jobs without secrets. Do not execute untrusted checkout code under `pull_request_target`. Inspect workflow changes before approving a run. Keep credentials and publication in separate jobs outside PR verification.
5. Under **Repository → General → Releases**, select **All repositories** for [immutable releases](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/establish-provenance-and-integrity/prevent-release-changes) before publishing anything, including prereleases. This applies only to future releases.

## Server cutover

1. Recheck the [audit scope](https://github.com/tangguard/tangguard/issues/108)
   through the final private commit. Include PR heads, author and committer
   addresses, workflow logs, run summaries and candidate downloads. Confirm
   private rehearsal artifacts containing scanner reports have expired or
   been removed. Keep sensitive evidence out of public issues. Verify the
   security contact and account recovery before opening access.
2. Freeze merges, disable Actions during the visibility transition, and
   obtain an explicit owner decision for **tangguard/tangguard only**.
   Change repository visibility. Enable private vulnerability reporting
   and confirm a non-maintainer can reach the private form. Complete all
   protections below that were unavailable while private. If organization
   rulesets are unavailable, apply both rulesets at repository scope
   (omit `conditions.repository_name`) and verify effective protections.
   Track the organization-wide gap separately.
3. Check every allowed action SHA and the fork approval policy before
   re-enabling Actions. Verify a fresh PR and green push on protected main.
   Test anonymous access to the repository and confirm the project, Python
   client and HA repositories remain private. Resume merges only after
   verification. Repository visibility does not grant release approval.
4. Use the [release runbook](release.md) on the final public commit.
   Review anonymous source and image retrieval separately. Record the
   release decision and any gaps in the owning issues.

### GitHub Free: server-only controls

Use the reviewed `main` checkout. The organization-wide `apply` command
below is **not** the server cutover command. Before opening access, check
the current `ci-required` check is from GitHub Actions (app 15368), inspect
the two proposed payloads and confirm the only writer is the owner:

```sh
repo=repos/tangguard/tangguard
gh api "$repo/collaborators" --paginate --jq '.[] | [.login,.role_name]'
gh api "$repo/commits/main/check-runs" --jq '.check_runs[] | [.name,.app.id,.conclusion]'
for file in .github/governance/rulesets/*.json; do
  jq 'del(.conditions.repository_name)' "$file"
done
```

After the owner-approved visibility change, with merges frozen and
Actions disabled, inspect `gh api "$repo/rulesets" --paginate`. If any
rules already exist, reconcile them before writing. For an empty list
create the two reviewed repository rulesets once:

```sh
(
  set -euo pipefail
  test "$(gh api "$repo" --jq .visibility)" = public
  test "$(gh api "$repo/actions/permissions" --jq .enabled)" = false
  test "$(gh api "$repo/rulesets" --paginate --slurp | jq 'add | length')" = 0
  for name in default-branch release-tags; do
    jq 'del(.conditions.repository_name)' ".github/governance/rulesets/$name.json" |
      gh api --method POST "$repo/rulesets" --input - --jq '[.id,.name,.enforcement]'
  done
)
```

Read each ID back from `"$repo/rulesets/ID"` and compare rules, bypass
actors, enforcement and ref conditions. Check `"$repo/rules/branches/main"`.
The tag rule protects existing tags, **not creation**. Keep the sole-writer
restriction until a separate creation rule is verified with promotion.
In Settings require fork approval for **all external contributors**;
read back `"$repo/actions/permissions/fork-pr-contributor-approval"`
and expect `all_external_contributors`. Verify the security settings below,
including the private reporting form, before resuming the cutover.

If any check fails, keep merges and publication paused. Inspect partial
changes by ID rather than replaying writes. If Actions must remain off,
resolve the policy gap before re-enabling it. If private material becomes
visible, contain it immediately and use the [security process](../SECURITY.md).
Returning to private visibility cannot recall downloaded copies.

## Prepare the merge gate

Run CI on every PR to the default branch. The intended stable check is `ci-required`, from GitHub Actions (GitHub.com app ID `15368`). Before enabling a rule, verify that the exact check exists on a recent PR and is unique across workflows. **Do not require a check that has not been installed.** A missing check can block every merge; a skipped job can count as success.

Use the [shared job pattern](../.github/workflows/ci.yml): run `ci-required` with `always()` and no token permissions. Require successful `preflight` and exactly one of `full` with successful `verify` (including the entire Python matrix), or `light` with skipped `verify`. Missing scope, failed classification, cancellation or any other combination fails. Bootstrap new projects with this workflow in the initial commit.

Keep required matrix legs unconditional within full verification, with no `continue-on-error`. Include every additional mandatory job in `needs` and explicitly test each result. A matrix result alone cannot detect a missing interpreter; review the matrix against the supported versions. Test failed, cancelled and skipped dependencies on disposable PRs.

### Selective verification (GOV-003)

Never exclude paths at the workflow trigger. Use a full checkout and [local Git classification](../.github/preflight.py) of the tested PR merge against its base, or the whole main push against its previous tip. Disable rename detection so moving code into documentation still counts as a deletion. Empty diffs, absent base commits, scheduled and manual runs require full verification. Unexpected command errors fail the gate.

Only allowlisted root documents, Markdown in `docs/` and files within isolated experiment directories qualify for lightweight checks. The Python client's packaged README and the server's `experiments/go.mod` boundary require full verification. Any other path, including workflow inputs, forces full verification. Keep the three local copies of the preflight and scanner scripts aligned; review allowlists whenever build inputs change.

Check inline local Markdown file targets (not fragments or remote sites) and parse changed research shell, Python, Go and C files without running experiments. The lightweight path runs a [checksum-pinned Gitleaks binary](../.github/scan-secrets.sh) over the working tree; full jobs retain `make check` scanning. Domain-specific experiment verification remains the author's responsibility.

For action upgrades, review and add the new SHA to the organization allowlist before updating consumers. Remove the old SHA after all workflows migrate.

## Enforce organization rules and repository settings

Configure both rulesets once in **Organization settings → Repository → Rulesets**, targeting all repositories (`~ALL`). Apply merge preferences and verify security features on each repository.

| Settings | Required outcome |
|---|---|
| General → Pull Requests | [Repository settings](../.github/governance/repository.json): squash only, PR title and description, delete merged branches. Preserve contributor attribution and [DCO evidence](../CONTRIBUTING.md). Link the owning issue. |
| Rules → Rulesets → Branch | [Default branch](../.github/governance/rulesets/default-branch.json): active, target the default branch, require PRs, resolved conversations, linear history, up-to-date branch and successful checks. Block deletion and force pushes. No bypass list. |
| Rules → Rulesets → Tag | [Release tags](../.github/governance/rulesets/release-tags.json): active, block updates and deletion of `v*` tags. This does **not** restrict creation. Before delegating write access, restrict creation separately to authorized release actors; never give them a bypass on the update/deletion rule. |
| Security settings | Enable private vulnerability reporting, dependency graph, Dependabot vulnerability and malware alerts, security update PRs, secret scanning and push protection. Enable code scanning for supported languages. Verify delivery to a monitored account. Retain independent [engineering checks](secure-engineering.md). |

Confirm that repository Actions settings inherit the intended restrictions. Do not auto-merge dependency PRs.

With one maintainer require a PR but zero approvals. When a second trusted maintainer joins, require at least one independent approval, dismiss stale approvals, require approval of the latest push and assign reviewers for workflows, governance and release tooling. Record exceptions and restoration evidence in an issue.

## Owner deployment and verification

Deployment prerequisite: [organization rulesets](https://docs.github.com/en/organizations/managing-organization-settings/creating-rulesets-for-repositories-in-your-organization) require GitHub Team or Enterprise even for public repositories. Record unavailable controls as outstanding. Visibility alone does not enforce them.

From a reviewed checkout use Bash, `jq` and `gh` authenticated to GitHub.com with access to the full inventory, organization settings, Actions policies and repository administration. Never run privileged commands from a proposed change or PR workflow.

```sh
./scripts/github-governance audit   # default, read only
./scripts/github-governance diff    # actual and desired values
./scripts/github-governance verify  # exit 1 for drift, 2 for incomplete preflight
```

After review, the owner runs `./scripts/github-governance apply`. It refuses writes on incomplete reads, inventory mismatches, ambiguous rulesets or missing successful default-branch gates. It updates managed settings, creates missing organization rulesets and replaces same-name rulesets by ID, including their bypass lists. Review unrelated rules separately. Writes are sequential, not transactional: on failure inspect `diff` before retrying. It runs `verify` after writes.

Complete owner controls in the UI: secure-only authentication (the API flag checks basic 2FA only), visibility and deletion restrictions, and repository security features including Dependabot security updates. API verification cannot certify these manual steps or actual merge behavior.

For each repository, check **Settings → Advanced Security → Dependabot alerts** and separately enable [Dependabot malware alerts](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/configure-malware-alerts). The audit checks vulnerability alerts through GraphQL; it cannot infer malware coverage from that flag. Weekly version updates are independent of both settings.

On each repository choose **Watch → Custom → Security alerts** and save. In [personal notifications](https://github.com/settings/notifications) enable email for Dependabot alerts and failed Actions runs. Confirm routing to a monitored mailbox and verify delivery on the next alert. Record only verification status, never private findings. Repeat on maintainer changes. For Debian packages follow [native monitoring](native-monitoring.md).

Expect `all` at organization level and both `enabled` and `enforced_by_owner` true on each repository. Confirm effective protections as a maintainer using a disposable public test repository with identical settings. Verify direct pushes, force pushes, tag changes and merges with pending or failed CI are rejected. Verify a current green PR can squash-merge. Record the date, ruleset IDs, check names, evidence and gaps in the owning issue. Recheck on workflow, membership, visibility or plan changes and before release.

## Publish once

Create a draft from the reviewed commit. Attach and independently verify every artifact, checksum, SBOM, signed provenance, license, notice and required corresponding source before publishing. Verify the [immutable release and attestation](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases) after publication. Published tag and assets are locked; release notes remain editable. Treat deletion as an exceptional incident, not a correction mechanism. Correct artifacts with a new version.

GitHub release protection does not lock external registries. Record and sign OCI digests, never repoint version tags, use unique PyPI versions with trusted publishing, and match the Home Assistant manifest version to its release. Follow the [release gates](secure-engineering.md#ci-and-release-gates-sec-eng-004).
