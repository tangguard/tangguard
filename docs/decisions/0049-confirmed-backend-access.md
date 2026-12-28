# ADR-0049: Confirm backend access at enrollment

Accepted design · 2026-12-28 · [TG-009](https://github.com/tangguard/tangguard/issues/17)

Supersedes per-role registration pins and the enrollment prerequisite for
device assignments under [ADR-0044](0044-backend-permissions.md). Refines
[local pairing](0046-managed-backend-pki.md). This is an M4 design.

## Context

An administrator should be able to deploy policies and register devices
before installing Home Assistant. The local operator already chooses the
alias in `backend pair`. A separate device-to-registration assignment
would duplicate that choice without showing what it permits. In particular,
observation includes retained events and override can reverse local decisions.

## Decision

1. **YAML selects access by alias.** An assigned policy may name an
   unenrolled backend. Show it as not enrolled with no effective access.
   Local approval and unattended recovery work independently. An
   unassigned registration can maintain its credentials but see no devices.
2. **Confirm locally before issuance.** Show the operation, alias,
   matching policies (including empty ones), devices and permissions.
   Explain retained history, decision reversals and future assignments.
   Require affirmative confirmation or explicit `--yes`. Revalidate
   the exact preview at commit; never silently accept changed access.
   See the [CLI contract](../deployment/private-pki.md#review-access-before-enrollment).
3. **Apply current policy immediately.** Successful pairing activates
   matching permissions without a second assignment command. Resolve the
   alias from the authenticated registration, never from a network claim.
   A subsequent validated policy activation or device reassignment is
   itself authorization. Reconcile scope changes before serving affected
   work; do not require re-pairing.
4. **Keep identity for continuity.** Certificate pins authenticate a
   registration. Its immutable ID identifies sessions, delivery progress,
   decisions, grants, audit and client checkpoints. Renewal and explicit
   credential repair preserve that ID. A change of credential never
   transfers old actions or grants. Require continuous response assignment
   for reversals, even with override.
5. **Removal ends the registration.** Invalidate all credentials and
   remote authority, retaining audit, denials and YAML. Reusing the name
   requires a new confirmed enrollment and a fresh ID. The new registration
   may handle current pending work after fresh presentation. It cannot
   inherit old sessions, delivery progress, grant ownership, reversal
   rights or checkpoints. Current observation rights still expose retained
   history under [ADR-0045](0045-observer-history.md).

## Consequences

No separate persistent role allowlist or per-device enrollment ceremony.
Keep durable evidence of responder continuity and revocation, not a second
source of permission. A typo can leave a role dormant or select another
enrolled alias. Make both configured and effective access inspectable
before pairing and after policy changes. Automation using `--yes` assumes
responsibility for the alias, request and current configuration.
The [v1 protocol](../protocol/README.md) and its identity fields are unchanged.
