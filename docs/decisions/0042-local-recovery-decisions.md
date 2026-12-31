# ADR-0042: Decide outstanding recovery requests through the local CLI

Accepted · 2026-12-19 · [TG-007](https://github.com/tangguard/tangguard/issues/15)

Revises [ADR-0003](0003-explicit-recovery-policies.md) (mandatory backend),
[ADR-0039](0039-authorization-continuity.md) (readiness for local grants)
and [ADR-0041](0041-source-scoped-decisions.md) (local denial creation).

## Context

The same-UID socket administrator already controls registrations, source
rules and policy assignment. Requiring a separate responder just to
review a boot over SSH adds a service and a dependency during an outage.

## Decision

`approval.mode: required` always requires an explicit decision. Omit
`backend` for standalone operation. No new mode, watcher, service or
listener. A named external backend still needs enrollment and scope.
An unresolved reference is an error, never implicit local provisioning.

Collect eligible requests without a CLI process. A local decision names a
device and an opaque short selector covering its immutable ID, review
version and exact interaction ID/version. Resolve it under the same lock
as expiry, eligibility checks and the decision. Reject absent, ambiguous
and stale selectors. The digest is truncated to 50 bits for typing; it is
not a secret or authentication mechanism. An accidental historical collision
is possible. Socket permissions authenticate the administrator.

Use the existing state machine without fabricating a remote presentation.
Local approval selects one candidate. Local denial can only respond to an
outstanding request or revoke an unused grant. There is no arbitrary IP
block command or advance approval. Keep the existing source, time, reversal,
permit, disablement and audited clear rules. Attribute local decisions
explicitly and commit the audit and state change together.

The daemon renews its local runtime identity on startup and revalidates
scope and original deadlines. A CLI disconnect does not suspend local
authority. A local grant never depends on a remote session. Under
[ADR-0050](0050-committed-grant-continuity.md), remote grants retain
their original issuer even while offline; they cannot be relabeled local.

## Consequences

Alpha 1 uses the CLI for real protected recovery. When named backends
are implemented, keep local decisions available during outages, publish
their origin to scoped frontends and synchronize committed state without
duplicate alerts. External identities still have no administrative access.
The local account is shared authority, not proof of an individual human.
