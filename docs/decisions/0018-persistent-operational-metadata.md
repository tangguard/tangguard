# ADR-0018: Persistent operational metadata

Accepted · 2026-12-15 · [RFC-004](../research/RFC-004.md)

The prohibition on serializing server interactions and grants below is superseded by [ADR-0039](0039-authorization-continuity.md). Sessions remain ephemeral.
Denial deadlines are superseded by [ADR-0040](0040-reversible-decisions.md).
[ADR-0044](0044-backend-permissions.md) moves backend device scope from
CLI-managed grants to the assigned YAML policy.

## Context

Ansible can reproduce server settings and reusable policies. It cannot reconstruct an existing Clevis binding's exchange key, a later revocation or a denial deadline. Those changes need one administrative authority and a consistent recovery point.

## Decision

- Read-only YAML owns deployment settings and named policies. Local CLI operations own device identities, aliases, allowed sources, assignments, limited timing overrides, backend registrations and scopes. Reject overlapping ownership. Never rewrite YAML.
- Use one local SQLite database for operational metadata. Start with rollback journal `DELETE`, `synchronous=EXTRA`, foreign keys enabled and one serialized writer. Keep immutable Tang key generations and private PKI material outside the database. Publish only verified generation references. See [storage contract](../specifications/storage.md).
- Persist prohibitions, including explicit denial deadlines. Never serialize pending interactions, grants or sessions. A restart cannot issue an approval.
- One active instance per **server identity**. Independent installations with separate keys, registrations and state can run simultaneously. [RFC-012](https://github.com/tangguard/tangguard/issues/29) investigates client-side redundancy through separate LUKS slots. A replacement for the same identity consumes verified recovery points; sharing policies does not coordinate writes, grants or failover.

## Consequences

Atomic JSON also survived the tested faults. A single snapshot rewrites unrelated devices; separate files require a transaction protocol for cross-record updates. SQLite adds a driver and migration work but supplies local transactions and constraints. A database commit does not cover external key files. Use staged publication, coordinated backup and [fenced restore](../deployment/backup-and-restore.md). The experiment driver is not a production dependency decision.
