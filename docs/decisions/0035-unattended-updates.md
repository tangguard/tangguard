# ADR-0035: Provisional migrations and bounded shutdown

Accepted · 2026-12-16 · [TG-003](https://github.com/tangguard/tangguard/issues/11)

[ADR-0039](0039-authorization-continuity.md) supersedes discarding unexpired server interactions and grants on shutdown, crash or transport loss. The bounded drain and migration protocol still apply.

## Context

Podman can restore an image after failed startup but cannot undo database changes. Restoring a stale database after serving can silently undo a denial or revocation. An update during recovery can also prompt a user twice.

## Decision

Use the engine's updater, not a daemon self-updater. Generated Quadlets should support `AutoUpdate=registry` on a compatible moving channel, exact pins for manual updates and `Notify=true`. Test signature policy, restart and rollback before enabling unattended updates. Independently version the storage schema.

Automatically migrate only explicitly supported compatible schemas under exclusive ownership. Keep the verified original `state.db` as the recovery point. Migrate a private, verified sibling copy, never the active file. Before publication validate configuration, registrations, inventory, storage and required local runtime components, including a disposable worker exchange and listener binding when implemented. No external traffic or operational changes during this phase. External approval backend availability is not a startup prerequisite.

Only atomic publication and directory sync finalize the migration. Before publication an interrupted candidate is never authoritative; the previous image can reopen the original. After publication never auto-restore older state, even on failure between rename and `READY=1`. Require compatibility testing across that window; incompatible upgrades need explicit intervention. Never change external key material as part of a provisional migration.

On managed shutdown stop admitting **new** interactions, allow existing decisions and matching retries within their original bounds, then discard remaining authority. Evaluate a 120-second maximum drain with longer engine and systemd stop timeouts. Never extend deadlines, refund forwards or persist handoff state. Crashes, disconnects and actual restarts retain [AUTH-003](../specifications/authorization.md) invalidation semantics.

## Consequences

Budget space for a second database. Local migration safety does not replace backups. Test failed startup, replay of stale candidates and skipped releases. Commission readiness and shutdown with real container networking before claiming uninterrupted recovery. A prompt after interrupted recovery remains possible.
