# ADR-0037: One local enablement flag and explicit permanent cleanup

Accepted · 2026-12-17 · [TG-003](https://github.com/tangguard/tangguard/issues/11)

## Context

Commissioning, temporary blocking and decommissioning all require the same prohibition on recovery. Separate local suspension and retirement states add transitions without changing that decision.

## Decision

Keep one `enabled` flag. Disabling preserves keys, assignments and the name reservation. Record the UTC disable time and an optional local administrative reason. Editing the reason does not restart the interval. Enabling validates the complete assignment and inventory and clears both current fields. External restrictions and denials remain independent.

Accept an optional `--reason` for every device mutation, including future purge. Store it as a nullable comment on the local audit event in the same transaction, separately from the internal reason code. Keep prior comments through edits, re-enablement and purge. Only disabling or creating a disabled registration sets its current disable reason. Comments have no authorization semantics and stay out of operational logs and backend messages.

Permanent cleanup is a separate operation planned for TG-003F. Require a disabled device. Show its reason and warn that every dependent volume will lose automatic recovery through these keys and needs another verified recovery method. Require typed interactive confirmation, or both immutable device ID and explicit key-loss acknowledgement for automation. Bind the confirmed intent to the exact registration and inventory. Persist it before deletion; block enablement and automatically resume after interruption. Release the name only after verified durable deletion and finalization. Retain minimal audit history. Backups and snapshots may still contain deleted keys.

## Consequences

Disabled registrations can be prepared incrementally. A replacement with a reused name must have a new identity and independent keys. Purge progress is internal transaction state, not another selectable administrative state.
