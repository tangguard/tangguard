# Storage and administrative consistency

Normative detail for [CFG-001, STATE-001 and CLI-001](operations.md). [RFC-004](../research/RFC-004.md) tests the mechanisms, not a shipping server.

## One owner per record

| Authority | Contents |
|---|---|
| Read-only `/etc/tangguard/config.yaml` | Listeners, public origins, trust settings, resource limits and named policies |
| Local `/var/lib/tangguard/state.db` | Instance and schema identity, revision, devices, sources, policy assignments and overrides, key inventories, backend identities and scopes, prohibitions, administrative audit records |
| Private durable files | `devices/<id>/generations/<generation>/` containing native JWKs; separate private PKI directory |
| Memory and `/run/tangguard` | Session, pending demand, notification state, permits, rate limits and administrative socket; never back up |

Use immutable IDs for relationships, not aliases. Pin a backend policy reference to its registered identity at assignment. Reusing an alias must not silently authorize a replacement backend. Validate every effective policy and scope, including on restore. Assignment to a new policy invalidates live authority, not existing prohibitions.

Persist original generation times by device and role and the supersession time for each retained exchange key in the same commit as the inventory change. Preserve them on restore. Unknown dates remain unknown. Derive [maintenance status](../security-defaults.md) without persisting reminders or recording recovery traffic.

## Opening and changing state

1. Require explicit offline initialization of a verified new volume. Keep an expected instance ID outside the state volume. On normal startup acquire an exclusive local instance lock and open existing metadata without create. Check identity, supported schema, integrity, foreign keys and registered inventory before serving. Missing or wrong volume, unreadable database, failed migration or second writer: refuse service. Never bootstrap from a directory listing.
2. The daemon owns online writes. The local CLI submits typed operations via the restricted Unix socket. Offline maintenance requires the same exclusive lock. Serialize administrative mutations, denial decisions and resets; recheck current eligibility under serialization. Reject stale expected revisions and duplicate aliases. A committed change advances the revision and records its audit outcome in the same transaction. Do not hold a database transaction while waiting for a worker or network peer.
3. Use local storage with working locking and sync semantics. Configure and verify SQLite `foreign_keys=ON`, `journal_mode=DELETE`, `synchronous=EXTRA` and `trusted_schema=OFF` on every applicable connection, including replacements. Keep extension loading disabled. Bound lock waits. Transactionally migrate a supported schema under the exclusive lock after backup; reject newer versions. Never discard a recovery journal to force startup.
4. On failed or uncertain writes, block affected recovery, report degradation and reconcile committed state before reuse. Never acknowledge a denial or clear operation before durable commit. An ambiguous response requires inspection by revision, not a blind inverse operation. If integrity cannot be localized, stop serving. No durable write is needed for routine retries.

## Key publication

Generate a complete new generation in a private staging directory on the same filesystem. Include all retained historical keys in the form expected by Tang. Validate types, permissions, thumbprints and exact inventory. Sync files and directory, rename to a fresh immutable generation and sync its parent (including newly created ancestors). Only then commit the registration, generation pointer and inventory together. A failed initial create exposes no endpoint. A failed rotation before commit leaves the old pointer authoritative. Quarantine unreferenced staging or final generations; never auto-adopt or delete them.

Resolve each worker against one committed, read-only generation. Keep old generations available to in-flight workers. Missing or inconsistent selected keys disable that device; do not generate replacements or fall back. Keep provisioning write authority separate from serving. A writable mount alone does not enforce this boundary. Do not retire historical keys based on age or lack of traffic: verify migration of every dependent binding and a current backup first.

## Precedence

Evaluate all applicable prohibitions before approval or unattended recovery:

- Invalid storage, absent or retired registration, local disable, suspension, invalid inventory, missing policy or source mismatch blocks recovery. Local policy defines the maximum permission. If future remote suspension is enabled, store it separately and require both local and remote restrictions to be lifted. A remote resume cannot undo a local suspension or revocation.
- Active explicit denial blocks recovery for that device across source, alias and policy changes. Clearing it does not lift other restrictions. A protected policy also requires a ready, authorized, unrevoked backend and a matching live grant. Unattended policies have no backend dependency.
- Invalidate pending interactions and grants on applicable policy or permission changes. Serialize against final grant consumption; already forwarded work cannot be recalled. Never migrate approval state to a standby.

## Denial time across restarts

Commit device ID, decision UTC, original deadline UTC, revision and audit reason atomically. Use a monotonic timer for the original duration while running; wall-clock jumps and later configuration changes cannot change that duration. Record expiration durably before admitting fresh demand. A local `clear-denial` removes only the targeted denial under the same transaction rules and requires a fresh POST.

After restart use the original deadline minus trusted current UTC, clamped at zero, then run that remainder monotonically. Do not restart a 12-hour interval. An untrusted clock, regression before issuance, impossible interval or suspect rollback requires visible reconciliation for affected devices, not silent expiry or an invented new deadline. Verify time or use an audited local reset. This requirement concerns the server's persisted denials, not client HTTP boot time.

A local store cannot detect every plausible clock error or a coherent rollback of itself. On restore compare with an independently retained trusted revision and administrative history. If freshness is unknown, isolate the replacement and reconcile missing restrictions before promotion. See [backup and restore](../deployment/backup-and-restore.md).
