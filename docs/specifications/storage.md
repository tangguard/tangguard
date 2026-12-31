# Storage and administrative consistency

Normative detail for [CFG-001, STATE-001 and CLI-001](operations.md). [RFC-004](../research/RFC-004.md) tests the mechanisms, not a shipping server.

## One owner per record

| Authority | Contents |
|---|---|
| Read-only `/etc/tangguard/config.yaml` | Listeners, backend origin, trust settings, resource limits and named policies |
| Local `/var/lib/tangguard/state.db` | Instance and schema identity, revision, devices, sources, policy assignments and overrides, key inventories, backend identities and responder continuity, prohibitions, administrative audit records |
| Private durable files | `devices/<id>/generations/<generation>/` containing native JWKs; separate private PKI directory |
| `state.db` authorization records (planned) | Current pending interaction and delivery progress or bounded grant and remaining permits, per [ADR-0039](../decisions/0039-authorization-continuity.md) |
| Memory and `/run/tangguard` | Session, uncommitted activity, worker reservations, transient demand, rate limits and administrative socket; never back up |

Use immutable IDs for durable relationships. Validate every effective policy and scope, including on restore. Assignment to a new policy invalidates live authority, not existing prohibitions.

For [M4 backend access](../decisions/0049-confirmed-backend-access.md),
resolve YAML roles by the authenticated registration's alias. Do not
store per-device role pins. Never reuse a registration ID after removal.
For responders distinguish a reconnect from removal
followed by re-addition, even for the same ID. Retain the last
decision's authenticated origin and assignment for reversal checks. Never
infer ownership from an actor string. If continuity cannot be established,
withhold remote reversals. Historical access follows current observation
rights, not membership intervals. These records enforce the assigned
policy; they cannot grant additional access.

Keep one interaction, decision version and permit budget per device.
Persist delivery progress per interaction and immutable responder ID,
not per session or globally across recipients. Reconnect and restart
must preserve each recipient's attempt budget and acknowledgement;
presentation remains session-local. Record the grant issuer separately
from the set of eligible responders. The current standalone review
header alone cannot represent multiple independent delivery histories.

Persist original generation times by device and role and the supersession time for each retained exchange key in the same commit as the inventory change. Preserve them on restore. Unknown dates remain unknown. Derive [maintenance status](../security-defaults.md) independently of recovery history.

## Managed backend credentials (M4 design)

Schema 10 implements the [local registration journal](../../internal/storage/backends.go).
It stores public references, not private keys or certificate bodies.
An empty journal requires no CA. A committed initialization
`begin` without `publish` records an interrupted operation, not permission
to create another CA. Publication identifies the first trust generation
and its CA and server certificate pins.

On fresh `init` with a top-level `backend` listener, create the installation
CA and server credentials inside the unpublished installation. An existing
installation never generates credentials during startup, migration or a
repeat `init`. Use [backend init](administration.md#backend-initialization-and-inspection)
over the local socket after enabling the listener on an existing installation.

The [PKI writer](../../internal/storage/pki.go) creates `pki/.staging`
exclusively, syncs its files and directory, renames it to `pki/1` and
syncs the parent. Both directories use mode 0700. `ca.der`, `server.der`
and their PKCS#8 keys `ca.pk8`, `server.pk8` are single-link 0400 files.
Reopen through the pinned directory, check the exact inventory, verify
keys, pins, installation identity, certificate profile, validity and
configured SAN before committing publication. Never load a CA from the
system store or adopt unreferenced files. `storage check` reports an
incomplete or damaged generation; offline inspection has no listener
origin to compare. A backend inventory fault blocks issuance while
independent local recovery remains available with healthy device state.

The [issuer](../../internal/pki/credentials.go) uses `crypto/x509` random
serials independent of database revisions. Validate the signed empty-subject
CSR, reject previously used keys, sign for client authentication only,
and verify the [response](../protocol/pairing.md) before committing.
Release the response only after the pin and audit commit. The
[local pairing command](administration.md#backend-pairing) uses a stateless
preview followed by a revision-checked commit. No enrollment network endpoint.

[Lifecycle commands](administration.md#backend-lifecycle) apply the same
schema 10 transitions used by journal replay. Suspend, resume, revoke and
remove do not load signing keys. Revoke and remove bind confirmation to
the exact operation and immutable identity at one revision. A stale
preview cannot affect a new registration under the same alias.

The [TLS pin index](../../internal/storage/backend_tls.go) is an immutable
in-memory view of active registrations rebuilt from the journal at startup.
Backend mutations withhold only the affected ID during commit and publish
the updated view only after success. Writer loss clears the index and
signals all connections to close. Handshakes never acquire the
writer or access key files. Check the pin, generation, public key and
validity during verification and again after proof of possession. An
authenticated registration alone grants no device authority.

Each uninterrupted active credential has one in-memory reservation slot.
Unchanged credentials retain their slots across unrelated commits. Retiring
a credential cancels its lifetime without doing network I/O in the writer.
Resume creates a fresh slot even with the same pin. Only the exact owner
can release a reservation; a late close cannot clear a successor. Session
IDs, readiness and connection changes are never journaled or restored.

Each change and its administrative event share a revision and commit
atomically. The audit reason includes a digest of the installation,
revision and change fields to detect inconsistent records; this is not
authentication of a backup. Reconstruct current registrations in revision
order. Reject missing counterparts and invalid transitions. The latest
issuance or revocation revision identifies the credential state. Issuance
records the trust generation, SHA-256 digests of leaf DER and public key
SPKI DER, and UTC validity bounds in Unix seconds. Never reuse a retired
registration ID, client pin or enrollment key. Historical records do not
authorize connections.

| Local operation | Durable effect |
|---|---|
| Pair | New ID for an unoccupied alias, fresh credential |
| Replace | Same active ID, fresh credential, prior pin retired |
| Suspend / resume | Set or clear the suspension block independently of revocation |
| Revoke | Clear the current credential, retaining ID and suspension |
| Reactivate | Explicit repair of a revoked, unsuspended ID with a fresh credential |
| Remove | End the identity and release the alias; retain the journal and YAML |

`Store.Backends` resolves current assignments and registrations at one
revision. Configured roles follow the alias even after removal. Effective
permissions require the current ID. Validate time, certificate, session
and reversal continuity separately before use. Journal replay runs on
integrity checks and backend administration, not on recovery requests.

Use the [managed PKI lifecycle](../deployment/private-pki.md). Persist
initialization state, generation references, explicit leaf pins, staged
issuance identities, trust confirmations, deadlines and revocations with
mandatory administrative audit. Keep private keys in the private PKI
directory, never audit or operational history. Serialize signing state
changes with local replacement, suspension and revocation. A staged
credential is not a persisted session. Coordinate backup and recovery
across the database and all referenced generations.

## Operational history (schema 9)

The [storage layer](../../internal/storage/history.go) implements the
stream, retention and bounded reads. The [recorder](../../internal/storage/recording.go)
captures committed request changes and recovery outcomes. The
[local CLI](administration.md#operational-history) reads through the
administration socket. Remote delivery follows separately under TG-009.

[ADR-0045](../decisions/0045-observer-history.md) keeps permanent audit
records separate from `operational_events`. Migrate transactionally under
the existing writer. Start with an empty stream; never synthesize old
outcomes from administrative records or summaries. Preserve all existing
revisions, denials, decisions, keys and bindings. Include the new records
and stream metadata in coordinated backups. Rotate the stream identity
on fenced restore, not on normal restart or container replacement.

### Facts and ordering

Allocate increasing positive installation-wide event IDs in commit order,
never from wall time or the maximum retained row. Persist the high-water
mark and retained byte count with changes. Support bounded ordered reads
by immutable device ID and event ID. For each registered device keep
`discarded_through`, initially zero. Advance it to the highest evicted
ID for that device in the same transaction as deletion, including budget
shrink. Preserve it across restart, restore and policy changes even when
no rows remain. Purge can retire this metadata; never transfer it by name.
Do not wrap or reuse IDs within a stream. Verify accounting on migration
and restore. Event writes do not advance administrative revisions.

Record ID, original UTC occurrence time, immutable device ID, device name
at occurrence (local inspection only), event name
and only the applicable observed IP, approval mode, decision origin and
permit counts. Preserve commit ordering even if clocks move. Time is
informational, never a new prerequisite for unattended recovery.
Never store bodies, secrets, admin comments, session actions or tokens.

| Event | Record once for |
|---|---|
| `requests.created` | A new eligible candidate, not routine retries, delivery or reconciliation |
| `requests.approved`, `requests.denied` | A committed decision, including an explicit reversal |
| `requests.cleared` | Removal of an exact-IP denial without issuing a grant |
| `requests.expired`, `requests.cancelled` | Expiry of pending work or a grant, or cancellation of pending work |
| `requests.revoked` | Withdrawal of unspent permits, including by a denial |
| `requests.consumed` | Last durable debit, even if forwarding later fails |
| `recovery.succeeded`, `recovery.failed` | Each authorized recovery POST's validated Tang response or known processing failure, unattended or protected |

Different facts may share a transition: order revocation before denial,
and final debit before worker outcome. A partial debit changes approval
progress but is not final consumption. Exclude advertisements, pending
403s, repeated denied traffic and rejected probes. Never infer a worker
outcome from a debit, absent response or interrupted operation.

`origin` distinguishes `local` and `backend` decisions without naming
an actor. `permits` counts the remaining allowance on approval, revocation
or grant expiry, and the total spent on final consumption. A denial
retained across a policy edit is not a new decision. Clearing a legacy
device-wide denial is not an exact-IP event.

For admitted POSTs, record a validated Tang 200 as success, and a Tang
error status, worker timeout or known worker failure as failure. Client
cancellation or administrative interruption without a result produces
no outcome. Use the registration name at worker completion. A success
does not prove client receipt, a volume unlock or a completed boot.

### Retention and failure boundaries

Charge each row its deterministic compact UTF-8 event representation
including ID and metadata, excluding transport-only fields such as
`replayed`. Store the measured length as a generated column over the
compact JSON blob (maximum 1,024 bytes). Keep a running sum; evict the
oldest contiguous prefix in batches of at most 128 rows. Append, byte
accounting, high-water mark and affected per-device markers commit
together. A missing marker means zero. Deleting a registration removes
its marker but retains its local events until normal eviction.
On budget reduction, finish shrinking before serving history under the
new limit. Bound individual records and reject budgets too small for one
maximum record. Indexes, free pages, SQLite journals, audit history and
backups are outside this logical limit. Do not `VACUUM` on the request path.

Mandatory authorization, debit and administrative audit writes retain
their existing atomicity and fail-closed rules. Capture informational
facts only for committed changes. Serialize their recording with the
writer; never turn a failed audit commit into a successful operation.
Outcome recording is best effort. A crash after debit or worker completion
but before recording may leave no outcome. Replay guarantees begin at
event commit. Do not retry a worker or refund a permit to fill a gap.

Bound recording work and queues. Never wait for subscribers. If only
history recording fails, report degraded history locally, surface a
recording gap to observers when possible and resume without fabricating
events. A crash or unwritable store can prevent even a gap marker; do
not promise a complete audit from this stream. A failed rollback,
uncertain commit or unhealthy shared store still triggers existing
storage safeguards. A separate table is not a separate failure domain.

The daemon stages request facts with the authorization batch, including
startup reconciliation, shared checkpoints and device edits. After the
outer commit, write them under the same store lock in separate transactions
of at most 128 events. Release a completed worker's reservation before
taking that lock so a concurrent drain can finish. On recording failure
the daemon logs one warning per store lifetime and continues attempting
new events. It does not reconstruct missing rows after restart.

Use `tangguardctl history [DEVICE]` with `--limit` (default 20, maximum
1,000), `--wide` and `--json`. Resolve a name to its current immutable
registration. Alternatively `--device-id` selects a specific registration
even after purge. Show newest first with UTC timestamps, annotate renames,
disablement and deletion at query time and expose historical and current
names separately in JSON. Name reuse never joins two histories. These
are operational facts, not the administrative log. Replay reads oldest
first after an exclusive cursor, from the same snapshot as its marker.
See [delivery and gaps](../protocol/observation.md).

## Opening and changing state

1. Require explicit offline initialization of a verified new volume. Keep an expected instance ID outside the state volume. On normal startup acquire an exclusive local instance lock and open existing metadata without create. Check identity, supported schema, integrity, foreign keys and registered inventory before serving. Missing or wrong volume, unreadable database, failed migration or second writer: refuse service. Never bootstrap from a directory listing.
2. The daemon alone owns operational writes and migrations. The local CLI submits typed operations via the [restricted Unix socket](administration.md). Explicit offline diagnostics require the same exclusive lock. Serialize administrative mutations, denial decisions and resets; recheck current eligibility under serialization. Reject stale expected revisions and duplicate aliases. A committed change advances the revision and records its audit outcome in the same transaction. Do not hold a database transaction while waiting for a worker or network peer.
3. Use local storage with working locking and sync semantics. Configure and verify SQLite `foreign_keys=ON`, `journal_mode=DELETE`, `synchronous=EXTRA` and `trusted_schema=OFF` on every applicable connection, including replacements. Keep extension loading disabled. Bound lock waits. Transactionally migrate a supported schema under the exclusive lock after backup; reject newer versions. Never discard a recovery journal to force startup.
4. On failed or uncertain writes, block affected recovery, report degradation and reconcile committed state before reuse. Never acknowledge a denial or clear operation before durable commit. An ambiguous response requires inspection by revision, not a blind inverse operation. If integrity cannot be localized, stop serving. Coalesce only eligible activity timestamps, never decisions or permit debits.

## Offline CLI

Use an existing, dedicated local installation directory with trusted ancestors, no symlinks and no group or other write access. Run as the intended data owner. Example for a **new disposable** installation:

```sh
install_dir=$(mktemp -d)
./bin/tangguardctl init "$install_dir"
./bin/tangguardctl storage inspect --offline "$install_dir" --json
./bin/tangguardctl storage check --offline "$install_dir"
```

`init [DIRECTORY] [--host-directory PATH] [--public-url ORIGIN] [--json]` defaults to the current directory. It accepts a new empty directory or a valid administrator-provided `config.yaml`. Existing configuration is never rewritten. The starter provides `manual` and `unattended` policies. `--public-url` sets `TANGGUARD_PUBLIC_URL` in `instance.env` (default: `http://127.0.0.1:9090`). For HTTPS supply YAML with trusted proxies. Review the [public URL](configuration.md#advertised-recovery-address) and port mapping before remote use. Both deployment options are incompatible with `--no-deployment`.

On fresh initialization the CLI also creates `instance.env` with `TANGGUARD_INSTANCE_ID`, `compose.yaml`, `quadlet/{rootless,system}/tangguard.container`, [host wrappers and completion scripts](administration.md#optional-shell-completion) in `shell/` and an offline `README.md`. `--no-deployment` omits all deployment files for externally managed installations. `--json` changes output only. Compose uses relative paths. For Quadlets pass the absolute host installation path with `--host-directory` when mounted at a different location; otherwise the CLI uses the absolute initialization directory. Use a clean, non-root path containing only ASCII letters, digits, `/`, `.`, `_` and `-`. No service is activated. The CLI writes deployment files exclusively under the installation lock after commissioning storage. On failure inspect the directory, including any incomplete files, and verify the identity offline before proceeding.

With no directory argument, `init` first checks the default admin socket. If present, it queries status using the normal same-UID checks. A running server returns `storage_busy` with guidance to use `tangguardctl status`; a mismatched pin or unsafe, unreachable or unhealthy endpoint also stops initialization. Only an absent socket allows automatic use of the working directory. An explicit directory always selects offline initialization with the normal storage locks.

Save the printed UUID independently; never derive the pin from mounted data during startup. A supplied pin prevents creating a new installation. Repeating offline initialization on healthy existing state returns `changed: false` without adding or replacing files, including a missing `instance.env`. Missing metadata in an existing `data/`, unexplained files on first use and interrupted staging require inspection, never automatic replacement.

`inspect` and `check` default to the daemon. Only `--offline` permits direct access. Both offline commands validate the stored schema and registered inventories without migration. An explicit argument names the installation **parent** of `data/`; without one they use the mounted `/var/lib/tangguard` directly. They require the exclusive lock, open SQLite read-only and refuse an outstanding journal. Never delete a journal to force access. A supplied pin must match. Without one these offline discovery commands report `identity_pinned: false`. CLI JSON v1 includes `schema_version`, `instance_id`, `database_schema`, `revision`, `initialized_at`, `sqlite_version`, `identity_pinned` and `changed` on success; on operational failure only `schema_version` and a stable `error` code. If output or sync fails after publication, inspect before retrying.

For native daemon startup, set `TANGGUARD_CONFIG` and `TANGGUARD_DATA_DIR` (the latter points **inside** the installation at `data/`) when overriding the default paths above. Set `TANGGUARD_INSTANCE_ID` to the independently recorded pin and run `tangguard` without arguments. The daemon never initializes. It binds the configured HTTP listener and administrative socket before migration and only starts serving after preflight. Failure of either listener stops both. `config validate` remains file-only.

## Schema 11 and provisional upgrades

Schema 11 adds [per-responder records](../../internal/storage/responders.go)
beside the shared review. Upgrade from schema 10 creates three empty
tables. Preserve existing deadlines, budgets, candidate and notice IDs,
denials, enrollment journal, history and revision. Never infer past
membership from today's YAML or copy a legacy acknowledgement to another
identity. Existing decisions without continuity evidence remain subject
to local control only. The daemon still refuses unsupported positive
remote work before promotion and at startup.

Schema 10 adds `backend_changes`, unique indexes on initial registration
IDs, client pins and enrollment keys, and an index for backend audit
events. Upgrading from schema 9 preserves the existing history stream,
positions, device inventory, interactions and revision. It does not
initialize PKI, generate credentials or infer enrollments from YAML.

Schema 9 adds `history_metadata`, `operational_events`, the
`history_device` index and `history_evictions`. Schema 8 upgrades
leave device and interaction tables intact. Fenced restore requires
an explicit audited stream rotation; merely reopening a copy cannot
distinguish it from a restart.

Schema 8 adds `devices.volumes` (1–255) and widens the permit and terminal
summary limits. Every existing registration starts at **one**, independent
of its former policy. Keep the original interaction budgets and deadlines
through migration. Reconcile against the new assignment before serving:
cancel incompatible pending requests and grants, retaining denials.

`data/`, `devices/` and `pki/` are private directories (0700); `state.lock` and `state.db` are single-link regular files (0600). Keep the persistent lock inode, including on restore. The lock is kernel-held, not a PID marker. The database has application ID `0x54474c31`, SQLite `user_version` 11, one UUIDv4 instance and a contiguous administrative event sequence from initialization at revision zero. Every successful administrative mutation advances the revision and appends its event together. A failed or uncertain commit closes the connection; reconcile under exclusive ownership. Never record recovery bodies.

The [provisional upgrade protocol](../decisions/0035-unattended-updates.md) uses filenames as the durable phase marker. While holding the instance lock, close the verified database cleanly and require no outstanding journal. `state.db` stays authoritative. Copy it to `provisional.db`, sync and compare a read-back SHA-256, validate and migrate the copy transactionally, and run target validation and local readiness before atomic rename and parent sync. Never promote a leftover candidate on restart. The next migration discards only abandoned candidate state, not the authoritative journal. No writes or forwards before finalization and reopening. Only daemon startup upgrades schemas 1–10 to 11, after binding the socket and checking JOSE support. Unknown schema versions are refused, never downgraded.

Schema 4 adds `purge_intents`. Migration tolerates missing keys on disabled devices for explicit cleanup, never unexplained trees. The daemon commits the intent together with `purge.start`, its revision and the optional audit comment. A SHA-256 digest binds the registration and generation inventory including the observed signing/exchange presence mask. Only then may it make the generation writable, unlink verified files and remove empty directories through directory-relative operations. Sync each parent and verify absence before a second transaction deletes the intent and registration and records `purge.done`. Creation history must resolve to a registration or an ordered start/completion pair.

Before admitting requests, resume durable intents. Already removed entries are expected; newly introduced keys are not. A local deletion failure leaves that device blocked, its name reserved and `storage check` degraded. Global integrity failures prevent startup. Offline diagnostics never resume deletion. This schema supports only generation 1 with one signing and one exchange key; any rotation extension must cover the entire retained inventory and drain workers before deleting keys.

Schema 3 adds `disabled_at` and `disabled_reason`. Existing disabled devices were disabled at creation; use their original creation timestamp and a null reason. Enabled rows require both fields to be null. Preserve all IDs, audit history, generation pointers, keys and revisions through migration.

`administrative_events.comment` holds the optional administrator-provided `--reason` separately from the fixed `reason` code. Prior schema 1 and 2 events migrate with null comments. Commit each comment with its event and mutation. Retain the history in local storage and coordinated backups; never copy comments to operational logs or backend messages.

Schema 2 adds a strict `devices` table. One row holds ID, unique name, enabled state, policy, canonical source list, generation `1`, shared creation time and both RFC 7638 SHA-256 thumbprints. Each registration has one create event. The generation directory (0500) contains only `ES512.jwk` and `ECMR.jwk` (0400). Validate the exact JOSE profile and derive the P-521 public point from each private scalar before trusting a thumbprint. Unreferenced device trees remain in place, excluded from every lookup and reported by `storage check`. On a damaged inventory local administration remains available for diagnosis.

## Key publication

Generate a complete new generation in a private staging directory on the same filesystem. Include all retained historical keys in the form expected by Tang. Validate types, permissions, thumbprints and exact inventory. Sync files and directory, rename to a fresh immutable generation and sync its parent (including newly created ancestors). Only then commit the registration, generation pointer and inventory together. A failed initial create exposes no endpoint. A failed rotation before commit leaves the old pointer authoritative. Quarantine unreferenced staging or final generations; never auto-adopt or delete them.

Resolve each worker against one committed, read-only generation. Keep old generations available to in-flight workers. Missing or inconsistent selected keys disable that device; do not generate replacements or fall back. Keep provisioning write authority separate from serving. A writable mount alone does not enforce this boundary. Do not retire historical keys based on age or lack of traffic: verify migration of every dependent binding and a current backup first.

## Precedence

Evaluate all applicable prohibitions before approval or unattended recovery:

- Invalid storage, absent or retired registration, local disable, suspension, invalid inventory, missing policy or source mismatch blocks recovery. Local policy defines the maximum permission. If future remote suspension is enabled, store it separately and require both local and remote restrictions to be lifted. A remote resume cannot undo a local suspension or revocation.
- Under [ADR-0041](../decisions/0041-source-scoped-decisions.md), explicit denial blocks the device's recovery from the exact denied IP across keys, source rule changes, aliases and policies. Clearing it does not lift other restrictions. Protected forwarding requires a matching live grant. For remote grants verify the original issuer and credential locally, [even while disconnected](../decisions/0050-committed-grant-continuity.md).
- Invalidate pending interactions and grants on applicable policy or permission changes. Serialize against final grant consumption; already forwarded work cannot be recalled. Apply the [restore rules](../deployment/backup-and-restore.md) before standby promotion.

## Server approval records

Schema 7 stores one `device_reviews` header per participating registration.
It holds the displayed version and, while candidates are pending, a stable
notice ID, attempt count, retry deadline and acknowledgement. Quiet devices
may retain the version alone. Purge removes the header. Migrating schemas
5 and 6 preserves the pending interaction ID as the notice ID, moves its
delivery fields to the header and seeds the review version from the highest
current target version. Copy target identities, original deadlines, spent
permits and decision attribution unchanged. Leave terminal summaries intact.

Schema 11 keeps one shared notice but uses `responder_delivery` for each
immutable recipient's attempts, next eligible UTC instant and acknowledgement.
Absence means zero attempts. Reserve before writing; never refund an
ambiguous write. Only a completed notification on the current session
permits acknowledgement. Retain progress through source churn, reconnect
and credential replacement. Remove it with the notice or registration.
The [storage adapter](../../internal/storage/delivery.go) does not send
frames or advance displayed versions. The old header counters are not
recipient progress.

`decision_origins` records the last decision per target: explicit local
origin or an issuing credential revision in `backend_changes`, plus
whether override was used. `decision_responders` records which immutable
registrations held response rights at that decision, including offline
ones. A reversal replaces both records in the decision transaction.
Partial debits retain them. Terminal transitions retire them. A retained
denial keeps its origin even when all reversal rights lapse.

Recheck current rights and require continuous membership before offering
a reversal. Only the original registration can reverse without override.
Startup can remove evidence after YAML changes but cannot recreate it.
Suspension, revocation and removal break continuity in the administrative
transaction. Resuming, restoring a role or reusing an alias cannot undo
that break. Session ownership, notification presentation and actions
remain in memory. These storage checks do not enable wire decisions.

`interactions` is keyed by device and interaction ID. Validate the complete
set per registration: up to eight distinct pending source/key pairs or one
grant, plus at most 64 exact-IP denials across keys. A denied address cannot
also have pending or approved work. Reserve `*` for a migrated device-wide
denial, which must stand alone until explicit local reconciliation. Bulk
clear commits one revision or rolls back every removal.

Store UTC instants with nine fractional digits,
durations in nanoseconds, canonical IPs and the immutable exchange thumbprint.
The binding identifies the installation, generation and resolved policy scope.
Validate the persisted record with the engine's own invariants. The
[SQLite adapter](../../internal/storage/authorization.go) accepts a trusted
scope resolver and clock. The daemon uses [host time](operations.md#host-time)
and a fresh runtime identity for the reserved `@local` authority. Startup
and provisional readiness reject unsupported positive work. Local grants
require actor `local`. Enforce stored denials regardless of issuer; audited
local clear needs no trusted clock. After restart require fresh eligible
demand before reversing a denial to approval.

Restore one engine per active device
after validating its complete review. Finish reading before reconciliation
writes on the pinned connection. Compare the durable review and affected
targets, then commit delivery changes, target updates, terminal outcomes
and applicable audit entries together. Reuse the outer transaction for
device edits, bulk clear and shared activity checkpoints. A membership
change invalidates stale actions, not the delivery budget of surviving
candidates. A delayed expiry must not replace a more recent terminal result.

`interaction_summaries` holds only the latest terminal outcome per device.
Keep interaction ID, final version, outcome, backend, decision attribution,
times and spent count. Never store source, key, session, action or usable
grant in a summary. Purge removes it with the registration. The adapter
replaces it on completion, suppresses it at age 24 hours or with uncertain
time, and prunes expired rows on startup and once a minute with trusted
time. Expiry uses the live deadline, including unflushed activity, rather
than cleanup time. If an outcome cannot be dated safely, remove the previous
summary instead of reporting stale status. This limit does not apply to
active denials or administrative audit records.

Serialize the store before the engine. A single one-second maintenance
tick checks quiet slots and flushes dirty activity in one transaction.
An empty dirty set needs no checkpoint transaction. Immediate changes
include dirty activity and remove the slot from the batch. Compare against
the durable preimage, including delivery state, before replacing a row.
In an immediate transaction an unchanged header can be checked without
rewriting it. For activity-only updates compare every persisted target
field, including scope, nullable values and the prior activity timestamps,
in the update predicate. Require exactly one match. Expiry and invalidation
in the same flush still follow the normal transition and summary rules.
On failed writes retire the owner and reconcile from SQLite. Flush under
exclusive ownership at graceful close and before a coordinated backup.

Use the same pinned SQLite writer. Key the current record by immutable
device ID, constrain its phase and scope, and check its interaction ID and
version on every transition. Deletion or replacement must make a late
checkpoint a no-op. No upsert from a retry, no action tokens, no per-POST
history. Keep record versions independent of the administrative revision:
routine activity, delivery and grant consumption must not invalidate CLI
edits or trigger a new backup requirement. Denials, resets and administrative
changes retain their existing audit and revision requirements.

Under [ADR-0039](../decisions/0039-authorization-continuity.md), only
worker admission can request a durable debit. Hold storage ownership from
registration lookup through reservation, generation verification, conditional
commit and final eligibility checks. A refusal before debit spends nothing.
A committed debit remains spent if the client disappears, startup intervenes
or the worker fails. On uncertainty, release this reservation and descriptor
before draining other workers and retiring the writer. Never forward on
ambiguity. Execute outside the transaction and storage lock; release the
lease after reaping the child.

## Indefinite denial across restarts

Commit device ID, interaction ID and version, decision UTC, backend and actor attribution, original scope, consumed count, revision and audit outcome atomically. Denial has no expiry column or timer. Persist changes even when revoking a partially consumed grant. Never let expiry cleanup, terminal history retention or a delayed checkpoint remove a denial.

Serialize the enabled-to-disabled transition against decisions and debit.
After draining workers, commit disablement, retirement of the current
interaction (including any denial), revision and audit outcome together.
Rollback leaves the previous denial intact. On uncertain commit block
recovery until reconciled. Preserve audit history and unrelated restrictions.
An enable operation on an already enabled device cannot clear a denial.

The device writer also serializes source edits and policy reassignment.
Cancel positive authority; retain denial with an advanced version and
require new matching activity. Renames, unchanged assignments and edits
to a disabled device's reason do not retire an interaction. When a device
edit affects an interaction, record the previous phase, outcome and spent
and revoked counts in the administrative event's reason code. Keep the
operator comment separate. Even after reassignment to unattended recovery,
admission checks explicit denial before reserving a recovery worker.

Apply [ADR-0040](../decisions/0040-reversible-decisions.md) under the same serialization. Audit each reversal with its expected version and result. Clear deletes only the denial; reapproval replaces it atomically with a checked grant. Never commit an intermediate unrestricted state. Separate displayed versions from internal write revisions so routine retries do not invalidate operator actions. Require new matching demand after restart; never derive eligibility from a restored last-seen timestamp.

A local store cannot detect every plausible clock error or a coherent rollback of itself. On restore compare with an independently retained trusted revision and administrative history. If freshness is unknown, isolate the replacement and reconcile missing restrictions before promotion. See [backup and restore](../deployment/backup-and-restore.md).
