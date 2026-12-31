# Acceptance and migration gates

Record versions, fixture topology, observed results and skipped checks. No production disks, keys, hosts or HA credentials in CI.

TG-005C (2026-12-18): the [runtime fixture](development.md#runtime-image)
passed on AMD64 with rootless Podman 5.8.11, Debian 13 Tang 15-2 and Clevis
20-1. Two loopback HTTP round trips preserved plaintext after replacement
and key restoration. Cross-device POSTs returned 404. A simulated trusted
proxy forwarded an allowed IPv6 address. In the fleet run, 100 distinct
registrations returned 200 in one batch (slowest 270 ms); 100 requests to
one device yielded five successes and 95 temporary refusals, followed by
successful decryption. Local cgroup limits were not enforced. See the later
[constrained HTTP run](#tg-019-server-qualification). Real proxy TLS
and boot qualification remain release gates.

| Requirements | Evidence required |
|---|---|
| DEV-001/002, TANG-001 | Two disposable bindings with distinct thumbprints; cross-device recovery fails. Restart and restore retain keys. Missing directory, partial provisioning and one crashed worker cannot select a fallback. |
| NET-001–004 | Run direct HTTP and separately reverse-proxied HTTPS with real Clevis over IPv4 and IPv6. Check source preservation, forged headers, noncanonical paths, unchanged body and no forwarding before approval. Test proxy bypass, route separation, unauthorized local socket access and unattended boot without PKI. |
| POL-001, AUTH-001–004 | Fake clock; hundreds of retries cause one notification. Race 100 requests for one permit. Test wrong source/key, NAT, expiry, denial, delivery ambiguity, stale updates, disconnect, late replay and downstream failure. |
| PKI-001, PROTO-001/002, PERM-001 | Real TLS sessions with untrusted, expired and revoked identities; wrong version, oversize messages, out-of-scope device, duplicate decision and stale session rejected. |
| CFG-001, STATE-001, CLI-001, OPS-001/002 | Invalid config fails startup. Simulate missing volume, isolated restore, revoked registrations and approval outage. Verify unattended recovery with no backend. |
| SEC-001–003 | Inspect sanitized logs and diagnostics. Verify lock-screen behavior and real actor/device fields on supported phones. |

When components exist, run Go tests with the race detector, vet, OCI build, Python async tests, HA integration tests and shared wire fixtures. Record installed Clevis, Dracut, Tang, JOSE, Podman, HA, phone and optional proxy versions. Compare repeated cold starts with the [RFC-006 boot lab](../experiments/RFC-006/README.md): measure IPv6 readiness, source and retry cadence under 403 and transient errors. Test manual unlock during denial and direct HTTP without trusted time or CA roots. For HTTPS test valid trust, missing or stale roots and out-of-validity clocks; require failure without downgrade. Test backend WSS independently using only private trust anchors.

## Backend identity checks

The [schema 11 tests](../internal/storage/responders_test.go) use
disposable enrolled identities and in-process session reservations.
Verify separate alert budgets and acknowledgements, retry spacing,
restart, stale presentations, alias reuse, partial consumption and
rollback on audit failure. Check decision ownership independently of
actor text and current override permission. Remove and restore a YAML
role across restarts; preserve the denial without restoring reversal
authority. Upgrade a schema 10 installation with pending and denied
targets. Reject malformed retry times, unknown recipients, mismatched
notices and origins on pending work. Remote decision tests at this
layer drive the trusted engine directly; wire delivery remains a separate gate.

The [schema 10 tests](../internal/storage/backends_test.go) use synthetic
public references. Verify failed and successful schema 9 promotion, retained
history and Tang keys, interrupted initialization, stale and competing
enrollments, suspension across revocation, explicit repair, removal and
fresh alias reuse. Reject repeated keys, pins and IDs. Inject a failed
audit insert, reopen and check the prior credential; reject a changed
alias inconsistent with the audit. Repeat with real issuance and TLS
when those paths are available.

Run the [TG-008 revision 4 corpus](protocol/transport.md#running-the-corpus)
in full CI. Replay the same raw inputs against each implementation before
claiming interoperability. The fixture runner models phase transitions;
it does not establish a TLS connection or measure timeout enforcement.

Repeat [observation](protocol/observation.md) with a 1,024-device
inventory, a stalled subscriber and independent responders. Compare
the actual inventory digest, persisted consumer checkpoints and replay
flags. Recover the observer host while it is offline; require delivery
on resume even when no previous event followed initialization. Interrupt
initial import, evict rows between pages, withdraw rights with writes
queued and rotate the stream on fenced restore. Confirm that replay
never enables consent or reveals historical device names.

Replay [protected reviews](protocol/approvals.md) against the shipping
server and clients. Force races between responders, the CLI, expiry,
debits and withdrawal. Verify one commit per version, no alert on silent
reconciliation and no use of expired controls. The compact maximum-count
fixture is 42,347 bytes with eight pending candidates, 64 denials, 255
volumes, long IPv6 addresses, full actor IDs and a terminal summary.
Check actual serializer sizes and stream a full fleet through a stalled
recipient without blocking another responder or recovery.

Repeat [RFC-014](../experiments/RFC-014/README.md) with the shipped
listener and real Python client. Require hybrid exchange and ML-DSA-65
through the full chain, including renewal and repair. Exercise classical
peers, incompatible TLS builds, process policy changes, a retired anchor
and an invalid staged pin. Verify no retry downgrades and no impact on
local or unattended recovery. Include both HA installation types and ARM64.

Repeat [RFC-003](../experiments/RFC-003/README.md) with the actual listener and async client. Exercise built-in and enterprise chains including intermediates, missing and unsuitable EKUs, system-only trust, incorrect SANs, unregistered leaves and replacement pins. Rotate roots in both directions. Revoke during pending and granted states; test exact expiry, permission changes, suspended registrations, stale timers after reconnect and cached TLS sessions. Confirm no decision or protected forward survives invalidation. Saturate the independent handshake budget and verify real unattended exchange still works. Check clock uncertainty disables bounded approvals without downgrading an existing decision.

## Maintenance and restored credentials

Use a fake clock immediately before and at the warning, due and historical review dates. Compare `device list`, `device inspect`, `device keys list`, their JSON and scoped status for protected and unattended policies. Verify default and custom intervals, opt-out, invalid durations, unknown dates, rename, policy changes, restored timestamps and overlapping generations. No warning changes successful exit codes, mutates inventory or blocks recovery.

For [ADR-0047](decisions/0047-observer-key-maintenance.md), give one backend
observation on A and response with override on B. Require only A's status
after readiness, including with a matching inventory tag and no event
subscription. Advance across a warning boundary without recovery traffic.
Check the tag and cursor stay unchanged. Remove observation with an update
queued: discard it and withdraw status. Check that neither an approval
message nor an unauthorized error discloses B's maintenance schedule.

Exercise [RFC-005](https://github.com/tangguard/home-assistant/issues/1) with a restored backend, duplicate and disconnected originals, retired pins and partial renewals. Confirm no prior decision can be replayed and no cross-installation cleanup occurs.

## Storage and standby checks

Repeat the [RFC-004 lab](../experiments/RFC-004/README.md) against the production writer. Inject faults around file and directory sync, metadata commit, migration, backup and reset. Check single-writer exclusion, missing mounts, invalid inventories, stale revisions and policy drift. Restore an authenticated encrypted backup on a fenced replacement. Test old and new bindings, denial and revocation. Reject promotion until missing changes are reconciled. Compare a snapshot immediately before debit with one after it: demonstrate the [bounded rollback risk](decisions/0039-authorization-continuity.md) and zero forwards at or after the original end. Reject stale pending rows without independent confirmation.

## Managed backend PKI acceptance (M4)

TG-009 4d: [lifecycle tests](../internal/backend/lifecycle_test.go)
check independent concurrent backends, setup and ready state, immediate
idle disconnect, fast suspend/resume, replacement, revocation, reactivation,
alias reuse and stalled close. Keep the old close outstanding while the
new session connects. [Storage tests](../internal/storage/backend_tls_test.go)
check delayed readiness, stale cleanup and writer loss.

Run `./scripts/dev session-check` to establish 64 distinct ready
registrations and require HTTP 503 for a 65th, then drain the listener.
The isolated cgroup includes the listener, all Go test clients and
disposable installation; the peak is not daemon-only RSS. Compilation
runs outside the measurement. Check the actual limits in the test log.

On Linux AMD64, the 4d runtime image and Home Assistant 2026.12.3's
packaged `aiohttp` completed four disposable loopback sessions with the
same registration and fresh session IDs. Verify `connecting` before
`ready`, then suspend the idle peer and require `access_lost` and 1008.
While suspended, unattended Clevis recovery and local denial followed by
approval worked. Resume, reconnect and restart the daemon. The approved
grant was consumed once after restart; a retry required fresh approval.
Recreate the container with the original storage and confirm disconnected
status before reconnecting. Normal shutdown returned 1000.

TG-009 4c: the [session tests](../internal/backend/session_test.go)
replay all 24 single-step current-pin client rejection cases in the
revision 4 foundation manifest over managed mTLS. Six valid greeting
inputs cover empty and full offers, observation, cache tags and the exact
size limit. Check empty selection, pinned identities, reconnect with a
fresh ID, wrong direction, repeated messages, suspension before readiness
and silent closure on peer errors. Use a virtual clock for the greeting
and readiness boundaries, including delayed writes and premature `ready`.
[Decoder tests](../internal/protocol/session_test.go) check syntax,
version and schema precedence, nested duplicates and depth.

On Linux AMD64 the 4c runtime image passed a disposable loopback probe
using Home Assistant 2026.12.3's packaged `aiohttp` 3.14.5. Offer all
three capabilities plus a cache tag, verify the paired identities and
empty selection, then send `ready`. Clevis decrypted an unattended test
payload while connected. The client answered the server's 30-second
Ping and stayed connected beyond its Pong deadline. A concurrent upgrade
returned 409, repeated `ready` failed with 1002, reconnect produced a
fresh ID, and a peer error received only Close. Duplicate JSON keys and
idle greeting timeout produced distinct errors followed by 1008.

TG-009 4b: the [wire tests](../internal/backend/transport_test.go) use
real managed mTLS and an independent masked frame peer. Check exact
upgrade and rejection, pin withdrawal during setup, duplicate exclusion,
reconnect, shutdown, fragment limits with interleaved controls, binary
and UTF-8 failures, writer ownership and both queue limits. The heartbeat
test runs an injected application with shortened intervals. It echoes
the first Ping correctly, then replays that Pong against the next Ping
and requires closure.

On Linux AMD64, pair a disposable client and run Home Assistant
2026.12.3's packaged `aiohttp` 3.14.5 against the runtime image over
isolated loopback. With private trust, IP SAN and client certificate,
the 4b probe observed 400 for offered compression, 101 with `tangguard.v1`,
409 on a duplicate, exact echo of eight opaque Ping bytes, Close 1013 on
the first greeting and Close 1008 after five seconds idle on reconnect.
This exercised the packaged library, not Home Assistant setup.

The [listener tests](../internal/backend/listener_test.go) check fresh
hybrid TLS, private trust, SAN, proof of possession, registration changes,
overload, stalled handshakes and shutdown. [Pin tests](../internal/storage/backend_tls_test.go)
cover validity boundaries and writer loss.

TG-009 4a, Linux AMD64, disposable Podman loopback: initialize a fresh
installation, pair a Python-generated ML-DSA-65 request via the CLI and
use only the returned CA and leaf with the originating key. The runtime
image with embedded Go 1.27.5 policy passed ten fresh TLS 1.3 handshakes
per interpreter: Python 3.13.18, 3.14.11 and 3.15.3 (OpenSSL 3.5.10),
and Home Assistant 2026.12.3's Python 3.14.10 (OpenSSL 3.5.9).
Require a clean TLS close, not just client handshake return. All rejected
missing credentials. Python 3.15 verified `X25519MLKEM768` and rejected
a P-256-only offer. Python 3.13 confirmed suspension, resume, replacement
and revocation without restarting the daemon.

Hold 16 idle TCP sockets on the backend port; check that a seventeenth
closes immediately. Real Clevis decrypted a disposable unattended payload
while all 16 remained open. This run did not qualify ARM64 execution,
enforced cgroup limits, WebSockets or Home Assistant setup.

[Lifecycle integration](../internal/storage/backend_lifecycle_test.go)
checks suspension across revocation and restart, fresh-key reactivation,
concurrent removal, preservation of a local grant, alias reuse, disabled
listener and failed audit rollback. [CLI safeguards](../cmd/tangguardctl/backend_lifecycle_test.go)
cover typed removal, default-No revocation, ID mismatch, dry runs and
JSON. The local socket fixture exercises all four commands after loss of
the disposable CA key.

[Pairing tests](../internal/storage/pair_test.go) reject changed requests,
aliases, operations, pins, policies, devices and credentials. Concurrent
commits of one preview yield one response. [CLI tests](../cmd/tangguardctl/pair_test.go)
exercise refusal, incomplete review, dry run, automated replacement,
output separation, file framing and generated wrappers with stand-in
engines. [Socket tests](../internal/admin/protocol_test.go) send a full
v1 request and reject replay after issuance.

[Local socket tests](../internal/admin/protocol_test.go) cover explicit
initialization, wrong installation pins, unchanged retries, missing keys,
unknown aliases and malformed commands. [Access tests](../internal/storage/pki_test.go)
check pre-enrollment, active, disabled-device, suspended and revoked
views, including empty policies. [CLI output](../cmd/tangguardctl/backend_test.go)
preserves explicit zero access in text and JSON.

[Profile and transfer tests](../internal/pki/credentials_test.go) exercise
the 36 public transfers, real ML-DSA-65 signatures, DNS and IP SANs,
key mismatch, requested extensions and validity boundaries.
[Storage integration](../internal/storage/pki_test.go) uses disposable
credentials and the real writer. Check fresh and repeated initialization,
replacement, stale revision, reuse, lost publication and failed issuance
audit. Refuse missing, corrupt, linked, permissive or extra files and
changed listener names without regenerating credentials.

The [pairing](protocol/pairing.md) and [maintenance](protocol/credentials.md)
fixtures check transfer limits, credential bindings, deadlines and
interrupted confirmation. Repeat the following
[RFC-007](decisions/0046-managed-backend-pki.md) checks with
disposable identities and controlled clocks. [RFC-003](research/RFC-003.md)
tested manual issuance, not automatic maintenance.

- Initialize fresh and existing installations, repeat initialization,
  disable and re-enable WSS, and interrupt publication. Never silently
  recreate missing keys. Check worker isolation and backup completeness.
- Check both envelope checksums against shared vectors. Reject truncation,
  edits and missing checksums before registration or credential storage.
  Recomputed checksums must not bypass CSR, identity or certificate checks.
- In Home Assistant exercise default and custom aliases, invalid shell
  characters, back navigation and copying the command without edits.
  Reject a mismatched response alias. Retry a bad paste with the original
  key; discard uncommitted keys on cancellation. Verify only repair
  generates `--replace` with the existing alias.
- Pair a Python client through both copied envelopes. Reject malformed
  CSRs, privileged extensions, duplicate enrollment, mismatched key,
  unexpected identity, wrong hostname and stale response. Verify operator
  checks for substituted transfers. No unauthenticated bootstrap route,
  private keys in output or implicit permissions.
- Rotate keys with no device roles and with an active grant. Exercise
  disconnect, restart, duplicate CSR, failed client read-back and lost
  confirmation at each transition. Race revocation and replacement with
  renewal. Check one live session, pin retirement, bounded overlap,
  original deadlines, independent local authority and no grant transfer.
- Cross leaf and CA deadlines, including startup with an expired server
  leaf, offline clients missing rollover, interrupted dual trust and
  rollback of a backup. Require explicit repair for expired client trust
  or compromise. Preserve unattended and local recovery during PKI outages.
- Verify Home Assistant repair, durable credential reload, stable entities
  and per-device cursors across renewal. Check redaction and bounded retries.

## Backend permission acceptance (M4)

Exercise every cell of the [RFC-008 matrix](decisions/0044-backend-permissions.md#operation-by-device-matrix)
in TG-008 fixtures and TG-009 integration tests. These are requirements,
not results from the standalone alphas.

- Use the same backend as responder on A, observer on B, both on C and
  neither on D. Test multiple observers and local-only approval. Reject
  duplicate aliases, unknown flags, empty grants, non-boolean values,
  override without response, response on unattended policies, the old
  `approval.backend` field and new missing assignments without partial
  activation. Check the [permission matrix and registration lifecycle](../internal/config/access_test.go)
  and [local approval with unenrolled responders](../internal/storage/requests_test.go).
  Remove an existing policy and verify only
  affected devices lose access. Check restart cancellation, revocation,
  denial retention and fresh demand after repair as in
  [TestMissingPolicyRestart](../internal/storage/missing_policy_test.go).
  Verify an enrolled but unassigned identity
  cannot enumerate devices. Reject forged actor, device and capability
  claims, group expansion, management requests and cross-installation IDs.
- Assign both recovery modes before enrolling the configured alias. Verify
  local approval, unattended recovery and zero effective remote access.
  Compare `backend access` text and JSON with pairing previews, including
  empty policies, disabled devices, history disclosure and local override.
  Confirm activation without reassignment. Change YAML and device policy
  independently and verify access follows each activation without repair.
- Exercise decline, blank input, EOF, no terminal, dry run and explicit
  `--yes`. Keep stdout clean for file transfer. Change the CSR, assignment,
  permissions or registration between preview and commit; reject stale
  confirmation without issuance. Check recovery proceeds during the prompt.
- Repair a credential, then separately remove and re-enroll the same alias.
  Only repair preserves the ID. Require fresh confirmation and presentation.
  Verify no transfer of old actions, grants, decision ownership, delivery
  progress or checkpoints to the new ID, even with override. Preserve
  denials and apply current observation rights to retained history.
- Give Home Assistant all three flags and Slack only `respond`. Acknowledge
  one notification and fail the other. Verify independent attempt budgets
  through restart, no duplicate acknowledged alerts and no history for
  Slack. Race both approvals and then approval against denial. Require one
  commit per version, one grant budget and fresh actions on both channels.
  Home Assistant may reverse Slack's decision after review, not vice versa.
- Disconnect a responder before and after it issues a grant. Another can
  decide pending requests but cannot adopt that grant. Verify neither
  disconnect suspends it. Revoke one responder without disabling
  the other or transferring the revoked authority.
- Race two source candidates, a CLI decision, a remote reversal and the
  last permit debit. Only the current version and presented target may
  change. Test both reversal directions and single-source clear. Repeat
  after a local reversal with override off and on. Reject bulk clear,
  advance approval, lost scope, disabled devices and spent permit refunds.
- Disconnect and restart during a grant. Consume remaining permits before
  reconnect within the original deadline. Reject stale session actions.
  Suspend or revoke with messages queued; reject old actions and
  unconfirmed replacements. Verify denial survives. Removing observation alone must
  neither revoke a grant nor stall recovery.
- Boot a disposable unattended host with its observer offline. On reconnect
  reconcile authorized outcomes, never actions. Permit retained history
  from before assignment and across removal/re-addition only while
  currently authorized. Stop queued delivery on withdrawal.
  Check no secrets or administrative comments appear in live or replayed
  events. A responder without observation gets no recovery history.

## Observer history acceptance (M4–M6)

Use disposable fixtures only. The [recording tests](../internal/storage/recording_test.go)
cover partial and final debits, competing retries, renames, unattended
outcomes, delayed expiry and recovery after an aborted history write.
The [local decision tests](../internal/storage/requests_test.go) check
reversals, cancellation, stale selectors and audit rollback. The
[crash fixture](../internal/storage/continuity_test.go) kills the writer
during history commit after the last debit. `./scripts/test-worker`
also interrupts after a real confined Tang response, before recording it.
Neither interruption may refund a permit or synthesize success.

[Local history tests](../internal/storage/history_test.go) cover selection
after purge and name reuse, bounded reads and usage after eviction.
`./scripts/dev runtime-check` compares the CLI's default page with status,
checks the recovery listener rejects the administration route and verifies
the protected event sequence across restart with disposable Clevis clients.

### TG-019 server qualification

On 2026-12-27 the [hosted AMD64 Docker run](https://github.com/tangguard/tangguard/actions/runs/52081917262/job/161040938050)
verified cgroup v2 limits of one CPU and 256 MiB on the server container
before the [fleet test](development.md#runtime-image). With a 32 KiB
history budget, concurrent history reads and 100 distinct unattended
registrations, the three waves produced:

| Wave | First attempt HTTP 200 | HTTP 503, all succeeded on next attempt | Slowest first-batch transfer |
|---|---:|---:|---:|
| 1 | 79 | 21 | 508 ms |
| 2 | 99 | 1 | 661 ms |
| 3 | 93 | 7 | 608 ms |

All 300 successes had exactly one corresponding outcome when checked at
the end of their wave. After eviction, 173 events occupied 32,658 logical
bytes. Peak server cgroup memory was 24,809,472 bytes (23.7 MiB). A real
Clevis decryption succeeded after the probes. The full retained page
matched across replacement and `storage check` passed. This measures
bounded retries on loopback, not a guarantee of first-attempt availability,
simultaneous boots or timing on a particular operator's storage.

Local disposable AMD64 Podman checks:

- The [stalled reader](../internal/admin/history_test.go) blocked a history
  response write. A protected POST and local denial committed and evicted
  rows before the reader resumed with its original snapshot.
- [Writer faults](../internal/storage/history_fault_test.go) capped the
  disposable SQLite database with `max_page_count` and separately failed
  history commit and rollback after the last debit. The uncertain writer
  retired, and reopening preserved the committed prefix and spent permit.
  This tests database exhaustion, not host filesystem or journal exhaustion.
  A [recoverable history error](../internal/storage/recording_test.go)
  instead reported degradation and allowed later recording.
- `TestHistoryRollingWindow` compared two device cursors and retained bytes
  against an independent suffix over 512 appends at 1 KiB. Local append
  times including eviction were 0.91 ms median, 1.52 ms p95, 2.64 ms maximum
  in one non-race run without enforced cgroup limits. These are observations,
  not thresholds.

### Integrated qualification targets

Full [ADR-0045](decisions/0045-observer-history.md) qualification targets:

- **Storage and CLI:** migrate a populated schema 8 store. Compare every
  administrative revision, summary, denial and binding before and after.
  Record unattended and protected outcomes with no observers. Exercise all
  `requests.*` transitions, retries, last debit followed by worker failure,
  and crash points between authorization, worker result and event commit.
  Verify local filtering, JSON, privacy and absence of fabricated success.
- **Retention:** test exact byte boundaries with variable-length UTF-8,
  invalid units, undersized budgets, overflow, shrink, restart, empty
  history, stale counters and eviction during replay. Advance time past
  30 days without eviction. Fault-inject a full disk, failed rollback and
  slow subscribers. Measure bounded cleanup, writer latency, memory and
  recovery availability at 1 vCPU / 256 MiB with 100 simultaneous devices.
- **Protocol and Python:** test empty, matching and stale caches at 1,024
  registrations. A match skips all snapshot frames and the completion
  marker, even after recovery activity. One offline rename, disable,
  purge or effective permission change requires full replacement. Test
  hidden changes, foreign tags, duplicate IDs, disconnect mid-snapshot,
  concurrent withdrawal and queue overflow. Verify live updates invalidate
  the tag without resetting device cursors and force replacement on reconnect.
  Verify correct entities before readiness and no unauthorized disclosure.
- **Replay:** mix `0`, `null` and saved positions in one subscription batch.
  Import a newly visible device without rewinding others. Test independent
  unsubscribe, duplicate IDs, bounded batches, unknown and unauthorized
  targets, two observers at different offsets and ordered delivery per
  device. Evict only A: a saved zero on A detects loss, B sees no gap.
  Test equality at the eviction boundary, mid-page eviction, revoked access,
  concurrent inserts and reconnect mid-page. Crash after handling but
  before checkpoint; deduplicate repeats. Reject foreign, future and
  restored-stream cursors even after numeric catch-up.
- **Home Assistant:** initialize with no live event, save the welcome
  position per device, stop HA, recover its host unattended, then reconnect.
  Also recover a newly visible device between `device.added` and subscription. Expect
  one logical recovery notification with the original time. Check optional
  historical import without old notifications. Miss an inventory withdrawal
  while offline and verify removal on reconnect. No history replay may
  create approval actions, overwrite current entities or imply boot success.

## Activity-driven approval checks

See the [Fedora 45 boot trials](research/fedora45.md) for early and late
volume activation, HTTPS trust, permit exhaustion and console fallback.

For [ADR-0043](decisions/0043-device-volumes.md), `TestVolumeChangeAndMigration`
checks a partially consumed grant and a separate denial across a device edit
and a schema 7 upgrade. `TestMaximumPermitBudget` checks the final debit and
durable terminal summary at 255. This tests accounting, not the throughput
of a 255-volume boot.

For [ADR-0041](decisions/0041-source-scoped-decisions.md), test two IPs
in the same AS. Deny one across keys; approve the other for just one key.
Verify that competing candidates expire independently, stale single-source
actions fail, and new addresses cannot bypass notification limits. Test
offline review without ASN data and with misleading labels. Verify legacy
denials cannot silently lose scope during migration. Schema 6 tests cover
legacy reconciliation, independent IPv4 and IPv6 denials, selective and
bulk clear, rollback on the second removal and a full denial set alongside
a live grant. Network labels remain a frontend acceptance gate.

TG-006C.3c uses a conditional in-memory batch writer and fake clock in
`internal/authorization/device_test.go`. Race two presented approvals;
require one grant and atomic retirement of competitors. Exercise stale
shortcuts, denial across keys, fresh presentation after restart, shared
delivery retries, failed selection and dispatch, late debit, independent
deadlines and rejection of a ninth candidate without eviction. SQLite
batch integration is exercised below; resource qualification remains separate.

TG-006C.3d.1 reconstructs schema 6 in disposable installations. Verify
that a failed daemon readiness check keeps the old database authoritative.
With a test readiness callback, migrate an acknowledged request and a
partially spent grant separately, each alongside a denial and a terminal
summary. Compare full records after reopening. Verify schema 5 device-wide
scope and schema 7 rejection of conflicting targets, orphan notices and
malformed retry times. These fixtures do not qualify production resumption.

TG-006C.3d.2 uses real SQLite and an injected clock and session resolver
in `internal/storage/device_batch_test.go`. Reopen after independent expiry,
race approval against another selection or denial, and abort competitor
removal after writing a grant. Require rollback of both the review and
targets. Change delivery progress without changing the displayed version
and reject the stale write. Flush delayed activity after selection, then
reopen to check that cancelled candidates stay retired. Check selective
clear, assignment invalidation and disablement alongside outstanding work.

TG-006C.3d.3 checks compact fleet counts and detailed inspection across
rename, independent denials, restart, suspension, selection and consumption.
Verify that denial demand goes inactive without a new request, and that
the socket preserves empty arrays. Test CLI text and JSON separately from
internal action data. Bound the encoded 1,024-device listing with long
prefixes and escaped reasons against the 8 MiB client response limit.

TG-006C.3e.1 adds an [opt-in resource lab](../experiments/TG-006-resources/README.md).
Repeat the paced burst, saturation, migration and diskless VM trials after
changes to review representation or checkpointing. Record effective limits,
memory peaks and failures alongside [the baseline](research/TG-006-resources.md).
Minimum-host qualification remains open until the combined service fits.

TG-006C.3e.2a compares observation-only retries against full caller
snapshots. Retain an old presentation across retries and checkpoints,
then mutate its targets: the presentation must not change under the
caller, and caller changes must not affect cached restrictions. Reopen
and check identity, activity, suspension and denial enforcement.

TG-006C.3e.2b.1 restores compact denials with different actors, historical
keys, policy bindings and spent budgets. Exercise a dirty timestamp across
quiet checks, checkpoint, independent inactivity and session replacement.
Fail a bulk clearance and verify the blocked engine cannot admit work.
Include the `varied` and `recent` resource profiles: repeated labels alone
hide the cost of distinct historical metadata, and idle denials alone miss
the cost of a full activity checkpoint.

TG-006C.3e.2c.1 changes durable activity, delivery progress, policy,
deadline, denial attribution, scope or consumed permits without changing
displayed versions. Require the checkpoint to reject each mismatch and a
missing row, roll back the batch and retire the owner. Expire one candidate
while checkpointing another in the same review; reopen and verify both
the terminal timestamp and surviving deadline at nanosecond precision.

The disposable [Clevis client](../scripts/clevis/Containerfile) pins the
Debian 13 build of source `clevis 20-1` for each native architecture.
[The first private rehearsal](https://github.com/tangguard/tangguard/actions/runs/50540682328)
completed the AMD64 build but ARM64 required the `+b1` binary rebuild.
Verify both native jobs before promoting a candidate.

TG-007: `./scripts/dev runtime-check` exercises the Unix socket CLI and
confined worker with disposable Clevis plaintext. Require 100 pending POSTs
to return 403 with a stable selector, verify local denial and approval in
the log, restart, decrypt once and confirm a further retry needs a new
decision. Storage tests cover competing sources, stale IDs, expiry,
concurrent decisions, damaged inventory and audit rollback.

TG-006C.4 uses disposable registrations and an injected protected assignment
at the storage admission boundary. Race 100 callers for one permit. Check
the committed summary before execution, preserve partial budgets across
reopen, and race disablement and denial against consumption. Test changed
scope, wrong key and source, capacity, broken inventory and cancellation.
Move expiry and disconnect across commit. Expiry blocks forwarding;
disconnect alone permits it on either side of the debit. Force a deferred SQLite constraint
failure with another worker active; require drain without self-deadlock,
no forwarding and reconciliation on reopen.

Run `./scripts/test-worker` with the disposable RFC-001 image. In addition
to the unattended Clevis round trip, `TestProtectedWorkerFixture` sends
the winning prepared request with the simulated issuer offline to the confined Tang executable and requires
HTTP 200 with a JWK response. Reopen and reject reuse. Protected HTTP
orchestration and backend authentication are separate integration gates.

Repeat across disconnect, process death, planned container replacement and
host reboot. Require zero protected forwards without a valid matching grant.
Revalidate a committed grant without a session. Reconcile one acknowledged interaction without a second
alert. Reject old actions and stale acknowledgements. Crash before and after
attempt reservation, acknowledgement, decision and debit commits. Verify
remaining permits, no refund, no replenished delivery budget and no fresh
TTL. Race a delayed activity batch against expiry, decision, disablement
and recreation. Loss of dirty activity may only shorten the interaction.
Test suspend, UTC jumps, repeated restarts, invalid clock evidence,
credential changes and tighter group deadlines. Confirm unrelated unattended
recovery remains independent of backend and clock availability.

Use a fake clock and independent interactions. Confirm one ID and one acknowledged notification across 24 hours of matching retries; separately approve after 12 hours and consume exactly once within 120 seconds. With both fields omitted, test just before and exactly at each 120-second deadline: inactivity from last matching activity, grant expiry from approval. Expire before refresh, decision or consumption. Test a configured absolute cap despite activity and fresh IDs after expiry. Invalid or mismatched traffic cannot extend a request. Bound failed dispatch attempts and notification churn across gaps and reconnects.

TG-006B exercises these transitions in `internal/authorization` using a
fake clock and conditional in-memory writer. `./scripts/dev check` includes
the 100-way debit race, competing decisions, lost commit responses on both
sides of a write, and restart from the last committed record.

TG-006D exercises the pinned SQLite writer in `TestAuthorizationCrash`.
The 19 ordinary cases kill the child with SIGKILL inside SQLite's commit
hook or after dispatch, acknowledgement, approval, denial, reversal,
partial or final debit, disablement and checkpoint, plus one unflushed
retry. Reopen after 45 simulated seconds. Confirm committed budgets and
deadlines, rollback of uncommitted changes, silent acknowledgement and
rejection of the previous session. `./scripts/test-worker` adds a kill
after a confined Tang HTTP 200 but before releasing the lease. The final
permit remained spent. `TestReviewMigration` covers the schema 6 upgrade.

`TestFencedSnapshots` restores closed database copies with unchanged keys
and the original owner stopped. The injected resolver withholds eligibility
for unverified pending or known-spent state. Without this independent
evidence a pre-debit copy admitted a retry at +119 seconds; at +120 it
refused. A post-debit copy, unusable time and UTC before the recorded
event also refused. Full backup tooling and promotion remain TG-010 work.

The [lifecycle lab](../experiments/TG-006-resources/README.md#authorization-across-replacement-and-reboot)
used Linux host time, injected backend readiness and a two-permit grant.
On AMD64, replacement containers consumed the second permit 103 ms after
approval; across two 1-vCPU / 256-MiB guest boots it took 3.573 s. Both
preserved the deadline and rejected reuse. No guest OOM kills occurred.
This tests storage admission; protected HTTP delivery, authenticated
sessions and the supported platform matrix have separate gates.

TG-006C.1 uses disposable SQLite installations in `internal/storage` to
exercise upgrades from schemas 1–4, preservation of identity and keys,
empty authorization tables after migration, invalid deadlines, single-row
limits, isolation of terminal summaries and cleanup on purge.

TG-006C.2 exercises the SQLite adapter with a fake clock and scope resolver
in `internal/storage/authorization_test.go`. Reopen the installation after
acknowledgement, partial debit, denial and final consumption. Abort the
second checkpoint in a two-device batch, abort a terminal summary insert,
and fail a deferred constraint at decision commit. Check rollback and
exclusive reopening, scope drift, exact summary expiry, replacement and
unchanged administrative revision for routine activity. These are storage
tests; no external backend, network worker or production clock is involved.

TG-006C.3 exercises failed disable rollback, reason edits, partial grants,
stale actions, unattended reassignment under a denial and local clear
after restart without a backend. Race clear against reapproval: either
clear retires the ID, or approval wins and clear is a no-op. Check CLI
text and JSON, summary expiry and omission of action identifiers.

Verify indefinite denial across 120 seconds of inactivity, days of retries,
restarts, clock jumps, renames, source and policy changes and key rotation. Expect
no prompts, including on renewed activity. Check advertisements separately.
Require fresh matching demand for reapproval; reject an old action after
the gap, wrong source/key, missing override permission and replaced session.
Race two frontends on one version, then deliberately reverse the winner
using the new version. Race denial against final debit. After one of three
permits is spent, deny and reapprove: at most two remain. Check uncertain
commits, restoration and concurrent local and remote clear. Neither clear
nor dismissal grants access. Check silent updates, bounded summaries,
observation without authority and unattended operation without subscribers.

Disable from idle, pending, suspended, approved, partially consumed and
denied states. Verify atomic cancellation and denial removal, CLI and JSON
outcomes, preserved audit reasons and no duplicate reset on reason edits.
Roll back a failed disable and verify denial remains. After committed
disablement restart and re-enable: reject stale actions and checkpoints,
preserve independent restrictions, require a new ID and approval for
protected recovery, and test the next unattended POST under current policy.

## Independent recovery paths

Repeat the [dual-slot fixture](../experiments/RFC-012/README.md) with two disposable server instances. Prove each slot alone, manual recovery, independent denial, one-sided rotation and replacement. Measure time to B with A refusing, dropping packets or stalling. Test two backend sessions with colliding local IDs and delayed terminal events. Do not accept one successful boot as evidence for both slots.

Compare explicit 30-second controls with omitted (120-second) defaults under a silent B. In separate trials approve A at +5 and +60 seconds; a matching retry at +77 seconds should consume the default grant once without another prompt. Repeat the gap on a single server with the backend session intact. Verify a lost response after debit cannot reuse the grant. Separately exercise explicit Home Assistant groups, mapped IPv4 normalization, native family mismatch, session invalidation, partial results and a late member whose grant must end by the original deadline.

## Operator-only migration plan

1. Inventory original key volume, signing thumbprints, keyslots, boot dependencies and URLs. Test manual passphrases; protect and verify header and key backups.
2. Validate disposable bindings with trusted advertisements. Confirm protected denial, approval, permit exhaustion and unattended boot during an integration outage. Include simultaneous cold start.
3. Keep the original Tang service running alongside TangGuard. Provision fresh keys and a device-specific URL for each device, including unattended hosts. See [ADR-0022](decisions/0022-parallel-bindings.md).
4. Add a new binding in a free slot on a test device. Test that exact slot or isolate the old endpoint temporarily. A successful boot with both reachable proves nothing about which binding worked.
5. After verification remove only the superseded automatic slot, rebuild boot artifacts where required and retest. Retire old infrastructure last. Roll back via manual recovery, never automatic policy relaxation. Restoring an old header may re-enable old bindings.
