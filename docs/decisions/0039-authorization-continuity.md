# ADR-0039: Resume bounded server approvals after restart

Accepted design · 2026-12-18 · [TG-006](https://github.com/tangguard/tangguard/issues/14)
· Supersedes [ADR-0013](0013-ephemeral-authorization.md) and the server
state lifetime rules of [ADR-0018](0018-persistent-operational-metadata.md)
and [ADR-0035](0035-unattended-updates.md). Schema 4 has no such records.

[ADR-0040](0040-reversible-decisions.md) supersedes finality per interaction
ID and denial retention on explicit device disablement below. Finality is
per displayed version; debits remain irreversible.

## Context

Repeated approval prompts after unattended updates can train operators to
approve duplicates. Draining helps planned stops but cannot cover a crash,
reboot or an interaction pending for hours. A second runtime database on host
tmpfs would need separate mounts and would not survive a host reboot.

## Decision

Use the existing installation SQLite database and single writer. Treat the
last committed interaction as **suspended** on startup or transport loss.
Time keeps running. No protected forward, decision or delivery until the
same authorized backend registration authenticates in a fresh ready session
and the server revalidates the record. A connection is never itself consent.
An unattended policy retains no backend or clock dependency for this feature.

### One current record per device

- Scope by installation, immutable device and backend IDs, exact canonical
  source, exchange key, generation and effective authorization settings.
  Bind a random interaction ID (at least 128 bits) and a version for conditional
  transitions. Compare resolved policy, source set, timing, permissions and
  credential binding, not aliases or an unrelated global revision.
- Pending: preserve creation, last eligible activity, optional fixed cap,
  stable notification identity, dispatch attempts, next eligible attempt
  and acknowledgement. Commit before the first dispatch, reserve each attempt
  durably **before** sending, and commit acknowledgement before relying on it.
  A crash may lose an attempt. Never reset a budget on reconnect. Ambiguous
  delivery can repeat; use the same tag and bounded retries. There is no
  exactly-once guarantee across SQLite and a notification provider.
- A first valid decision atomically replaces pending state with a grant or
  audited denial. Commit before reporting acceptance. Never accept another
  decision for the resolved ID. Record approval time, original effective end
  (including any tighter negotiated cap) and unspent count. Keep the
  [120-second ceiling and ten-permit maximum](0031-protected-retry-window.md).
- Reserve capacity and verify inventory first. Recheck current scope, session,
  prohibitions, time and version under serialization. Commit the conditional
  decrement or final deletion before exactly one worker attempt. If eligibility
  or time lapses during commit, do not forward. Never refund, including after
  a crash between commit and execution. Do not retry an uncertain commit.
  Block and reconcile under exclusive ownership; fail closed on corruption.
- In the same transaction as disablement, revocation, scope loss, key or
  relevant assignment changes, invalidate affected positive state. Do not
  revive it on reversal. Reconcile YAML drift and obsolete records durably
  before service, including on upgrade. Credential expiry or replacement
  invalidates affected authority; transport loss alone does not. Retain
  denials independently. Never perform network or worker I/O in a transaction.

### Time and activity

Keep UTC timestamps for restart and elapsed deadlines while running. Charge
downtime and suspend time. Expire **before** refresh, resumption, decision or
debit, including equality. A matching eligible retry can update only unexpired
pending activity. No refresh during suspension. Neither a restart nor a
clock adjustment may lengthen a grant or restart the absolute pending cap.

At issuance and recovery require trustworthy server time with bounded error
for resumable authority. Store a conservative UTC end using the earliest
plausible event time plus its duration, shortened by any absolute bounds.
On resumption subtract the latest plausible current UTC, never exceeding
the original budget. For example, an end of 12:02:00 and an upper time of
12:01:17 leave at most 43 seconds. Check both elapsed and UTC limits in
service; use suspend-aware elapsed time on Linux. Preserve tighter bounds
across repeated restarts. Reject invalid ordering, overflow, regression
before recorded events, impossible durations and unknown error bounds.
Do not treat a running clock or merely reaching a systemd target as proof
of synchronization. Without trustworthy recovery time discard positive
state before reuse; isolate uncertain denials for reconciliation. Qualify
the host time evidence on supported deployments before enabling resumption.
Start with an operator-trusted synchronized host and read-only Linux
[`adjtimex` and `CLOCK_BOOTTIME`](../../experiments/TG-006-checkpoints/README.md#linux-time-evidence).
Reject syscall failure, unsynchronized/error status or unusable error bounds;
kernel estimates alone cannot authenticate the time source. Never add
clock-setting privileges. Use elapsed values only within one running process.
No new time service or boot-client clock is assumed.

Use one bounded dirty set and a shared one-second flush target for matching
activity only ([measurement](../../experiments/TG-006-checkpoints/README.md)).
Store the observed time, never flush time. Check version and pending state
at flush; a delayed batch cannot overwrite a decision or a new ID. Skip
empty batches. Flush on orderly stop and coordinated backup. A crash or
slow writer may lose recent activity and cause earlier expiry, never longer
authority. Keep bounded graceful drain; no handoff file or extension.

### Reconnect and recovery points

Keep sessions, queued frames, client actions, group windows, active workers,
HTTP bodies and raw event histories out of the database. On reconnect
invalidate all old session actions. Reconcile pending state by stable ID
with fresh session-scoped actions, silently updating the existing notification
or presenting it in the backend UI. An acknowledged interaction must not
alert again. Never replay a decision. A surviving grant needs no prompt.
This changes no Home Assistant backup contents or group lifetime.

Restore only a fenced installation with verified restrictions and time.
Never resume a backup's pending interaction without independent evidence it
is still current: an old pending row could predate a decision and is not
bounded by the grant TTL. Otherwise retire it and require fresh demand.
An unexpired committed grant in a very recent snapshot may already have
been spent since capture. Accept this residual replay risk **only within
its original window** and after all ordinary scope and readiness checks.
Do not restore known spent permits. No local database can detect every
coherent rollback of itself. Do not introduce an external counter service.

## Consequences

An ordinary restart preserves remaining permits, never replenishes them.
Backup rollback is a distinct, weaker guarantee: repeated rollback could
repeat forwards within the original window. Restrict archive access and
protect transient source and timing metadata like other private state.
Remove terminal rows promptly; deletion does not erase existing backups.
The [verification gates](../testing.md#activity-driven-approval-checks)
apply before shipping this design.
