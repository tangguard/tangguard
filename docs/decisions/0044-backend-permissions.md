# ADR-0044: Derive backend access from the device policy

Accepted design · 2026-12-22 · [RFC-008](https://github.com/tangguard/tangguard/issues/7)
· PERM-001, SEC-001

Completes [ADR-0012](0012-scoped-backend-permissions.md). Revises the
CLI-owned scopes in [ADR-0018](0018-persistent-operational-metadata.md)
and the blanket override requirement in [ADR-0040](0040-reversible-decisions.md).
This is the M4 design, not a feature of the published alphas.

## Context

An operator wants Home Assistant to approve laptop recoveries and report
recovery of its own host. The host must recover while Home Assistant is
offline. The laptop approver may need to see a pending request without
being entitled to the laptop's recovery history. Maintaining a second
device list for each backend would make policy changes hard to audit.

## Decision

The local administrator enrolls identities and assigns each device one
named policy. [YAML](../specifications/configuration.md#backend-access-m4-design)
defines that policy's optional **one responder** and **zero or more
observers**. Derive access per installation, immutable device ID and
authenticated backend ID. Enrollment alone grants no device access.
Roles add together **only on that device**. No wildcard, inherited
fleet permission or second CLI access list.

### Operation-by-device matrix

Each column describes the caller's relationship to the target device.
An unassigned backend has no access, including to its existence.
“Local” means the authenticated local administrator, subject to the
existing recovery checks. `allow_override` defaults to `false`.

| Operation | Observer only | Responder | Responder with `allow_override` | Local |
|---|---|---|---|---|
| Receive scoped recovery outcomes live and on catch-up | Yes | Only if also observer | Only if also observer | Local history planned |
| See active approval candidates, decision origin and permit progress | No | Yes | Yes | Yes |
| Acknowledge presentation; reconcile approval state | No | Yes | Yes | Local review, no acknowledgement |
| Approve one pending candidate or deny its exact IP | No | Yes | Yes | Yes |
| Reverse the current decision of this same responder | No | Yes | Yes | Yes |
| Reverse the current decision of the local CLI | No | No | Yes | Yes |
| Lift a denial from an earlier assignment | No | No | No | Clear only |
| Clear all denials; disable or enable the device | No | No | No | Yes |
| Change policy, sources, volume count, identities, trust or keys | No | No | No | Yes |

`approval.backend` grants `approval.read` and `approval.respond`.
`allow_override: true` adds `approval.override`. `observers` grants
`recovery.observe` independently, even on an unattended policy. None
grants general inventory (`device.read`), maintenance or management
access. Never expose a remote CLI.

### Which decisions can change?

Use the **last committed decision's origin**, not a supplied actor,
display name or connection ID. “Own” means the same immutable backend
within the same continuous responder assignment, even after reconnect.
Two people using one backend share that authority. A local reversal
makes the resulting decision local. A later remote change requires the
current version and, for a local decision, explicit override. A backend
cannot override another backend. A local-only decision made before the
responder was assigned is not delegated retroactively.

Reversal means denying the remaining permits of a live grant, clearing
one presented exact-IP denial without granting, or approving recent
matching denied demand. Require individual review, current eligibility,
original scope and the [source and budget rules](0041-source-scoped-decisions.md).
Never refund debits, extend a deadline, approve in advance, silently
select a competitor or reverse a terminal outcome. Only the local CLI
can clear an inherited restriction after scope changes.

The first valid commit for a displayed version wins, including races
with the CLI or a permit debit. Reject stale actions; return updated
state only if still authorized. Local authority is always available
under [ADR-0042](0042-local-recovery-decisions.md). To stop all recovery
irrespective of delegated override, **disable the device locally**.
No remote decision bypasses disablement, suspension, revocation, source
restrictions or clock checks.

### Enforce access at the server

1. Authenticate the registered certificate and current ready session.
   Resolve the device policy and pinned identities locally. Client
   capabilities, subscriptions, cursors and actor assertions never grant
   access. Do not disclose out-of-scope devices in errors or counts.
2. Check each target before presentation, delivery (including buffered
   events), acknowledgement and action. Require actual presentation on
   this session and the exact candidate and review version for decisions.
   Check each member of a group independently; groups cannot reverse
   decisions. Serialize changes with revocation, debit and local actions.
3. Recheck the issuing authority at consumption. On transport loss,
   suspend remote actions and that responder's grants. Keep collecting
   eligible local demand. Fresh readiness may resume valid work within
   original deadlines, without replaying decisions or acknowledged alerts.
   A suspended remote grant never becomes local. Local decisions and
   unattended recovery never wait for an observer or a responder.
4. Local suspension of a backend is **not** a transport outage. Persist
   the block, close its sessions and prevent reconnect until explicitly
   resumed locally. Revoke its unused grants and invalidate pending remote
   actions. Resumption requires fresh authentication and review; it cannot
   resurrect a grant. Revoked credentials remain invalid after resumption.
   Treat suspension as an interruption of observation for history access.
5. On committed scope loss stop delivery, discard queued data and retire
   affected actions immediately. On responder removal, revocation or
   credential invalidation retire affected remote authority and unused
   grants; invalidate affected request IDs. Close invalid sessions.
   Reject stale work even after re-enrollment. Keep denials. Loss of
   observation alone does not affect grants. Removing override blocks
   further local reversals and revokes unused authority dependent on it.
   Preserve independent local authority under the unchanged recovery policy.

### Observation is not control

Expose only scoped recovery facts: device ID and name, event identity,
original time, observed source, recovery mode, outcome and relevant
permit counts. Approval review gets the current interaction details it
needs, including reconciliation of recent terminal state, not a history
subscription. Never expose recovery bodies, keys, binding URLs, credentials,
administrative comments or actionable approval tokens in observer events.

Require continuous observer authorization from event creation through
delivery. Disconnect does not break assignment. Removal ends access;
adding or re-adding starts a new interval with no backfill across the
boundary. Recheck after restore. A replay is informational only. A
successful Tang response proves neither client receipt nor a distinct
volume unlock or boot. [RFC-013](https://github.com/tangguard/tangguard/issues/153)
will evaluate unified audit storage first and define retention, replay
and gaps. This decision requires no particular table or message format.

## Consequences

Changing a shared policy affects every assigned device. Review all
affected assignments before activation. A compromised observer can
learn recovery patterns; a compromised responder can authorize eligible
demand or persistently deny an IP. Delegate override only when that
backend should also be able to reverse a local recovery decision.
Revocation prevents future access but cannot retract delivered data.
