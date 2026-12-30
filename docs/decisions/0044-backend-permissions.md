# ADR-0044: Derive backend access from the device policy

Accepted design · 2026-12-22 · [RFC-008](https://github.com/tangguard/tangguard/issues/7)
· PERM-001, SEC-001

Completes [ADR-0012](0012-scoped-backend-permissions.md). Revises the
single responder in [ADR-0003](0003-explicit-recovery-policies.md),
CLI-owned scopes in [ADR-0018](0018-persistent-operational-metadata.md)
and the blanket override requirement in [ADR-0040](0040-reversible-decisions.md).
This is the M4 design, not a feature of the published alphas.

[ADR-0045](0045-observer-history.md) revises historical access and adds
the minimal observer inventory. Responder continuity rules still apply.
[ADR-0047](0047-observer-key-maintenance.md) supersedes the exclusion of
read-only Tang key maintenance advisories for observers below.
[ADR-0049](0049-confirmed-backend-access.md) replaces role pins with
confirmed alias-based enrollment. Registration identity still determines
decision ownership and responder continuity.

## Context

An operator wants Home Assistant to approve laptop recoveries and report
recovery of its own host. The host must recover while Home Assistant is
offline. The laptop approver may need to see a pending request without
being entitled to the laptop's recovery history. Maintaining a second
device list for each backend would make policy changes hard to audit.

## Decision

The local administrator enrolls identities and assigns each device one
named policy. [YAML](../specifications/configuration.md#backend-access-m4-design)
defines permissions in a `backends` mapping keyed by registered alias,
alongside the existing `approval` mapping. A policy can have **zero or
more responders and observers**. Derive access per installation, immutable device ID and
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
| Receive scoped inventory, recovery and request history | Yes | Only if also observer | Only if also observer | Local history planned |
| See active approval candidates, decision origin and permit progress | No | Yes | Yes | Yes |
| Acknowledge presentation; reconcile approval state | No | Yes | Yes | Local review, no acknowledgement |
| Approve one pending candidate or deny its exact IP | No | Yes | Yes | Yes |
| Reverse the current decision of this same responder | No | Yes | Yes | Yes |
| Reverse the current decision of another responder | No | No | Yes | Yes |
| Reverse the current decision of the local CLI | No | No | Yes | Yes |
| Lift a denial from an earlier assignment | No | No | No | Clear only |
| Clear all denials; disable or enable the device | No | No | No | Yes |
| Change policy, sources, volume count, identities, trust or keys | No | No | No | Yes |

Each backend starts with no permissions. `respond: true` grants
`approval.read` and `approval.respond` on a protected policy.
`allow_override: true` adds `approval.override`. `observe: true` grants
`recovery.observe` independently, even on an unattended policy. None
grants general inventory (`device.read`), maintenance or management
access. Never expose a remote CLI.

### One decision across multiple channels

Present the same pending interaction, candidates and review version to
each eligible responder. **Any one** can decide. There is no ordering,
quorum or separate permit budget per channel. The CLI remains available
even when all channels are offline.

Track delivery attempts, acknowledgement and presentation separately for
each responder. Slack acknowledging its notification cannot suppress Home
Assistant's alert. A slow or offline channel must not delay another.
After a decision, update all still-authorized responders, retire stale
actions and cancel obsolete retries. A responder returning after the
decision reconciles current state without alerting for resolved work.

For example, Slack approves the laptop. A simultaneous Home Assistant
denial for the old version fails, even with override permission. After
reviewing the new version, Home Assistant with override may deny the
unspent permits. Slack cannot undo that denial without its own override.

### Which decisions can change?

Use the **last committed decision's origin**, not a supplied actor,
display name or connection ID. “Own” means the same immutable backend
within the same continuous responder assignment, even after reconnect.
Two people using one backend share that authority. A local reversal
makes the resulting decision local. A later remote change requires the
current version and explicit override if the decision came from the
CLI or another responder. Require continuous authorization for the
target assignment since the decision. Adding a responder cannot give
it control over earlier decisions.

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
   invalidate only that session's actions and suspend that issuer's
   grants. Other responders can still decide pending work. Another
   connection cannot resume, adopt or duplicate a suspended grant.
   Fresh readiness of the original issuer may resume valid work within
   original deadlines, without replaying decisions or acknowledged alerts.
   A suspended remote grant never becomes local. Local decisions and
   unattended recovery never wait for an observer or a responder.
4. Local suspension of a backend is **not** a transport outage. Persist
   the block, close its sessions and prevent reconnect until explicitly
   resumed locally. Revoke its unused grants and invalidate pending remote
   actions. Resumption requires fresh authentication and review; it cannot
   resurrect a grant. Revoked credentials remain invalid after resumption.
   Block observation during suspension. On resumption check current rights.
5. On committed scope loss stop delivery, discard queued data and retire
   affected actions immediately. On responder removal, revocation or
   credential invalidation retire affected remote authority and unused
   grants; invalidate affected presentations without cancelling pending
   demand for other authorized responders. Close invalid sessions.
   Reject stale work even after re-enrollment. Keep denials. Loss of
   observation alone does not affect grants. Removing override blocks
   further cross-origin reversals and revokes unused authority dependent on it.
   Preserve independent local authority under the unchanged recovery policy.

### Observation is not control

Expose only scoped recovery facts: device ID and name, event identity,
original time, observed source, recovery mode, outcome and relevant
permit counts. Approval review gets the current interaction details it
needs, including reconciliation of recent terminal state, not a history
subscription. Never expose recovery bodies, keys, binding URLs, credentials,
administrative comments or actionable approval tokens in observer events.

Require current observation rights at delivery. Removal ends access;
adding or re-adding permits retrospective access to all retained events
for that immutable registration. Recheck after restore. A replay is informational only. A
successful Tang response proves neither client receipt nor a distinct
volume unlock or boot. See [inventory and replay](../protocol/observation.md).

## Consequences

Changing a shared policy affects every assigned device. Review all
affected assignments before activation. A compromised observer can
learn recovery patterns; a compromised responder can authorize eligible
demand or persistently deny an IP. Delegate override only when that
backend should also be able to reverse decisions by the CLI and its peers.
Revocation prevents future access but cannot retract delivered data.
