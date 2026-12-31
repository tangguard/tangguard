# ADR-0050: Honor committed approvals while the responder is offline

Accepted design · 2026-12-31 · [TG-009](https://github.com/tangguard/tangguard/issues/17)

Revises the remote grant readiness rules in [ADR-0039](0039-authorization-continuity.md),
[ADR-0042](0042-local-recovery-decisions.md) and [ADR-0044](0044-backend-permissions.md).

## Context

The responder can lose its connection after approval but before Clevis
retries, including between volumes. Waiting for reconnection can strand
a partially unlocked host. A heartbeat proves neither continued human
consent nor that a reversal will reach the server.

## Decision

Require a freshly authenticated, ready session and current presentation
for remote decisions and reversals. Disconnect invalidates those controls
immediately. A decision counts only when durably committed, even if the
result never arrives. Reconcile on reconnect; never replay a decision.

Only a matching recovery request can spend the grant. After transport loss
or ordinary daemon restart, revalidate locally without waiting for a peer.
Bind the grant to the original registration and credential. Check current
eligibility, including credential validity, continuous response rights,
device, policy, source, key, time and remaining permits. Fail closed if
these checks cannot be completed. Preserve the original deadline, any
tighter cap and every debit. A reconnect grants nothing.

Administrative suspension, revocation, credential replacement or expiry,
loss of response rights and device disablement retire affected unused
authority. Resume cannot resurrect it. Preserve denials independently.
Backup [restore and fencing](../deployment/backup-and-restore.md) still
require separate reconciliation; a restored snapshot is not a restart.

## Consequences

An outage, including deliberate interruption, can prevent a remote reversal
from arriving before a matching retry. We accept that risk within the
original scope, permit budget and maximum 120 seconds from approval.
Operators must use a local denial, suspension or disablement to stop
remaining recovery during an outage. Disconnecting a client is not a
revocation mechanism. Already forwarded exchanges cannot be recalled.
