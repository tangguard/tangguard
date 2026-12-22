# ADR-0040: Versioned decisions and indefinite denial

Accepted design · 2026-12-18 · [TG-006](https://github.com/tangguard/tangguard/issues/14)
· Replaces the denial timer and local-only reset in ADR-0018/0025/0031 and
the one-decision-per-ID rule in [ADR-0039](0039-authorization-continuity.md).
Protected recovery is not available in schema 4.

[ADR-0041](0041-source-scoped-decisions.md) supersedes device-wide denial
and the single pending target below. Versioned decisions and explicit local
disablement remain in force.
[ADR-0044](0044-backend-permissions.md) narrows the remote override
requirement below to reversals of decisions by the CLI or another responder.

## Context

A timed denial can prompt again while an operator still wants recovery
blocked. A short gap in retries is not consent. Conversely, requiring shell
access to correct a mistaken tap is unnecessary when an authorized operator
can review the current request. Different frontends may display different
versions of the same interaction.

## Decision

Keep the interaction ID stable through approval, partial consumption and
denial. Require the exact displayed version, current session, device scope
and permission for every change. The first commit **per version** wins.
Stale or duplicate actions have no effect; return current authorized status
and require a new explicit action. Never resubmit automatically. Only a
new pending interaction causes a new approval alert.

### A denial has no deadline

Denial blocks all recovery POSTs for this immutable device, including
different sources, other exchange keys and later unattended assignments.
It does not block permitted advertisements. Preserve it across inactivity,
restarts, backend outages, renames, source or policy edits and key rotation.
No clock, timer, reminder or denial-specific rate limiter can lift it.
Keep ordinary resource and new-interaction limits independent.

- **Deny** an outstanding grant to revoke every unspent permit. Serialize
  with debit. Already committed permits cannot be recalled or refunded.
  Final consumption and grant expiry are terminal, not reversible.
- **Clear denial** ends the interaction without granting, forwarding or
  replaying demand. The next eligible POST follows current policy. Keep
  the audited local CLI operation available even without a backend.
- **Approve while denied** requires a deliberate override for the original
  protected scope and recent otherwise eligible matching demand. Recheck
  device, policy, source, key, backend, permission, time and activity at
  commit. Atomically replace denial with a fresh bounded grant; only a
  subsequent matching POST may spend it. Keep prior debits: if one of
  three permits was spent, at most two remain. Never silently renew a
  negotiated group deadline; require separate fresh consent after its cap.

Use the effective inactivity interval (default 120 seconds) solely to
decide whether demand is recent enough for this action. At equality retire
the approval action **before** observing a retry. A later matching POST
creates a fresh actionable version, not a notification. Coalesce ordinary
last-seen updates without changing the action version. Other sources and
keys cannot refresh or retarget it. Require new matching activity after
restart or session loss before offering this override. When inactive, show
the denial in device management with clear only. Uncertain time never
makes a denial expire or stale demand eligible.

Remote reversals require the same currently assigned authorized backend
and explicit override scope. A different assignment cannot gain control
of an old denial; use local clear if the original scope no longer applies.
No decision enables a disabled device, lifts suspension or bypasses a
revocation. A group tap acts on pending matches only. Changes to decided
members require individual review, not automatic group propagation.

### Local disablement ends the interaction

When a local administrator takes a device out of service, the stronger
disabled state replaces any active denial. In the same transaction, cancel
pending or suspended work, revoke unused permits, clear any active denial
and audit the previous state and outcome. Preserve decision history, spent
counts, administrator reasons and independent restrictions. Publish the
terminal cancellation only after commit. Editing an already disabled
device's reason is not another reset.

Re-enabling starts idle. Never restore an earlier ID, action, permit or
denial, or replay demand. A protected device needs a new eligible POST and
fresh consent. An unattended device follows its current policy on the next
POST. Neither enabling nor disabling itself authorizes a forward.

### Status is not authority

Publish committed [versioned updates](../protocol/README.md#interaction-updates)
to scoped frontends. Replace actions silently, including changes by another
operator. Never infer unlock from a debit. Optional notices for automated
decisions and unattended forwards are informational and off by default;
observation must never gate unattended recovery. A terminal summary cannot
be acted on. Keep only the [latest terminal summary](../specifications/storage.md#server-approval-records)
per device for up to 24 hours so frontends can reconcile after an outage.
Never expire a denial as history.

## Consequences

An operator can block legitimate recovery indefinitely. Show who denied,
when and whether demand is recent. Keep independent manual recovery and
local administration available. Denial is per server, not a global lock
across redundant bindings. Changing `denial_cooldown` cannot express this
model: remove the pre-release setting and reject configurations retaining it.
