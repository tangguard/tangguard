# ADR-0041: Select recovery sources and deny individual IP addresses

Accepted design · 2026-12-19 · [TG-006](https://github.com/tangguard/tangguard/issues/14)
and [TG-007](https://github.com/tangguard/tangguard/issues/15)

This replaces the single pending target and device-wide denial in
[ADR-0040](0040-reversible-decisions.md) and earlier lifecycle decisions.
Keep its versioned reversals and the durability, deadline and debit rules
of [ADR-0039](0039-authorization-continuity.md). **Schema 5 still implements
the earlier model.** This decision precedes the engine and storage changes.

## Context

A travelling laptop may need recovery from an unfamiliar network. Anyone
who knows its URL and meets the source policy can compete for the first
pending slot. With one slot, continued retries can keep the legitimate
source out. Denying the unexpected request then blocks the laptop too.
Verified HTTPS protects the URL in transit, but the ID is not a credential.

An operator needs to distinguish competing requests, authorize exactly
one, and reject an unexpected address without disabling the whole device.

## Decision

Serialize one interaction per immutable registration on this installation.
Keep independently expiring pending candidates, at most one live grant
and a separate set of persistent source denials. Denials may coexist with
other candidates or a grant for another address.

| Action | Scope | Effect |
|---|---|---|
| Approve | One candidate: device, exact IP, exchange key and current binding | Issue one bounded grant; cancel competing pending candidates atomically |
| Deny source | Device and exact IP, across all exchange keys | Retire that IP's pending candidates and revoke its unspent permits; persist the prohibition indefinitely |
| Clear denial | Device and exact IP | Remove only that prohibition; no grant, replay or new alert |
| Disable | Entire registration, local administration only | Block advertisements and recovery; cancel work, revoke unused permits and clear all source denials in the same audited transaction |

Use the [validated recovery source](../specifications/devices.md) after
direct or trusted-proxy resolution. Keep the existing rejection of ambiguous
or IPv4-mapped IPv6 inputs at ingress; never create a second identity for
an IPv4 address.
Never use an address supplied by a frontend as evidence of demand. No
subnet, AS, hostname, device name or other registration inherits a decision.

For example, denying `203.0.113.17` leaves `198.51.100.8` eligible.
Approving the latter does not remove the former's denial. Two clients
behind the same NAT can still compete for the same grant or share a denial.
A new DHCP lease or IPv6 privacy address can move a caller outside a denial;
an unrelated future user of the old address can inherit it. **Disable a lost
device** on every independent server.

### Candidate lifecycle and races

- Give each candidate a stable opaque identity bound to the exact source,
  key, generation, effective settings and authorized backend. Distinguish
  different keys at the same address. Keep original request time, last
  matching activity and optional absolute cap per candidate. Expire before
  refresh at equality. A retry from B cannot keep A alive.
- Require the current session, device scope, candidate identity and displayed
  `expected_version`. Retire obsolete actions on membership or decision
  changes; never select the newest row, use a list position or silently
  retarget a tap. Routine retries and display metadata do not change the
  decision version. Serialize competing approvals, denial, clear and debit.
- While a grant is live, only its exact target can spend it. Other requests
  cannot replace it, extend it or trigger another prompt. Keep the existing
  grant ceiling and negotiated deadline. Never refund a committed debit.
- A denied address receives 403 without prompting, including after a change
  to unattended policy. Permitted advertisements remain available. Track
  recent otherwise eligible demand silently. An authorized individual
  override may approve only a freshly reviewed matching target, with no
  competing grant, current scope and remaining budget. Require new matching
  traffic after disconnect, restart or inactivity. A different key cannot
  inherit prior consent; clear and request afresh if the scope has changed.
- Preserve denials through inactivity, restart, rename, source or policy
  edits and key rotation. No implicit eviction. Re-enable starts idle.
  Keep the latest terminal summary per device for at most 24 hours; it
  cannot replace the active denial set or convey authority.

### What the operator sees

Keep one stable notification per device and interaction, scoped by server
entry. With one candidate, show the exact IP and offer **Approve** and
**Deny source**. When another candidate arrives, replace the notification
silently with **Review requests** and invalidate the old shortcut. Where
silent replacement is unavailable, use the authenticated in-app view.
Show the device, exact IP, a safe key discriminator when needed, first
and last activity, applicable expiry and decision status. Do not expose
sensitive details on a locked screen.

**Include network context in the review view.** For example, using
illustrative addresses and AS numbers:

| Observed source | Network context | Last request (UTC) |
|---|---|---|
| `198.51.100.8` | AS64496 · Example Mobile | 14:32:15 |
| `203.0.113.17` | AS64497 · Example Hosting | 14:32:24 |
| `192.168.1.42` | Private IPv4 · Office LAN (local label) | 14:32:29 |

For public addresses prefer the **BGP origin autonomous system number
(ASN)** of the most specific known covering prefix, alongside the AS
organization name and prefix when available. Show the data source and
snapshot date in details. An origin AS describes routing, not necessarily
the subscriber's ISP, physical location or identity. VPN exits, mobile
carriers and shared providers are common. Show ambiguous origins as such;
mark stale or unavailable data rather than guessing. Classify private,
shared and other special-use addresses locally. An administrator's network
label is distinct from a routing observation.

The server supplies the canonical IP to authorized viewers. The frontend
can enrich it from an optional local data source. Do not send recovery
addresses to public lookup services, perform reverse DNS on the recovery
path or require an online provider. Bound lookup work and caches; render
labels as untrusted text. Metadata may arrive late or be absent. Never
delay recovery, hide the IP, reorder action targets, trigger another alert,
persist enrichment in authorization records or use it for matching,
automatic approval, grouping or denial. No database, vendor, download or
runtime dependency is approved here. Review licensing, freshness, memory
cost and update ownership before choosing a data source.

### Capacity and notification abuse

Evaluate **eight pending candidates and 64 persistent denials per device**
(8,192 and 65,536 respectively at 1,024 registrations). These are trial
limits, not qualified defaults. Count each distinct source/key candidate
against the pending budget. Bound silent denied activity too. Keep one
grant and one terminal summary per device.

Expire stale candidates before admission. Never silently evict an explicit
denial, broaden its scope or report success for a failed decision. At the
denial limit, show the operator what failed, whether permits remain and
how to review existing denials or disable the device locally. Qualify
pending overflow and fair admission before release: an attacker rotating
addresses can still fill a bounded set. Measure on the minimum host.

Aggregate alerts across addresses. Retain global, per-device and per-source
resource limits and limit new alerts across successive interactions,
including after denial, expiry and reconnect. A new source must not
replenish the current interaction's delivery budget. Preserve acknowledged
delivery across restart. Do not suppress the authenticated review view
when an alert is suppressed.

## Implementation and verification

Before worker admission integration, revise the engine, transactional
storage and local CLI. Migrate schema 5 provisionally. **Do not silently
narrow a legacy device-wide denial to its recorded IP** or expand an old
grant. Require explicit local reconciliation of ambiguous legacy state
before admitting affected recovery. Keep audit history and prior debits.

Provide `device denials list NAME` and `device denials clear NAME` with
exactly one of `--source IP` or explicit `--all`. Never interpret a missing
selector as “clear all”. [ADR-0042](0042-local-recovery-decisions.md)
supersedes the original prohibition on local denial creation only for
decisions on outstanding requests. Expose counts
and scoped details in text and JSON. Update
the wire fixtures, Python client and Home Assistant together before shipping.

Test competing IPv4/IPv6 sources, mapped addresses, distinct keys behind
one IP, independent expiry, stale single-source actions, concurrent
decisions and debit, silent reconnect, denial overflow, source churn,
legacy migration and atomic disablement. Verify two addresses in the same
AS remain independent. Missing, stale, conflicting or malicious network
labels must not affect authorization. Test entirely offline.
