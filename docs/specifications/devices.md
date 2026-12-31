# Device and worker requirements

Draft v1. MUST indicates an acceptance requirement. SHOULD deviations need a recorded reason. MAY is optional.

**DEV-001.** Provision locally and explicitly. Generate an opaque ID with at least 128 random bits. Separate the immutable ID from a renameable label. Reject duplicate names/IDs. Display the base URL and a verifiable signing thumbprint. Never provision from HTTP traffic.

**DEV-002.** Each device MUST own separate signing and exchange keys. Stage provisioning atomically. Missing, unreadable or corrupt state MUST disable the affected endpoint without generating replacements or selecting another device's keys. Removing configuration or suspending a device retains keys. Never discard historical exchange keys during rotation until bindings have been migrated and verified.

## Local provisioning

Use the running [local administration service](administration.md). Review [TANGGUARD_PUBLIC_URL](configuration.md#advertised-recovery-address) first. The standalone server supports unattended and [locally approved](administration.md#local-recovery-decisions) HTTP recovery. For experimental non-production bindings follow the [alpha recovery checks](../alpha.md#evaluate-a-non-production-volume). Development tests use disposable fixtures only.

```sh
tangguardctl device create homeserver --volumes 2 --policy unattended --allow-source 192.0.2.15/32
tangguardctl device create laptop --volumes 1 --disabled
tangguardctl device list
tangguardctl device inspect homeserver
tangguardctl device set homeserver --name nas
tangguardctl device binding nas --luks-device /dev/example --luks-slot 1 --json
```

Names are case-sensitive, 1–63 ASCII letters, digits, dots, underscores or hyphens starting with a letter or digit. Rename preserves the random 128-bit ID, URL suffix and keys. Limit 1024 devices and 32 repeatable `--allow-source` CIDRs per device. Enabled creation requires an effective assignment. The daemon supports restricted unattended recovery assignments; unrestricted consent and remote approval sessions are not available yet. `create --disabled` takes no policy or sources and provisions keys without recovery.

Use `192.168.0.2/32` for a single IPv4 host or `2001:db8::2/128` for a single IPv6 host. To allow an entire subnet, specify its network address (`192.168.0.0/24`, not `192.168.0.2/24`). The CLI never widens the range automatically. Do not overlap ranges. Unattended recovery rejects coverage of all IPv4 or all IPv6 addresses, even across multiple ranges. A policy requiring approval can accept those ranges. Human errors suggest corrections; JSON retains the server error code.

Creation rejects duplicates. `--if-not-exists` accepts only an identical healthy registration (same state, current disable reason, policy and normalized source set) and reports `changed: false`. Audit-only comments do not affect matching. A mismatch returns `device_conflict`. After interrupted output inspect before retrying. Back up the installation after changes. `storage check` reports degraded inventories, including unpublished trees. Never move an unregistered tree into service.

`create`, `set --enabled true` and `binding` display a client command for healthy enabled devices with an advertised origin. Without one, the single-device response gives the relative path (`recovery_path` in JSON), an empty `url` and null `binding`. After setting the origin and restarting, retrieve instructions with `tangguardctl device binding NAME`. Transfer them through a trusted channel. The client must reach the server from an allowed source. Retain a tested manual recovery passphrase. Binding does not configure early networking or the initramfs.

`--json` includes `binding.pin` (`tang`), `config` (`url`, `thp`), `device`, `slot`, shell-escaped `command` and shell-free `argv` under `binding`. Use `argv` with `ansible.builtin.command` and `expand_argument_vars: false`; manage privilege, credentials and client-side idempotency independently. No trust bypass or credentials are included. `--luks-device` accepts a clean `/dev/` path using letters, digits and `_+./:-`; `--luks-slot` accepts 0–31. These only format output locally. Without a device, text shows `/dev/DEVICE` and JSON returns null device, command and argv. Disabled creation returns null binding. Retrieval rejects disabled or unhealthy registrations (`device_disabled`, `invalid_key_inventory`).

## Ongoing administration

Declare `--volumes 1` through `--volumes 255` at creation, including for
disabled and unattended registrations. `--if-not-exists` also compares this
count. Change it with `tangguardctl device set nas --volumes 8`. The list,
inspection and JSON output include `volumes`. A change cancels pending
requests and revokes grants but preserves source denials, keys and bindings.

For protected devices, each approval allows one forward per configured
volume within the same grant lifetime. A retry can spend another permit
for the same volume. Permits used do not confirm distinct unlocks or boot
completion. Increasing the count does not extend the deadline or raise
worker limits. Unattended recovery does not use a grant budget.

`device list` shows registration health, pending requests and the count of
denied sources. `device list --wide` adds all allowed IPv4 and IPv6 ranges,
device IDs and disable reasons. `--json` always returns the complete list.

```sh
tangguardctl device create workstation --volumes 1 --disabled --reason "Awaiting installation"
tangguardctl device source add workstation 192.0.2.15/32
tangguardctl device set workstation --policy unattended
tangguardctl device set workstation --enabled true --reason "Installation verified"
tangguardctl device set workstation --allow-source 192.0.2.16/32 --allow-source 2001:db8::1/128
tangguardctl device source remove workstation 192.0.2.16/32
tangguardctl device keys list workstation --json
tangguardctl device set workstation --enabled false --reason "Awaiting disposal"
```

Alternatively, run `device set workstation --enabled true --policy unattended --allow-source 192.0.2.15/32`.
Combine properties in one transaction. Omitted properties are preserved;
repeated `--allow-source` replaces the complete list. An enabled device
needs a valid policy, sources and healthy inventory. No-op edits return
`changed: false`. Use `--enabled true` to request binding instructions.

[Disabling](../decisions/0037-device-lifecycle.md) is possible even with unhealthy keys. It retains the name, keys, policy and sources. Repeating `set --enabled false` with a new `--reason` edits the current reason without changing `disabled_at`; omission preserves it. Local `list --wide` and `inspect` expose the current reason; JSON uses `disabled_reason` and `disabled_at`, null when absent. Only enabling clears both.

With [protected recovery](../decisions/0040-reversible-decisions.md#local-disablement-ends-the-interaction), `set --enabled false` ends any interaction. Report the previous interaction state, whether an active denial was cleared and the number of unused permits revoked in text and JSON. Re-enabling starts idle; protected recovery requires fresh consent.

```sh
tangguardctl device inspect workstation --json
tangguardctl device denials list workstation --json
tangguardctl device denials clear workstation --source 192.0.2.15 --reason "Verified expected boot" --json
tangguardctl device denials clear workstation --all --reason "Reviewed all addresses"
```

`list` and `inspect` report `authorization.state` (`idle`, `pending`,
`approved` or `denied`) separately from enablement and key health. `idle`
means no current interaction, not permission to recover. `suspended` marks
positive work awaiting revalidation. `pending_count` counts source/key
pairs, including different keys at one address. Fleet listings show counts
without individual candidates, decision actors or delivery records.

`inspect` includes the following under `authorization`:

- `candidates` sorted by canonical source string then public exchange
  thumbprint. Each reports first and last request times and its effective
  exclusive deadline. The key status is `current` for a verified current
  thumbprint, `unknown` otherwise. Never infer historical retention from
  a different thumbprint. No single source is selected for multiple candidates.
- `notification` reports the shared attempt count, maximum, acknowledgement
  and, when applicable, earliest retry time. It is null without pending work
  or for local-only reviews (`@local`).
  `backend_readiness` describes the ready responder for pending or granted
  work (`ready` or `unavailable`), otherwise `unknown`. An unavailable
  responder alone does not suspend an approved grant.
- `grant` is null or contains the selected target, actor, decision time,
  expiry and permit budget (`issued`, `consumed`, `remaining`). Previously
  consumed permits count against that budget after reversal. Consumption
  does not establish that the client unlocked a disk.
- `denials` lists independent prohibitions. Both collections use `[]` when
  empty. `latest` may report the most recent terminal outcome alongside
  current work for up to 24 hours with trusted time. It conveys no authority.

All timestamps are absolute UTC. Internal review and interaction identifiers,
session credentials, action versions and policy bindings are not exposed.

`authorization.denied_sources` counts exact addresses independently of
pending or approved work. A `denied` state alone need not block all sources.
`denials list` shows scope, address, UTC decision time, backend, actor,
consumed permits and `recent_demand`. Matching eligible demand can become
inactive without expiring the denial. It is not proof of device identity.
Its JSON `denials` array is empty when there are no denials. Schema 5
device-wide denials are listed with `scope: "device"` and no source;
only `--all` can clear one through this command.

Local clear needs no backend session. Supply exactly one `--source` IPv4
or IPv6 address (no CIDRs, zones or mapped IPv6) or `--all` for this
registration. Neither grants recovery nor cancels unrelated work. With
no match it returns `changed: false` without an audit entry. Successful
clear and enabled-to-disabled transitions report `authorization_change`
with `previous_state`, `denial_cleared`, `denials_cleared` and
`revoked_permits`. Check the current policy before clearing: unattended
recovery may resume on the next eligible POST. The old pre-release
`clear-denial` spelling has no alias. Local denial creation is unsupported.

All device mutations accept `--reason TEXT`. Use 1–256 Unicode code points, nonblank, without controls, line separators or bidirectional controls. Each committed change retains its own comment in the local audit history, including after re-enablement and purge. Keep secrets out of comments and command arguments. Only `set --enabled false` and `create --disabled` also set the current disable reason. Read-only operations reject `--reason`; no-op requests append no event.

`list`, `inspect` and `keys list` report [maintenance](../security-defaults.md) for the current pair using the assigned schedule or defaults for unassigned devices. Advisories never change eligibility.

## Permanent cleanup

Only a disabled registration can be purged. Preview the target without changing it:

```sh
tangguardctl device purge workstation --dry-run --json
```

**Deletion is irreversible through TangGuard.** Verify every dependent volume has another tested recovery method: an independent Tang binding, local passphrase or recovery key. The server cannot discover which volumes still depend on this registration.

`tangguardctl device purge workstation --reason "Hardware recycled"` displays the identity, disable reason and inventory, then requires typing `purge workstation` at the controlling terminal. For automation supply both `--confirm-device-id ID` and `--acknowledge-key-loss`. Use the immutable ID from the commissioning record, not a fresh lookup by a potentially reused name. JSON commits require both flags. There is no force option.

If registered keys are already missing, review the dry run and additionally supply `--acknowledge-missing-keys`. This cannot override corrupt keys, unexpected entries, links, ownership or permission errors, or an unsafe storage root. A stale preview requires a fresh review. On ambiguous output inspect the original ID and name before retrying.

Once confirmed, deletion can resume automatically on restart. A blocked purge shows `purge_pending`, `purge_requested_at` and `purge_error` on inspection. Resolve the storage problem and restart or repeat the confirmed command without a new reason. While pending the registration cannot be changed or used for recovery. Only durable completion releases the name. A replacement gets a new ID, keys and assignments. Follow the [backup guidance](../deployment/backup-and-restore.md#after-a-device-purge).

## Workers and recovery

**TANG-001.** Bundle version-pinned upstream Tang and its required tools in the OCI image. Use [one-shot execution](../decisions/0021-on-demand-workers.md) per eligible request. Resolve key directories from validated registrations, never arbitrary client paths. A worker failure MUST NOT expose another key set.

**TANG-002.** Separate writable provisioning from read-only serving. Verify each expected active and historical key against the registered inventory. Reject missing, malformed, unexpected or non-regular key entries and symlinks before execution. Tang may generate keys on advertisement or skip corrupt files; never use a successful advertisement alone as a storage check.

**TANG-003.** Check policy before starting workers. Reserve bounded global and per-device capacity before atomically consuming a grant; recheck eligibility at debit. Do not consume a grant on admission rejection. Preserve capacity for unattended recovery. After debit, no refunds or retries. Invoke the fixed executable directly, write one bounded HTTP request and EOF, limit stdout while reading and validate response framing and exit status. Never forward raw subprocess diagnostics. Cancel and reap on timeout, client loss and shutdown.

**TANG-004.** Require [per-worker confinement](../decisions/0038-worker-confinement.md) with no unrestricted fallback. Bound execution to five seconds, headers to 8 KiB per direction, recovery bodies to 16 KiB per direction, advertisement responses to 256 KiB and discarded diagnostics to 4 KiB. Enforce limits during I/O. Only accept one complete Tang response and a successful child exit.

**TANG-005.** Apply nested limits to active reservations: at most six advertisements, seven advertisements plus approved recoveries combined, eight exchanges overall and two per immutable device ID across all classes. An unattended POST counts only toward the overall and device limits. Derive the class from the normalized request and active assignment. Never queue for capacity. Pending approval retries do not enter the pool. Recheck the source, assignment and generation before debit. Hold the reservation through child reaping and descriptor close. Cancel and drain affected workers before committing disablement or changes to active policy or sources; purge requires completed disablement. Drain all before releasing installation ownership.

## Recovery HTTP ingress

**NET-001.** Append `/d/<id>` to the configured public recovery origin without a trailing slash. Use `http://tang.example.com:9090/d/<id>` directly or `https://tang.example.com/d/<id>` behind a TLS proxy. The recovery listener itself speaks only HTTP. Accept only GET `/adv`, GET `/adv/<kid>` and POST `/rec/<kid>` beneath the device URL. Validate the original path before stripping the prefix. Reject queries, encoding, path normalization, doubled separators and wrong methods. Start with bounded ASCII `[A-Za-z0-9_-]{1,128}` for key IDs. Return 404 for GET `/version` without forwarding; [RFC-006](../research/RFC-006.md) verified Clevis 25 proceeds without it.

**NET-002.** In direct mode use the actual TCP peer and ignore all forwarding headers. In explicit proxy mode restrict ingress to trusted proxy peers and require one source address overwritten by that proxy from verified peer metadata. Reject missing, repeated, comma-separated or ambiguous values; never fall back to the proxy address. Parse IPv4/IPv6 with `net/netip`; canonicalize before matching, reject zones and ambiguous mapped forms. Apply source rules to advertisements and recovery alike. Unknown, disabled or forbidden endpoints receive generic failures without notifications.

**NET-003.** For allowed exchanges preserve method, body, content type and response semantics. No cache, alternate worker, redirects to workers, automatic POST retry or body logging. Bound headers, payloads, deadlines and concurrency. Keep workers inaccessible from public, adjacent and untrusted container networks.

The [development listener](../../internal/recovery/server.go) accepts one
HTTP request per connection. The following limits are project choices,
independent of worker reservations and not YAML settings:

- Up to 256 accepted connections. Close excess connections immediately.
- 8 KiB for the request line and headers together. The wire tests check
  the pinned Go server's extra read allowance at the exact boundary.
- Five seconds for headers, ten seconds total for request reads and a
  fifteen-second write deadline measured from receipt of the headers.
- GET has no body or content type. POST requires a fixed length, at most
  16 KiB, one `Content-Type: application/jwk+json` and one UTF-8 JSON object.
  Reject transfer encoding, content encoding and trailers.

Proxy mode accepts exactly one bare IP in `X-Forwarded-For` from a configured
peer. Never parse a chain. See the [proxy requirements](operations.md).
Unknown routes and noncanonical device IDs return 404, invalid source
metadata 403, bad framing or JSON 400, oversized bodies 413 and incorrect
POST media types 415. The HTTP parser can reject invalid wire syntax before
dispatch. Handler responses carry `Cache-Control: no-store`. Failures have
empty bodies.

For either advertisement route, pass the immutable ID, verified source and
device-relative request to the [existing admission path](../../internal/storage/admission.go).
Unknown IDs, disabled registrations and disallowed sources return the same
403. Access to an advertisement never starts approval or spends a grant.
The confined worker selects the signing key; an unknown thumbprint returns
404. Success returns 200 with the original `application/jose+json` bytes.
Capacity exhaustion, unhealthy keys and worker failures return 503. Each
request is independent; do not retry or use another device's keys.

POST requires an enabled registration and an allowed, non-denied source.
Unattended recovery requires explicit `approval.mode: none`. Protected
recovery requires a committed permit for the exact prepared POST key and
source. Missing or mismatched authority returns 403, as does a committed
debit whose final eligibility check fails. Uncertain writes return 503.
Eligible protected demand creates or refreshes a request under
[host time](operations.md#host-time). Only a later matching retry can
consume a local grant. Forward at most once to the selected generation.
Return the validated `application/jwk+json` body unchanged on success, 404
for an unknown exchange key or 400 for an invalid recovery object. A client
disconnect cancels the exchange. Never log the body or retry on failure.
