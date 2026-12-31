# Managed private PKI for backends

[RFC-007 design](../decisions/0046-managed-backend-pki.md). On `main`,
use [backend initialization and inspection](../specifications/administration.md#backend-initialization-and-inspection)
to prepare an installation and preview access. [Pairing and replacement](../specifications/administration.md#backend-pairing)
and [lifecycle controls](../specifications/administration.md#backend-lifecycle)
are available locally. Paired clients can establish sessions. Automatic
maintenance is still planned. Published standalone
releases do not include backend support.
No CA is needed for unattended or local-only operation without observers.

For managed v1 use [ADR-0048](../decisions/0048-backend-pq.md) throughout
enrollment, renewal, repair and CA rotation. Require ML-DSA-65 credentials
and TLS 1.3 hybrid `X25519MLKEM768`. Check actual library support before
pairing. The [compatibility matrix](../research/RFC-014.md) explains why
some Python clients depend on the authenticated server to enforce the group.

## Listener on main

The daemon opens `backend.listen` at startup only with a configured
listener and valid managed credentials. It accepts up to 16 concurrent
handshakes, each with a five-second deadline. It closes excess sockets
immediately. The [WebSocket transport](../protocol/transport.md) accepts
up to 16 concurrent upgrades and 64 upgraded connections, one per
registration. Use the paired authority, `GET /`, `Connection: Upgrade`,
`Upgrade: websocket`, version 13 and only `tangguard.v1`. Omit browser
Origin, credentials, cookies and extensions. Send at most 8 KiB of
request headers including the request line. A second connection receives
409; capacity exhaustion after TLS returns 503.

Start the [v1 handshake](../protocol/transport.md) with `hello` within
five seconds of upgrade. Check the installation and registration IDs in
`welcome` against the pairing response. Complete `ready` within 30 seconds
of `hello`, including time spent waiting for `welcome`. Never pipeline it.
This build always selects `capabilities: []`. The connection stays open
with native Ping/Pong but carries no device data, decisions or renewals.
Use local administration for protected recovery.

The daemon schedules closure at the earlier leaf expiry and rechecks
registration and pin on application input and before each heartbeat.
Local suspension, revocation, replacement and removal invalidate even
idle sessions immediately. A fresh connection always gets a new session
ID. Connections are not restored from storage.

If `backend show NAME` reports `active` but `disconnected`, check the
listener status, paired origin, clock, certificate validity and client
logs. A repeated `connecting` state points to incomplete setup: check
the client's greeting and readiness deadline. HTTP 409 means another
connection owns the registration. Stop the duplicate client; do not
replace a healthy credential to clear a connection.

The daemon embeds Go 1.27.5's process-wide `tlsauth=pq` default for
[OpenSSL compatibility](../research/RFC-014.md). Do not override it.
The backend is the daemon's only TLS endpoint. Recheck this assumption
and repeat interoperability tests on toolchain changes. Bind failure,
conflicting TLS policy or unavailable credentials leave the backend
offline and log a startup error. Check the bind address and `backend list`,
correct the problem and restart. Local administration and recovery
remain independent.

## Initialization

Use the existing `backend.listen` and `backend.public_url` settings.
On explicit fresh initialization with backend support configured, create
the installation CA and server credentials. Policy aliases alone do not
enable this. Include the [private PKI directory](../specifications/storage.md#managed-backend-credentials-m4-design)
in every coordinated backup. For an existing installation
enabling backends later, use an explicit local `tangguardctl backend init`
once, then restart to load the credentials. Repeating `tangguardctl init`
does not modify an existing installation.
Disabling the listener preserves the identity. No external PKI settings
or certificate maintenance commands are required for managed operation.

Record initialization durably. Only a proven never-initialized installation
may create initial keys. Missing, inconsistent or partially published
material requires reconciliation, not silent regeneration. Keep CA,
server and Tang keys separate. Use private persistent storage, inaccessible
to recovery workers, proxies and integrations. Keep signing keys out of
YAML, CLI responses and the backend protocol.

## Pair an integration

The Home Assistant steps below describe the planned integration. The
server CLI already accepts v1 requests from a compatible client.

1. **Choose a backend name.** In Home Assistant, add TangGuard. Default
   the editable name to `homeassistant`. Explain that this is the alias
   used in YAML policies. Require the entire name to match TangGuard's
   [alias rule](../specifications/configuration.md#input-and-fields),
   `[a-z][a-z0-9_-]{0,62}`, before inserting it into a shell command.
2. **Register Home Assistant.** On Next, generate a fresh private key and
   signed CSR locally. Display a complete, copyable command using the
   selected name and checksummed public request, with a response field
   below it. No shell editing is needed. Example with abbreviated values:

   ```bash
   tangguardctl backend pair homeassistant --request tgcsr1_EXAMPLE.CHECKSUM
   ```

   Going back to change the name before registration updates the command.
   Run it through trusted local administration. Check the alias and request
   against the originating flow. The CLI argument determines the registered
   name, not the CSR. TangGuard validates the checksum and CSR. Review and
   [confirm the proposed access](#review-access-before-enrollment) locally.
   TangGuard then issues a client leaf and commits the registration,
   pin and audit before returning one `tgpair1_…` string. No network
   request can create a registration.
3. **Validate and connect.** Paste the response into the same flow. Verify
   its checksum, require the returned alias to match the chosen name, check
   the certificate against the flow's private key and validate the chain
   and expected server. On invalid input, show the error and allow another
   paste with the same key and CSR. Cancelled or abandoned flows discard
   uncommitted keys. After validation, persist the complete
   credential bundle privately and verify it by independent read-back.
   Establish fresh [private mTLS](../protocol/README.md) and check the
   installation and backend IDs in `welcome` before accepting inventory
   or actions. Synchronize authorized inventory when applicable.
4. **Confirm setup.** Show the connected server and registered name.
   Report device counts only from authorized inventory; do not infer
   the full responder scope from the observed set.
   Existing [policy permissions](../specifications/configuration.md#backend-access-m4-design)
   for the alias apply immediately. An unassigned integration
   must still be able to connect and maintain its own credentials.

### Review access before enrollment

Under [ADR-0049](../decisions/0049-confirmed-backend-access.md), use
`tangguardctl backend access NAME [--json]` before or after enrollment.
No CSR is needed. Report registration status, configured and effective
access separately, and whether the listener is enabled. Show every matching
policy, including policies with no devices, all three flags, and each
assigned device's name, immutable ID and enabled state. Count distinct
devices. Report zero access explicitly. An offline backend can still have
permissions; a suspended, revoked or absent registration cannot use them.
Disabled devices remain observable but cannot be approved for recovery.

`backend pair` uses the same resolver for a **proposed** access summary.
For example, before first enrollment (IDs abbreviated for illustration):

```text
Enroll backend: homeassistant (not enrolled)
Effective now: 0 devices. After enrollment: 2 devices.

POLICY       OBSERVE  RESPOND  OVERRIDE  DEVICES
monitored    yes      no       no        ha-server (Aw…, enabled)
protected    yes      yes      yes       laptop (BA…, enabled)
spare        yes      no       no        none

Observation includes inventory, key advisories and retained and future events.
Response allows approval, denial and reversal of this backend's decisions.
Override also allows eligible reversals of other responders' and local decisions.
These permissions also apply to future devices assigned to these policies.

Enroll backend 'homeassistant'? [y/N]:
```

Describe only applicable permissions. For `--replace`, identify the
existing registration, explain invalidation of prior credentials and
show any remaining administrative block. Never generate `--yes` in an
integration's copyable command. Send the complete review and prompt to
stderr; reserve successful pairing stdout for the single response line.
Require affirmative terminal input. Decline, empty input, EOF or no
interactive terminal cancels without issuance or mutation. For unattended
administration `--yes` explicitly authorizes the operation without reading
input; it bypasses no validation or administrative block.

`backend pair NAME --dry-run` with the same request and operation validates
and previews only; no prompt, issuance, key reservation or response.
Reject combining `--dry-run` and `--yes`. Never treat an earlier dry run
as confirmation. Do not truncate or commit on an incomplete preview.

The daemon binds the preview to the installation, operation, alias,
registration ID, status and credential revision (or absence), validated
CSR digest, active
configuration and affected policy/device snapshot. Release locks during
the prompt. Recompute and compare under serialization before commit,
including for `--yes`. On change reject without activation or response;
require a fresh review. Never trust a client-supplied permission list.

### Transfer format and replay

Use versioned, bounded Base64URL envelopes. `tgcsr1_` carries the signed
PKCS#10 request. `tgpair1_` carries installation ID, immutable backend ID,
alias, configured WSS origin, client leaf and chain, and explicit server
trust anchors. Neither includes a private key.

Use these [single-encoded forms](../research/RFC-014.md#sizes-and-usability):

```text
tgcsr1_<csr>.<checksum>
tgpair1_<metadata>.<leaf>.<anchor>.<checksum>
tgpair1_<metadata>.<leaf>.<current-anchor>.<successor-anchor>.<checksum>
```

Encode each component before the checksum separately as canonical
unpadded Base64URL. Use signed PKCS#10 DER for `csr`, compact UTF-8 JSON
for identity, origin and trust generation metadata, and X.509 DER for
each certificate. The managed CA signs leaves directly. Include the
second anchor only during a trust transition. No PEM wrapping, nested
encoding or compression. Append the lowercase 64-digit hexadecimal
SHA-256 digest of the exact ASCII text before the **last** dot,
including the versioned prefix and all internal dots. Check size,
framing and checksum before
decoding or acting on either copy. Reject missing or mismatched checksums.
This detects accidental edits and copy errors, not malicious substitution:
anyone can recompute the checksum. No extra envelope signature or encryption.

Offer file export and import for both copies alongside paste. For example,
the native CLI can take `--request-file` instead of `--request` and emit
the same single response on standard output:

```bash
tangguardctl backend pair homeassistant --request-file homeassistant.tgcsr > homeassistant.tgpair
```

A file carries exactly one ASCII envelope with an optional final LF or
CRLF outside the checksum. Reject embedded line breaks, extra whitespace
and additional records. Apply identical bounds and validation to paste
and files. Never export the private key. See the [wrapper path and terminal rules](../specifications/administration.md#optional-shell-completion)
before using container commands.

Transfer both over trusted
channels: substituting the request can enroll a stranger; substituting the
response can redirect trust. Encoding does not authenticate either copy.
Never put raw envelopes in logs, diagnostics, entity state or audit comments.

Reject malformed, oversized, ambiguous or unsupported inputs. Verify CSR
signature and key suitability. Generate a non-CA leaf with only the intended
authentication purpose; never copy requested privileges, names or extensions.
Verify the response's key match, chain, purpose, validity and intended origin.
Do not learn trust from the first network connection. Follow the
[v1 pairing limits and certificate profile](../protocol/pairing.md)
and [shared interoperability fixtures](../protocol/transport.md#running-the-corpus).

Reject an occupied alias, reused enrollment key or conflicting registration.
No replay of a CSR can replace a pin, and replaying a response cannot
reactivate a retired credential. If output is lost after commit or the
flow loses its key, inspect the registration and explicitly replace it
with a fresh request. Never overwrite an existing client identity silently.

## Renewal and rotation

Starting managed defaults, subject to qualification, not YAML options:

| Credential | Validity | Begin replacement |
|---|---|---|
| Installation CA | 15 years | 3 years before expiry |
| Server and backend leaves | 1 year | 90 days before expiry |

Never issue beyond issuer validity. Check on startup, periodically and
on backend connection using synchronized host time. Retry transient
failures with bounded backoff. Report persistent failures and approaching
expiry through status and integration repairs. Never extend validity,
retirement or grant deadlines on restart. For grouped decisions retain
the [clock requirements](../research/RFC-003.md#clock-result).

- **Server:** generate a fresh key and `serverAuth` leaf for the configured
  DNS or IP SAN. Verify and atomically publish the pair. Clients verify
  the private chain and hostname, not a fixed server leaf. An intact but
  expired server leaf can be replaced at startup under a still-valid
  trusted CA. Never serve an expired identity. A changed endpoint needs
  independent client configuration, not a redirect.
- **Backend:** use the [renewal exchange](../protocol/README.md#managed-credential-maintenance)
  over the existing authenticated connection. Prefer a quiet period with
  no active remote grant. Preserve the registration, policy relationships,
  entity IDs and compatible inventory and event checkpoints. Reconcile
  actions afresh; never transfer grants to a new credential.
- **CA:** while the old CA is valid, stage a fresh installation CA.
  Distribute its public anchor over the existing authenticated channel.
  Bind it to the same installation and a new trust generation. Clients
  persist and verify both anchors before acknowledging. Accept both
  client chains with explicit pins. Issue under the successor only to
  clients that confirmed its anchor. Migrate client leaves, then switch
  the server leaf once affected clients have confirmed trust or the
  announced migration deadline arrives. Allow enough time for a full
  leaf renewal cycle before cutover. Verify fresh connections under new
  trust. Retire old trust and signing material by the persisted deadline,
  no later than expiry. Never let an offline client block retirement.
  A client missing the transition may require local re-pairing.

Persist staged generations, active references, confirmations and bounded
retirement deadlines under the administrative writer. Publish validated
immutable files before committing references. Audit transitions, reconcile
interrupted writes before use and never roll back a revocation. No periodic
maintenance depends on an external scheduler or connected observer.

## Revocation and recovery

Use `backend list` and `backend show NAME` for registration state,
[connection status](../specifications/administration.md#backend-initialization-and-inspection)
and expiry. Automatic renewal is still pending.
`backend suspend NAME` blocks sessions and renewal until
local `backend resume NAME`; it does not pause expiry. `backend revoke NAME`
invalidates **all** current and staged credentials and closes sessions.
Invalidate affected remote authority and unused grants; preserve denials
and independent local decisions. Never rely on disconnect alone.

For lost, expired or compromised client credentials, revoke compromised
material immediately. In Home Assistant, start a fresh repair flow.
Prepopulate the registered alias and generate the command with `--replace`
only for explicit repair. Verify the existing installation and backend
IDs before accepting the replacement response.

```bash
tangguardctl backend pair homeassistant --replace --request tgcsr1_EXAMPLE.CHECKSUM
```

Confirm the intended immutable registration locally. Atomically invalidate
old and staged credentials and register only the fresh leaf. Explicitly
authorize reactivation of a revoked identity by adding `--reactivate`
to `--replace`; never bypass suspension.
Replacement preserves identity and uses current YAML permissions.
Destructive `backend remove` ends the registration and invalidates its
credentials without editing policies. The alias becomes unenrolled.
Pairing that name again requires new confirmation and a fresh registration
ID. No old decisions, grants or sessions transfer to it.

For lost CA material, restore a verified coordinated backup if safe.
If trust expired without a successor, explicitly establish new trust.
For suspected server or CA compromise, fence the installation, distrust
affected credentials on every peer and re-pair independently on a trusted
installation. No ordinary overlap or in-band trust repair after compromise.
See [backup recovery](backup-and-restore.md#availability-boundary).

Isolate PKI failures to affected backend functions. Never relax mTLS,
source restrictions or approval requirements. With healthy recovery
storage, unattended recovery and local decisions remain available.
