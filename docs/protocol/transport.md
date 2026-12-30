# Backend v1 transport and session lifecycle

TG-008 foundations, fixture revision 4. This is the contract for the
handshake, not a released listener. [Schemas](../../schemas/protocol/v1)
check decoded structure; the following framing, ordering and identity
checks are also required. [Errors](errors.md) defines failure behavior.

## Establishment

Use the paired `wss` origin, HTTP/1.1 GET `/`, no query, redirects,
cookies or ambient credentials. Apply [PKI-001](README.md) before
upgrade. Require the [managed v1 profile](../decisions/0048-backend-pq.md):
TLS 1.3 with `X25519MLKEM768` and ML-DSA-65 mutual authentication.
Enforce this at the listener before application negotiation, including
staged-pin confirmation. Require RFC 6455 version 13 and offer and select exactly
`tangguard.v1`. Reject missing or different selection. Offer and negotiate
no extensions, including compression. No fallback or in-band downgrade.
Reserve one connection atomically per immutable backend registration,
including setup and renewal. Reject a duplicate before upgrade with HTTP
409; never evict a healthy incumbent. Release only the owning generation.

| State | Sender → receiver | Input | Next state |
|---|---|---|---|
| confirm (staged pin or exact receipt retry) | client → server | [`renewal.confirm`](credentials.md#renewal-and-interruption) | confirming |
| confirming | server → client | `renewal.confirmed` after durable promotion | hello |
| hello (current pin) | client → server | `hello` | welcome |
| welcome | server → client | `welcome` | inventory on cache miss, otherwise ready |
| inventory | server → client | `device` once per visible registration | inventory |
| inventory | server → client | `devices.synced` even if empty | ready |
| ready | server → client | authorized live inventory changes | ready |
| ready | client → server | `ready` once local handlers work | active |
| active | either as specified by operation | credential maintenance and negotiated application traffic | active |
| any open state | either | fatal `error` or Close | closed |

State names denote the next expected step. No pipelining across a
required response. Staged credentials cannot exchange normal messages
until promoted. Use fresh unpredictable 128-bit session IDs. Clients
compare `installation_id` and immutable `backend_id` in `welcome` with
the paired values before using any cache or sending `ready`. Aliases
are display/configuration names. A disconnect discards session actions,
partial inventory, subscriptions and queued writes. Never replay a decision.

## Capabilities and inventory

Both greetings require integer `version: 1` and a set encoded as an
array (order insignificant, no duplicates). `welcome` selects a subset
of `hello`. `[]` supports mandatory credential maintenance alone.
`approval` supports reviews and decisions; `bounded-grant` additionally
requires `approval` and verified clock bounds for use. Never silently
drop a requested deadline. `observe` supports inventory, advisories
and event subscriptions. No capability grants permission.

Select `observe` only with current observation scope. Only an offer of
`observe` may carry the optional cache tag. Only a selection of `observe`
requires and permits the three snapshot fields `inventory_etag`,
`stream_id`, `current_event_id`. An exact tag match skips inventory,
including its end marker. Otherwise follow [replacement](observation.md).
Without selection, do not use cached inventory or expose stream metadata.
If new rights require an unselected capability, renegotiate on a fresh
connection. Recheck permissions before sending and applying work.

## Encoding

- One JSON object per UTF-8 text message. Enforce the byte limit across
  fragments before buffering beyond it. No BOM, invalid UTF-8, unpaired
  surrogates, duplicate decoded names at any depth, trailing value,
  unknown field, unknown `type` or implicit coercion. Match case exactly.
  Ignore member order. Omission differs from explicit `null`; allow null
  only where specified. At most 16 nested containers counting the root.
- Integers use unsigned decimal notation without leading zeros except
  `0`; no signs, floats, exponents or nonfinite numbers. Preserve exact
  integers. Event positions span 0 through 2^63−1. Use field-specific
  bounds in the schemas. Installation and stream IDs are lowercase UUIDv4.
  Backend, device and session IDs encode 16 bytes, tags 32 bytes, using
  canonical unpadded Base64URL (zero unused bits).
- Timestamps are real UTC dates in years 0001–9999, RFC 3339 with uppercase
  `T` and `Z`, seconds 00–59 and optional 1–9 fractional digits. Compare
  instants without rounding deadlines up. IPv4 uses dotted decimal without
  leading zeros; IPv6 uses RFC 5952 lowercase compressed form. No zones,
  ports, prefixes or IPv4-mapped IPv6.
- Incompatible changes require a new subprotocol and version. Do not
  infer support from the software release. Pin fixture revision and
  reviewed server commit independently of the wire version.

## Resource bounds

Use monotonic elapsed time. Expire at the boundary, even during partial
reads. Allow 5 seconds each for TLS, upgrade, initial confirmation if
needed, `hello` and each write. Start a single 30-second readiness
deadline at completion of `hello`, including `welcome`, inventory and
`ready`. Neither progress nor control traffic resets setup deadlines.
Each peer sends a native Ping every 30 seconds from upgrade, with one
outstanding at a time. Send 1–125 opaque bytes, unique within this
connection in that direction. A counter or an eight-byte value is fine.
Require an exact byte-for-byte Pong within 10 seconds; unsolicited,
stale or different Pongs do not reset the deadline. Answer peer Pings
by echoing the payload unchanged during setup and application processing.
This is a transport health check. A paired peer can predict a counter;
never infer application readiness, delivery, acknowledgement or authority
from a Pong. See the [v1 heartbeat revision](https://github.com/tangguard/tangguard/issues/17#issuecomment-8232274438).

Limit a message to 65,536 bytes. Limit replacement to 1,024 devices,
1,024 bytes each (1 MiB aggregate device payload). Stream from a bounded
snapshot; do not enqueue the whole inventory. Limit pending application
writes per session to 64 messages or 256 KiB of encoded payload, whichever
comes first, plus one in flight. Serialize writes, service control traffic
independently and pause replay before saturation. If new work cannot fit,
close that session rather than block recovery, drop an action or delay
another backend. Never hold the writer lock during network I/O.

## Running the corpus

From the repository root with CPython 3.12 on Linux x86-64:

```sh
python3.12 -m venv /tmp/tg-protocol
/tmp/tg-protocol/bin/python -Im pip install --only-binary=:all: --require-hashes -r scripts/protocol-requirements.txt
/tmp/tg-protocol/bin/python -IB scripts/check-protocol.py
```

The [manifest](../../testdata/protocol/v1/manifest.json) names raw inputs
and independent transcripts. Each starts after upgrade in `hello` unless
specified. Steps are `[sender, input, next_state]` with an additional
`code, close_status` on rejection or fatal error. `transport` inputs model
external events; `duplicate` rejects the newcomer and leaves the tested
session alone. Text is literal after JSON string decoding. `hex` encodes
raw bytes; `pad` right-pads with ASCII spaces to the specified byte length.
Use the paired identity in the manifest. Bump revision when changing
expectations. Review the diff before regenerating `SHA256SUMS` with
`LC_ALL=C sha256sum testdata/protocol/v1/*.json schemas/protocol/v1/*.schema.json > testdata/protocol/v1/SHA256SUMS`
from the root. Checksums detect drift, not authenticity.

Revision 2 retains the foundation cases and adds [credential vectors](../../testdata/protocol/v1/credentials.json).
Use the [public DER dictionary](../../testdata/protocol/v1/public.json)
for exact string substitutions in transfer `parts` and message fields
`csr`, `leaf` and `anchor`. Other strings are literal. Construct transfers
as prefix + dot-joined parts + dot + checksum + optional suffix. Where
omitted compute the correct checksum, including for negative cases.
Use file mode only for `file: true`. `expect` labels the failing check,
not a wire error. Treat these as repair of the manifest's paired IDs
with alias `homeassistant`, existing local request `csr` and known
anchor at generation 1. The fixture accepts the specified origin on
trusted transfer. A different valid key fails this particular pairing.

Replay `messages` as compact JSON. `active` starts after ordinary readiness
with the initial `leaf` and `anchor`, at `now`. `fixture` steps model local
events, not frames: `save-leaf` and `save-anchor` include durable read-back;
`reconnect-old` and `reconnect-new` drop the connection and authenticate
afresh with the indicated pin. `expire` advances to the exact renewal
deadline; `revoke` or `suspend` removes registration authority. Closed/access_lost on
a locally rejected reconnect denotes lost authority, not a WebSocket
frame sent before upgrade. `confirm` after lost response models retry of
the recorded receipt.

The Python runner checks framing, structure and these fixed relationships.
`./scripts/dev check` independently [verifies the ML-DSA signatures,
purposes and key bindings](../../internal/protocol/credentials_test.go)
using Go at fixture time. The two replacement leaves are alternative
scenarios under different issuers; no private keys are distributed.
Actual timers, network I/O, persistence and resource limits need TG-009.

Revision 3 adds [approval scenarios](../../testdata/protocol/v1/approvals.json).
Start each after `ready`, before `approvals.synced`, with the specified
backend, session, UTC `now`, 120-second inactivity and `approval` unless
overridden. Default to continuous response scope without override and
unknown relative clock error. Messages are complete JSON objects;
`maximum` refers to [this raw frame](../../testdata/protocol/v1/approval-max.json)
without the file LF. Steps are `[sender, message, expectation]`. `ok`
accepts a frame, `ignored` discards an obsolete acknowledgement. For a
decision the expectation predicts the [result status](approvals.md#conditional-actions);
explicit result frames check correlation. Protocol errors use the
[standard close mapping](errors.md). `peer-` selects the named second
session with independent notification state. Server snapshots supply
commits from the CLI, peer or recovery path.

`fixture` inputs are `[operation, value]`: `elapsed` advances both clocks
in seconds, `clock-rollback` moves UTC back and removes clock assurance,
`reconnect` starts fresh readiness under the given session ID, `scope`
changes visibility, `suspend` and `revoke` end authority. These exercise
the wire contract; run real serialized races against the TG-009 server.

Revision 4 adds [observation and combined sessions](../../testdata/protocol/v1/observation.json).
Use the manifest step format from `hello`. `messages` adds compact JSON
objects or literal wire strings to the manifest and credential inputs.
`cache` lists previously committed `device` messages, default empty.
The foundation's empty inventory tags now use the [v1 digest](observation.md#inventory-before-readiness).
Each transcript is independent and can stop at an intermediate state.

`consumers` are local checkpoint scenarios within the paired identity:
each `[message, expectation]` checks saved positions on welcome, a
stream reset or how to handle an event. `import: true` starts at zero
and suppresses automations through the original initialization boundary;
`deliver` includes ordinary reconnect replay. These are not wire replies.

For `fleet_etag`, copy the `host` device 1,024 times. Replace `id` by
the 16-byte big-endian index (0–1,023) encoded as a v1 ID and `name`
by its 63-digit zero-padded decimal representation. Check the digest
under `observer`, subscribe live in eight batches of 128 in index order
at position 1052, then reject another distinct device. This is a logical
capacity test; check actual backpressure and deadlines in TG-009.
