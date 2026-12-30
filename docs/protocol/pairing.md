# Local pairing and replacement — v1

This is the transfer contract for [client-first pairing](../deployment/private-pki.md).
Only trusted local administration may enroll or replace a registration.
The [first network connection](transport.md) already requires private
mutual TLS. There is no enrollment message or unauthenticated endpoint.

## Encoding and limits

```text
tgcsr1_<csr>.<checksum>
tgpair1_<metadata>.<leaf>.<anchor>.<checksum>
tgpair1_<metadata>.<leaf>.<anchor>.<successor>.<checksum>
```

Each placeholder except `checksum` encodes one independent byte string
as canonical unpadded Base64URL. Reject empty segments, padding, nonzero
unused bits, standard Base64 `+` or `/`, PEM and compression. Do not
re-encode the whole response. Hash the exact ASCII bytes **before the
last dot**, including the prefix and all internal dots. Append a dot
and lowercase 64-digit hexadecimal SHA-256. Never reserialize before
checking. The checksum detects copy errors; anyone can recompute it.
Authenticate the transfer channel in both directions.

| Input | Bound |
|---|---:|
| Signed request, leaf or individual CA (DER) | 8,192 bytes each |
| Decoded metadata | 1,024 bytes |
| Complete request including checksum | 11,000 ASCII bytes |
| Complete response including checksum | 35,000 ASCII bytes |

Bound reads before buffering. Paste takes exactly one envelope. A file
may add **one** LF or CRLF outside the bound; remove only that suffix.
Reject all other whitespace and trailing records. Check version, segment
count and checksum before decoding. Limit each encoded DER field to
10,923 characters, metadata to 1,366, then enforce decoded limits and
canonical round trips. Worst case: 10,995 request and 34,211 response
bytes including separators and checksum. No padding to these limits.

Offer file and paste for both directions. `--request` and `--request-file`
are mutually exclusive. Host wrappers must read the selected host file
with the caller's authority, not pass a host path to the daemon or mount
a parent directory. Emit one response line only after durable commit.
Keep diagnostics separate. Never include a private key, or record raw
envelopes in logs, notifications, audit or entity state.

## Response metadata

Use compact UTF-8 JSON following the [strict JSON rules](transport.md#encoding)
and [metadata schema](../../schemas/protocol/v1/pairing.schema.json).
Member order is insignificant. Example during a trust transition:

```json
{"installation_id":"550e8400-e29b-41d4-a716-446655440000","backend_id":"AAAAAAAAAAAAAAAAAAAAAA","alias":"homeassistant","origin":"wss://server.example:8443","generation":1,"retire_at":"2032-01-01T00:00:00Z"}
```

- `installation_id` and `backend_id` are the immutable values required
  in `welcome`. `alias` must exactly match the locally chosen backend
  alias, `[a-z][a-z0-9_-]{0,62}`. The CLI argument,
  never a CSR name, selects the alias.
- `origin` is the configured WSS origin, up to 265 ASCII bytes. Require
  `wss://`, a DNS host (1–253 bytes, dot-separated 1–63 byte ASCII
  alphanumeric/hyphen labels starting and ending alphanumeric), strict
  dotted IPv4 or bracketed IPv6, and an optional decimal port 1–65535
  without leading zeros. Numeric/dot-only hosts must parse as IPv4.
  No mapped IPv6, zone, userinfo, escapes, path, trailing slash, query,
  fragment or redirect. Verify the intended origin before connecting.
- `generation` identifies the first anchor, from 1 through 2^63−1.
  Only during overlap append the distinct successor at generation + 1
  (no overflow) and require `retire_at`, the old anchor's future UTC
  retirement deadline in whole seconds. Otherwise omit both. During
  overlap the new pairing leaf chains to the first anchor; use the
  [trust exchange](credentials.md#trust-rotation) before successor
  issuance. Once retired, distribute only the new anchor.

## Credential checks

Apply [ADR-0048](../decisions/0048-backend-pq.md) throughout. Each DER
segment is exactly one object, no trailing data. Use standard library
or reviewed X.509 implementations; require ML-DSA-65 public keys and
signatures. The backend generates a fresh local key and a signed PKCS#10
request with empty subject and no requested extensions. Verify proof of
possession. Reject reused enrollment keys, unsupported attributes,
requested privileges and conflicting aliases. Never issue an arbitrary
certificate profile supplied by the backend.

Use X.509 v3, distinct keys, unique positive serials per issuer and
critical basic constraints and key usage. Each installation anchor is
self-signed, CA true, path length zero, `keyCertSign` only. Require
valid self-signature. Leaves are non-CA, `digitalSignature` only,
directly signed, with only `clientAuth` for backends or only `serverAuth`
for listeners. Require the exact server DNS or IP SAN; never fall back
to a common name. Check validity for every certificate, reject unknown
critical extensions, never issue beyond issuer validity. Use synchronized
UTC and reject at or after `notAfter`, including when the library treats
the endpoint as inclusive. Do not add system roots.

Match the issued public key to the flow's private key and validate the
chain, purpose, alias, trust and origin before persisting. Confirm
durable read-back before connection. On first enrollment, bind the
transferred IDs; on explicit repair require both existing IDs. Reject
stale trust generations, retired credentials and implicit identity
replacement. Lost output after commit requires a new key and explicit
local replacement. Follow [revocation and recovery](../deployment/private-pki.md#revocation-and-recovery)
for suspension and reactivation. [Confirmed enrollment](../deployment/private-pki.md#review-access-before-enrollment)
activates existing YAML permissions for the alias. Neither the CSR nor
the certificate specifies device permissions.
