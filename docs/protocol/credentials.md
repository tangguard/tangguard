# Managed credentials — v1

Mandatory for every paired backend, including `capabilities: []`.
The authenticated registration is the only target. Use [pairing's
credential checks](pairing.md#credential-checks) and [transport](transport.md)
limits throughout. Management of Tang device keys is unrelated.

## Messages

Each row names all required fields besides `type`; no extra or nullable
fields. See [schemas](../../schemas/protocol/v1). The active session
remains active during maintenance. No concurrent renewal exchanges per
registration. Serialize trust changes with issuance: finish an in-flight
renewal under its original issuer before changing its generation.

| Type | Sender | Phase | Other fields |
|---|---|---|---|
| `renewal.request` | server | active | `renewal_id`, `current_pin`, `generation`, `expires_at` |
| `renewal.csr` | client | active | `renewal_id`, `csr` |
| `renewal.issued` | server | active | `renewal_id`, `leaf` |
| `renewal.confirm` | client | confirm | `renewal_id`, `pin` |
| `renewal.confirmed` | server | confirming | `renewal_id`, `pin` |
| `trust.update` | server | active | `generation`, `anchor`, `retire_at` |
| `trust.acknowledge` | client | active | `generation`, `fingerprint` |

`renewal_id` is a fresh random 16-byte [v1 ID](transport.md#encoding).
Pins and `fingerprint` are lowercase hexadecimal SHA-256 of the entire
certificate DER, not its public key. `csr`, `leaf` and `anchor` each
encode one DER object as in [pairing](pairing.md), without a transfer
prefix or checksum. `generation` is the issuer's positive 63-bit trust
generation. Both deadlines are real UTC dates `YYYY-MM-DDTHH:MM:SSZ`.
Never round up, pause or extend a deadline. At equality it has expired.

## Renewal and interruption

1. Prefer a quiet period. Persist the installation and backend IDs,
   current authenticated leaf pin, renewal ID, issuer generation and
   deadline before sending `renewal.request`. Cap the exchange at seven
   days from creation or earlier applicable validity or retirement
   boundary. Verify `current_pin` against the connection's client leaf.
   The issuer is the current CA or the acknowledged successor.
2. The client generates and privately stages a fresh key and the **exact
   signed CSR bytes** with the request before returning `renewal.csr`.
   Re-signing could change bytes. Recheck registration, original pin,
   deadlines, request signature and issuer at commit. Commit at most one
   replacement, bound to those CSR bytes, before `renewal.issued`. The
   same exchange and CSR returns the identical leaf, never another
   issuance. A changed CSR, ID, pin, issuer or deadline cannot replace it.
3. Validate the returned leaf and key match. Persist both credentials
   and verify independent read-back before closing the original session.
   With the original still current, interruption resumes after fresh
   `hello`/`welcome`/`ready` and server re-presentation of the same
   request. An unsolicited CSR on a fresh session is invalid even for a
   known renewal ID. Never resend buffered session frames.
4. Reconnect with the staged pin. The only permitted first application
   message is `renewal.confirm` containing its actual TLS pin and
   renewal ID. Both peers enter `confirming`. Recheck the binding and
   authorization and atomically promote it, retire the old pin and
   invalidate old credential authority **before** `renewal.confirmed`.
   Echo both fields. No inventory, actions, subscriptions or grants
   until the normal handshake. A confirmed credential starts `hello`
   on this same connection. Never transfer an old pin's grant.
5. If the reply was lost, retry confirmation under the new pin on fresh
   TLS. A current pin may also send `renewal.confirm` instead of `hello`
   only for its last successful promotion. Keep the matching receipt
   while that pin is current. Answer identically without a second change,
   even after the staging deadline. The client must durably record success
   before discarding the old key. No stale receipt can reinstate a pin.

Allow five seconds from upgrade through confirmation response, then
start the ordinary `hello` deadline. For active maintenance allow 30
seconds per requested reply (`csr`, `issued`, `acknowledge`), bounded
by the applicable absolute deadline. Missing replies close with `timeout`;
recover under fresh authentication and bounded backoff. Do not wait
for background rotation on recovery paths. If staging expires before
commit of promotion, discard the unconfirmed pin. Start a new exchange
only under a still valid original. Suspension blocks both identities;
revocation invalidates both and the receipt. Lost trust needs local repair.

## Trust rotation

While authenticated under intact trust, the server sends `trust.update`
with a new installation CA, exactly the current generation + 1 and
the persisted old-root retirement deadline, no later than its expiry.
Verify the new anchor, distinct key, generation, installation binding
and time. Persist both anchors, generation and deadline privately.
Verify read-back before `trust.acknowledge`, naming the successor
generation and fingerprint. The server persists acknowledgement only
for this registration. Re-present the same update after reconnect until
acknowledged, including for a client paired with both anchors. Exact
repeats are idempotent. Reject rollback, skipped generations, conflicting
anchors or changed deadlines.

Only after acknowledgement may this backend renew under the successor.
Follow the [server cutover schedule](../deployment/private-pki.md#renewal-and-rotation).
Retire old trust locally at the deadline even offline. Never wait for
unreachable registrations or accept in-band recovery from a compromised
issuer. Routine server leaf replacement under existing trust needs no
message; verify the hostname and chain on every fresh connection.

## Failures

Use [v1 failure rules](errors.md). Invalid wire values including malformed
dates and noncanonical Base64URL are `invalid_message`; wrong direction,
phase or missing prerequisite is `unexpected_message`. A conflicting
binding, untrusted credential or invalid trust transition is
`credential_mismatch`. Lost authority or an expired staged pin is
`access_lost`; reject it before upgrade if already known. Do not disclose
credentials or peer-specific details in errors. No failure grants
authority, reopens expired staging or selects a weaker TLS profile.
