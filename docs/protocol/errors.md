# Backend v1 failures

Before upgrade, fail TLS authentication without application data.
Reject invalid upgrades with HTTP 400, invalid authorization with 403,
duplicate sessions with 409 and temporary saturation with 503. Do not
disclose registration, certificate or device details.

After upgrade, stop application processing on failure. Where safe, send
one best-effort `error` object containing only `type` and `code`, then
Close with the status below and no reason. Never wait for delivery before
invalidating session authority. Never reply to an error with another
error. Native framing failures use Close alone.

| Code | Close | Cause |
|---|---:|---|
| `invalid_message` | 1008 | Malformed JSON, unknown field/type or failed schema |
| `unsupported_version` | 1002 | Integer greeting version other than 1 |
| `unexpected_message` | 1002 | Wrong sender, phase or unoffered selection |
| `access_lost` | 1008 | Invalid registration, paired identity mismatch or revoked session |
| `credential_mismatch` | 1008 | Conflicting renewal or trust binding, invalid credential or rollback |
| `timeout` | 1008 | Missed deadline |
| `overloaded` | 1013 | Session queue exhausted |
| `internal_error` | 1011 | Local failure prevents safe continuation |

Reject binary with 1003, oversized text with 1009 and invalid UTF-8
with 1007 before parsing. Check JSON syntax and integer spelling, then
greeting version, schema, direction/state, negotiation and identity.
Treat an abrupt disconnect as loss of the session, never as confirmation.

Retry transient network loss, 409, 503, timeout, overload or internal
failure with fresh authentication. Draw a jittered delay uniformly from
half to all of a ceiling initially 1 second, doubling to 60 seconds;
reset after 60 seconds active. Cancel on shutdown. Stop automatic retries
on incompatible versions, malformed protocol or trust/identity failures
(including `credential_mismatch`);
require corrected configuration, credentials or software. A lost error
frame cannot be assumed delivered; treat unexplained policy close 1008
as terminal. Normal shutdown uses 1000.

Valid operations can instead yield scoped results such as `stale`,
`expired`, `unavailable`, `already_subscribed` or `capacity`. Keep the
session open. Return `unavailable` for both unknown and unauthorized
targets, without echoing private state. Reconcile only authorized state.
Never resubmit a decision automatically, even after an ambiguous failure.

Use [approval results](approvals.md#conditional-actions) for well-formed
decision conflicts, including `invalid_bound`. A cap on a denial or clear,
invalid timestamp or extra action field is `invalid_message`. Missing
capability, wrong phase or direction is `unexpected_message`. Ignore
obsolete dispatch acknowledgements; they never change a decision.

For [observation](observation.md), reject malformed or duplicate batch
entries, inconsistent snapshots, unsolicited device data, mismatched
result contents and out-of-order event positions as `invalid_message`.
Missing negotiation, wrong phase or sender, concurrent control batches
and unsolicited batch results are `unexpected_message`. Return per-ID
`events.result` statuses for valid control requests. `cursor_ahead`
requires explicit reinitialization of that cursor. Retention and
recording gaps do not terminate subscriptions. On an unusable local
cache discard it and reconnect without a tag.
