# Server configuration v1

[TG-002](https://github.com/tangguard/tangguard/issues/10) · [CFG-001](operations.md) · [POL-001](authorization.md) · [Storage](storage.md)

The [JSON Schema](../../schemas/config-v1.schema.json) describes the **decoded structure** for editors and automation. A schema pass alone cannot authorize an assignment or prove the original YAML was safe. The following checks are cumulative.

## Offline validation

```sh
tangguardctl config validate --file examples/config/unattended.yaml
tangguardctl config validate --file examples/config/fleet.yaml --json
```

Omit `--file` to read `/etc/tangguard/config.yaml`. Exit 0 means file checks passed, 1 means failure and 2 means invalid usage. JSON results go to stdout, for example `{"schema_version":1,"file_valid":true,"registrations_checked":false}`. A rejected file sets `file_valid` to false and adds `error` with `path` and `reason`. Policy indexes are zero-based in sorted name order. Diagnostics omit supplied values, input lines and parser messages.

`tangguard` runs the same preflight on the file selected by `TANGGUARD_CONFIG` (default `/etc/tangguard/config.yaml`) before verifying pinned storage and starting local administration. The in-memory `File.ValidateSnapshot` API requires an explicit registration snapshot, including for a new empty installation. `tangguardctl config check` asks the daemon to validate its configured file against the stored registrations without activating it. Automated deployment must not interpret a valid file as an activation decision.

## Advertised recovery address

Set `TANGGUARD_PUBLIC_URL=http://tang.example.com:9090` in the daemon environment
(`instance.env` for generated deployments). This is the origin **clients** use.
It does not publish ports, control authorization or change existing Clevis bindings.
Never infer it from HTTP headers. HTTPS requires `recovery.trusted_proxies`.
After editing the environment restart the Quadlet or recreate the Compose
container. Keep the old address reachable until all clients have moved.

With no origin, registrations, decisions and recovery still work. The CLI
reports the device path but cannot generate a binding. An empty variable
has the same effect as an unset one. Startup and online `config check`
validate the daemon environment; offline `config validate` checks only YAML.

**Breaking change since Alpha 1:** Remove `recovery.public_url` from YAML.
To keep generating the same binding instructions, set `TANGGUARD_PUBLIC_URL`
to its previous value. The old key is rejected even when the variable is set.

## What goes in the file

Distribute `/etc/tangguard/config.yaml` read-only. Render one complete document per server. No imports, environment expansion, secrets, device lists, backend registrations, source grants or policy inheritance between named policies. Paths for private state and PKI belong to the [storage layout](storage.md). Worker and listener resource controls require separate specification before becoming accepted keys.

- [Unattended](../../examples/config/unattended.yaml): direct HTTP, one policy, no backend listener, certificates or Home Assistant. For example, assign `automation-01` to `unattended` with source `192.0.2.15/32` via the local CLI. The file alone exposes no devices.
- [Mixed fleet](../../examples/config/fleet.yaml): HTTPS via a same-namespace proxy and two policies. Assign `automation` for unattended recovery with monitoring or `protected` for local approval with two configured responders. Both can be assigned before enrollment. Each server resolves its own registrations, including for [redundant bindings](../deployment/independent-bindings.md).

## Input and fields

Project limits: at most 1 MiB of UTF-8 before parsing, one nonempty YAML document, at most eight nested collections counting the root. Reject invalid encoding, directives, anchors, aliases, merges, explicit tags, complex/non-string keys, duplicate decoded keys at any depth and unknown fields. Check the original node stream before converting to maps or expanding references. Block and flow collections and comments are allowed.

Use plain decimal integers without signs or leading zeroes for counts and version, lowercase `true`/`false` for booleans. Do not coerce strings, nulls, floats, timestamps or YAML 1.1 boolean spellings. Quote ambiguous strings, including names such as `"on"`. Only omission selects a default. Field names and enum values are case-sensitive.

| Path | Rule |
|---|---|
| `version` | Required integer `1`. Reject unsupported versions before activation. |
| `recovery.listen` | Required `recovery` mapping. The HTTP listener defaults to `:9090` if `listen` is omitted. |
| `recovery.trusted_proxies` | Omit for direct TCP peer matching. A nonempty CIDR list explicitly enables proxy mode. Never trust a whole address family. Apply [NET-002](devices.md) even for loopback. |
| `admin.socket` | Default `/run/tangguard/admin.sock`. Absolute, clean Unix socket path below `/run/tangguard/` (at most 107 bytes on Linux); reject traversal, empty segments and NUL. Verify private ownership and permissions before serving. |
| `logging.format`, `logging.level` | Defaults `json`, `info`. Also allow `text` and levels `debug`, `warn`, `error`; identical redaction at every level. |
| `backend.listen`, `backend.public_url` | Omit the entire section to disable WSS. Otherwise require both and a `wss` origin. Never derive identity from HTTP headers. Validate private TLS material separately before serving. |
| `policies` | Required nonempty mapping. Each name and backend alias matches `[a-z][a-z0-9_-]{0,62}`. No implicit default policy. |
| `policies.<name>.approval` | Required mapping. `mode: none` accepts no other approval keys. `mode: required` permits the timing settings below and always supports [local decisions](administration.md#local-recovery-decisions). |
| `policies.<name>.backends` | Optional [backend permissions](#backend-access-m4-design) by alias. Omission delegates nothing. |
| `policies.<name>.key_rotation` | Optional [advisory schedule](../security-defaults.md). Defaults: `enabled: true`, `recommended_interval: 365d`, `warning_period: 30d`, `historical_review_after: 90d`. Even if disabled, validate supplied values and require warning shorter than interval. |

Listeners use `:port`, `IPv4:port` or `[IPv6]:port`, numeric port 1–65535 without leading zeroes. No DNS resolution for binds. Reject overlapping binds, including a wildcard on the same port; treat unspecified addresses conservatively across both families. Origins use a lowercase scheme, ASCII DNS hostname or IP literal (bracket IPv6), optional port with the same bounds, **no** credentials, path (even `/`), escapes, query or fragment. Reject whitespace, zones and mapped IPv6 literals. An external port need not equal the bind port. Verify actual source preservation when [commissioning](../deployment/podman-networking.md).

## Effective approval settings

| Required-mode key | Default | CLI device override |
|---|---|---|
| `inactivity_timeout` | `120s` | Yes |
| `absolute_lifetime` | No cap | Yes, may introduce or shorten a cap |
| `grant_lifetime` | `120s` (maximum `120s`) | No |

Durations are positive whole decimal numbers with one unit: `s`, `m`, `h` or `d` (24 hours); rotation uses `d` only. No leading zeroes, fractions, compound units or implicit units. Reject overflow before multiplication into signed 64-bit nanoseconds or deadline arithmetic. Validate each policy independently, then apply explicit overrides to resolved defaults. A cap must be at least the inactivity timeout at both stages. Removing an override restores inheritance. Neither inactivity nor an absolute cap changes a grant already issued.

Remove `denial_cooldown` from earlier development configurations before upgrading. The strict loader rejects this obsolete field. [Explicit denials](../decisions/0040-reversible-decisions.md) do not expire and have no timing override.

The [two-minute defaults](../decisions/0031-protected-retry-window.md) apply only to omitted fields. To limit exposure where retries are reliably fast, explicitly shorten both timers:

```yaml
policies:
  protected-strict:
    approval:
      mode: required
      inactivity_timeout: 30s
      grant_lifetime: 30s
```

## Backend access (M4 design)

**Remote sessions are not available yet.** The loader and editor schema accept the
[ADR-0044](../decisions/0044-backend-permissions.md) roles below. This
build warns at startup when backend settings are present. A top-level
`backend` listener enables [managed PKI initialization](../deployment/private-pki.md#initialization)
on fresh `init`. [Local enrollment](administration.md#backend-pairing) is available.
On `main`, the daemon now binds `backend.listen` at startup with
[managed mutual TLS](../deployment/private-pki.md#listener-on-main).
It supports WebSocket upgrade and framing. Application greetings do not
establish sessions yet. Use local approval for protected devices.

```yaml
policies:
  unattended:
    approval: {mode: none}
  unattended-monitored:
    approval: {mode: none}
    backends:
      homeassistant:
        observe: true
  protected:
    approval:
      mode: required
      inactivity_timeout: 120s
      grant_lifetime: 120s
    backends:
      homeassistant:
        allow_override: true
        observe: true
        respond: true
      slack:
        respond: true
  protected-local:
    approval: {mode: required}
    backends:
      homeassistant:
        observe: true
  local-only:
    approval: {mode: required}
```

`policies.<name>.backends` is an optional mapping keyed by distinct
backend aliases. Omission or `{}` delegates nothing. Each entry is a
mapping of strict booleans, all defaulting to `false`:

| Flag | Effect | Constraint |
|---|---|---|
| `observe` | Synchronize visible inventory, receive [read-only Tang key advisories](../decisions/0047-observer-key-maintenance.md) and access live and retained recovery and request events | Either approval mode |
| `respond` | Review requests, approve, deny and reverse this backend's decisions | Requires `approval.mode: required` |
| `allow_override` | Also reverse decisions by other responders or the local CLI | Requires `respond: true` |

Reject entries granting no access, duplicate keys, unknown permissions,
nulls, invalid aliases and wildcards. In `protected`, either responder
can decide first, but only Home Assistant gets history and may override
another decision. `protected-local` permits observation without remote
decisions. `local-only` needs no backend.

Keep the top-level `backend` listener separate. Replace the rejected
draft `approval.backend: home` with `backends: {home: {respond: true}}`
**beside** `approval`, not inside it. Existing
standalone policies and their timing settings need no changes.

Under [ADR-0049](../decisions/0049-confirmed-backend-access.md), even
assigned policies may await enrollment. Validate every role but report
an unenrolled alias as configured with no effective access. Do not block
startup, device assignment, local decisions or unattended recovery.
Require the WSS listener for pairing and remote operation. Resolve roles
on each device from the authenticated registration's exact local alias.
Confirmed enrollment activates matching roles immediately. Later YAML
activation or device reassignment changes access without re-pairing.
Suspension and revocation block the registration across restart; neither
connectivity nor an alias alone authenticates a caller.

`File.ResolveAccess` validates the registration snapshot, including
unassigned policies. `Configured` looks up policy and alias for local
preview. `Effective` looks up immutable registration and device IDs.
An active registration with a configured listener retains permissions
while offline. Disabled devices retain only observation. Missing policies
grant nothing. Rebuild the view after changes; a permission alone does
not prove session readiness, credential validity or decision ownership.

## History retention (schema 9)

Optional top-level setting on `main` (not in the published alphas):

```yaml
history:
  max_size: 10MiB
```

Default `10MiB` (10,485,760 bytes) across all devices, regardless of
observer configuration. Use a positive decimal byte count or a positive
integer with case-sensitive binary suffix `KiB`, `MiB` or `GiB`. Reject
fractions, signs, leading zeroes, signed 64-bit overflow and budgets
below one maximum event (1,024 bytes). Reducing this setting permanently
evicts the oldest entries during startup. Increasing it cannot recover them.
No age or event-count cutoff. This bounds [logical operational history](storage.md#operational-history-schema-9),
not database file size, permanent audit or authorization state.

Granting `observe` also grants access to retained events from **before**
assignment. Review that disclosure before assigning a shared policy.

## Validation and activation

1. **File preflight:** apply all syntax, structure and field checks, including unassigned policies. A file-only result must explicitly report that registrations were not checked; it cannot substitute for pre-activation validation.
2. **Effective preflight:** validate a consistent snapshot of CLI-owned state on startup, restore and mutation. Reject duplicate IDs or aliases within each namespace, new dangling device-to-policy assignments, inconsistent registration records and invalid overrides. Distinguish an unenrolled policy alias from a corrupt registration. A disconnected responder blocks its own grants at runtime. Keep incomplete provisioning disabled. Never reinterpret missing storage as an empty fleet.

3. **Source rules:** require nonempty CIDRs per assigned device. Parse with `net/netip`; reject host bits, zones, mapped IPv6, duplicates and overlaps within one list. Different devices may share sources. Detect coverage of a whole family even via adjacent prefixes (e.g. both IPv4 `/1`s). Reject such proxy trust outright. For unattended devices require a separate explicit CLI acknowledgment for each unrestricted family, bound to the device, policy assignment and source set. Revalidate on edits; a protected-to-unattended change cannot inherit consent. Never infer consent from `mode: none`.
4. **Commit or reject:** reject the entire candidate on any error. Apply YAML only on restart; serialize CLI changes against the validated revision. Preserve denials and other prohibitions. Report a stable field path and reason, never raw parser output, input lines, credentials or binding URLs. See [operations](operations.md) for CLI conventions.

### Missing assigned policy

When an otherwise valid file omits a stored policy name, `ResolveExisting`
excludes that registration from effective assignments. Log `missing_policy`
with the device and policy at startup. Never reuse a previous policy or
select a default. Invalid YAML, an empty policy map, invalid source lists
and inconsistent storage remain fatal.

Block advertisements, recovery, binding instructions, local decisions
and all policy-derived backend access for the affected device. Reconcile
before serving: cancel pending work and revoke grants. Preserve source
denials, enabled state, identity, keys, bindings and retained history.
Unrelated devices and administration remain available.

Reject creation, explicit assignment or enabling with an absent policy.
Restore the definition and restart, or use
`tangguardctl device set NAME --policy EXISTING` against the active
configuration. Normal eligibility checks still apply. Protected recovery
requires fresh demand.

## Acceptance cases for the validator

Both example files must pass file preflight. Test each rejection independently, including mutations of otherwise valid fixtures:

- Duplicate `mode` using a quoted second key, unknown nested field, `devices` or `backends` at root, second document, anchor/merge, tag, oversized or deeply nested input.
- `version: "1"`, `mode: off`, a responder on `none`, an empty backend alias on `required`, `max_recoveries`, `121s` grant, `0s`, `106752d`, cap below overridden inactivity, warning equal to interval.
- Empty proxy list, overlapping bind, origin with userinfo, proxy trust composed of two `/1`s, non-network CIDR, mapped address, broad unattended assignment without confirmation.
- Zero registered backends succeeds even with assigned observer and responder roles. Isolate missing assigned policies. Reject inconsistent identities or attempted cap extension without partial activation. An absent or disconnected backend never converts a protected assignment to unattended.
