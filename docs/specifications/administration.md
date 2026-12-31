# Local administration

[ADR-0036](../decisions/0036-local-administration.md) · CLI-001 · STATE-001

## Find a command

Use `tangguardctl --help` to start, then open a command group or append
`--help` (or `-h`) at any level. Help needs no configuration, socket or
storage access. For example, inside a running Podman container:

```sh
podman exec tangguard tangguardctl device
podman exec tangguard tangguardctl device create --help
podman exec tangguard tangguardctl help device requests approve
```

With Docker Compose replace `podman exec` with `docker compose exec`.
For a one-shot container pass the command directly after the image name,
for example `podman run --rm --network=none "$image" init --help`.
Use exact command names and separate flag values with a space. Repeat
`--allow-source` for multiple CIDRs. Help goes to stdout; invalid usage
goes to stderr with exit 2. Operational errors exit 1.

## Backend initialization and inspection

On `main`, use the running daemon's local administration socket. Each
command accepts `--socket PATH` and `--json`. The daemon uses its active
configuration; restart after changing YAML. To review a policy alias,
no listener is required:

```sh
tangguardctl backend access homeassistant
tangguardctl backend list --json
```

`access NAME` reports each matching policy's configured permissions,
including policies without devices. It lists assigned device names, IDs,
enabled states and effective permissions at the same storage revision.
Counts include each device once. Disabled devices can retain observation.
An unenrolled, suspended or revoked alias, or a disabled listener, gives
zero effective access. Roles alone do not prove authentication or readiness.
See [permission review](../deployment/private-pki.md#review-access-before-enrollment).

On an existing installation, configure `backend.listen` and
`backend.public_url`, restart, then run `tangguardctl backend init`.
This creates the [managed credentials](storage.md#managed-backend-credentials-m4-design)
once. Restart after initialization to start the backend TLS listener.
Include `data/pki` in coordinated backups. Repeating the command
verifies existing credentials. A missing listener returns
`invalid_configuration`; damaged or interrupted PKI returns
`invalid_key_inventory` and requires reconciliation. Never delete keys
to retry initialization.

`list` shows enrolled aliases, IDs, registration state, connection,
independent suspension and credential expiry. `show NAME` adds the credential revision and, when
present, issuer generation, validity start and SHA-256 certificate pin.
An unknown alias returns `backend_not_found` for `show` but is a valid
preview for `access`.

JSON schema version 1 includes `instance_id`, `revision`, `changed`,
`listener_configured`, optional `origin`, `sessions_available`, `pki`
(`uninitialized`, `ready` or `invalid`), `generation` and `registrations`.
`access` adds `alias`, `enrolled`, `configured_devices`, `effective_devices`
and `policies` inside the `access` object. Empty collections are arrays.
Times are UTC. A supplied `TANGGUARD_INSTANCE_ID` must match before mutation.
`sessions_available` reports whether the daemon is running its backend
listener. It does not show client connectivity, readiness or device access.
Each registration has a separate `connection` field in JSON and a
`CONNECTION` column in text:

- `disconnected`: no current connection. An active backend may be offline.
- `connecting`: the authenticated backend reserved the connection at
  upgrade but has not completed `hello` → `welcome` → `ready`.
- `ready`: the client completed the application handshake.

Connection state is a live observation. It can change without a new
administrative revision and resets on restart. A ready backend has no
permissions beyond the configured roles and negotiated capabilities.
The [current handshake](../deployment/private-pki.md#listener-on-main)
selects no application capabilities.

## Backend pairing

On `main`, initialize the listener credentials first. Transfer a fresh
[signed request](../protocol/pairing.md) from the intended backend over
a trusted channel. For example (abbreviated request):

```sh
tangguardctl backend pair homeassistant --request tgcsr1_EXAMPLE.CHECKSUM
```

Check the installation ID, origin, alias, policies and devices on stderr.
Confirm with `y` or `yes` at the terminal. Empty input, EOF, no terminal
or any other answer cancels. Return the single `tgpair1_` line on stdout
to the originating flow. No JSON mode: the response is already a
checksummed transfer. Home Assistant setup is still pending.

- Use `--request-file PATH` instead of `--request` for a regular file
  containing one request with optional LF or CRLF. No symlinks.
- `--dry-run` validates and prints the review only. `--yes` authorizes
  without reading input. They are mutually exclusive. Both use the same
  validation as interactive pairing.
- `--replace` alone requires an active registration and a fresh key. Check the
  immutable backend ID. The old certificate becomes invalid at commit.
  For a revoked registration see [reactivation](#backend-lifecycle).

The daemon validates the signed request on both calls. It holds no lock
during review and recomputes the confirmation digest under the writer
lock. Changed configuration, revision, request or registration requires
a fresh review (`stale_revision`). A reused key or incompatible registration
returns `backend_conflict`. A missing or damaged PKI returns
`invalid_key_inventory`. If the response is lost, check `backend show NAME`
before retrying: committed credentials require a fresh request and replacement.

## Backend lifecycle

Use the local socket and the registered alias. The following commands
work with a disabled backend listener or damaged backend credentials.
They require healthy registration and audit storage.
Suspension, replacement, revocation and removal retire the affected
connection at commit, including setup in progress. The command does not
wait for the peer to acknowledge closure. Resume and reactivation require
fresh authentication. Other registrations stay connected.

```sh
tangguardctl backend suspend homeassistant
tangguardctl backend resume homeassistant
tangguardctl backend revoke homeassistant --dry-run
tangguardctl backend remove homeassistant --dry-run --json
```

- **Suspend** immediately blocks access. Credentials continue to age.
  **Resume** immediately clears suspension. If the registration was also
  revoked, it stays revoked and has no access.
- **Revoke** invalidates the credential but preserves the immutable ID,
  permissions configuration and any suspension. Confirm with `y` or `yes`
  at the terminal (default No).
- **Remove** permanently retires the registration. Type `remove NAME`
  using the exact alias to confirm. YAML stays intact: pairing the alias
  again creates a fresh ID subject to current permissions, including
  access to retained events. Retired keys cannot be reused.

For revoke and remove, `--dry-run` prints a preview only. For automation,
instead supply `--confirm-backend-id ID` with the independently verified
immutable ID. A generic `--yes` is not accepted. The CLI obtains a fresh
preview even in automation. The daemon checks the installation, operation,
registration, revision, active configuration and access again at commit.
On `stale_revision`, inspect the current registration before retrying.
Declining, EOF or no terminal cancels interactive changes (`backend_cancelled`).
Unknown registrations return `backend_not_found`; invalid transitions,
including repeating suspension or revocation, return `backend_conflict`.

All four commands accept `--socket PATH` and `--json`. For revoke and
remove, JSON requires either a dry run or explicit ID. Schema version 1
returns `instance_id`, `revision`, `action`, `alias`, `backend_id`,
`dry_run`, `changed`, `state`, `suspended` and `configured_devices`.
State describes the current registration on preview and the committed
result on success (`removed` for removal). The count reflects YAML
assignments, not effective authority.

To **reactivate** a revoked backend, first lift any suspension, then use
the [pairing workflow](#backend-pairing) with a fresh key and request:

```sh
tangguardctl backend pair homeassistant --replace --reactivate --request tgcsr1_EXAMPLE.CHECKSUM
```

Confirm the retained backend ID and review current permissions. Only
the new credential becomes valid. Reactivation requires healthy PKI.

## Optional shell completion

Fresh `init` deployments include `shell/` with executable wrappers (0700)
and completion scripts (0600). From the host installation directory, choose
**one** setup. Skip the wrapper if you already use a native CLI. Examples
use Bash with `bash-completion`; for other shells skip the Bash script step.

**Rootless:** as the installing user, symlink files you own. Keep the
installation path stable. Replace `tangguardctl-podman` with
`tangguardctl-docker` for Docker.

```bash
mkdir -p "$HOME/.local/bin"
ln -sT "$PWD/shell/tangguardctl-podman" "$HOME/.local/bin/tangguardctl"

completions="${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions"
mkdir -p "$completions"
ln -sT "$PWD/shell/tangguardctl.bash" "$completions/tangguardctl"
```

**Rootful:** in a root shell, install root-owned copies instead of linking
to service-writable files. Use `tangguardctl-docker` for Docker Compose.
Review the copies before executing or sourcing them.

```bash
install -Dm700 shell/tangguardctl-podman "$HOME/.local/bin/tangguardctl"

completions="${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions"
install -Dm600 shell/tangguardctl.bash "$completions/tangguardctl"
```

Ensure `$HOME/.local/bin` is on your PATH and remove any competing alias.
Both wrappers use `exec` against the generated container name `tangguard`
from any working directory. They allocate a terminal only when both stdin
and stdout are terminals, skipping it for pairing `--dry-run` and `--yes`.
Container TTYs merge streams; for scripted capture use `--yes` only after
authorizing the operation. Current wrappers read `backend pair --request-file`
on the host with `od` and `awk`, passing the bounded public request as
an argument. Other paths and **all** paths with older wrappers refer to
the container. Existing wrappers are not rewritten on upgrade. Use
`--request` with older wrappers. Run `tangguardctl status` to check the target.

In Bash, run `source "$completions/tangguardctl"` for this session. For
other shells create the destination directory, then use an absolute symlink
for rootless installations or a reviewed root-owned copy for rootful ones:

* **Zsh:** `shell/tangguardctl.zsh` → `~/.zfunc/_tangguardctl`.
  Put `fpath=("$HOME/.zfunc" $fpath)` before `autoload -Uz compinit; compinit`
  in `~/.zshrc`.
* **Fish:** `shell/tangguardctl.fish` → `~/.config/fish/completions/tangguardctl.fish`
  (adjust for a custom `XDG_CONFIG_HOME`).
* **PowerShell on Linux:** `shell/tangguardctl.ps1` → `~/.config/powershell/tangguardctl.ps1`.
  Add `. "$HOME/.config/powershell/tangguardctl.ps1"`
  to `$PROFILE`.

Try `tangguardctl device cr` followed by Tab. The scripts ask the current CLI
for command and flag names, never the daemon for device data. With a wrapper
the container must be running. New commands and flags need no script refresh.
If the completion protocol or shell integration changes, regenerate the script
with `tangguardctl completion SHELL` (`bash`, `zsh`, `fish` or `powershell`),
replace the target in `shell/` or the reviewed root-owned copy, and restart
the shell. Neither image replacement nor repeated `init` updates these files.

## Start and check the server

Start the daemon with the independently recorded `TANGGUARD_INSTANCE_ID`, read-only YAML and private writable data directory. It holds the instance lock until shutdown. Prepare `/run/tangguard` as the service UID, mode 0700 (e.g. systemd `RuntimeDirectory=tangguard` and `RuntimeDirectoryMode=0700`). Keep ancestor directories trusted. A custom `admin.socket` requires the same private parent under `/run/tangguard`. Use `--socket /absolute/path` on the CLI for non-default paths.

Start `tangguard` without arguments. Configure bootstrap settings only through
the environment. `TANGGUARD_CONFIG` defaults to `/etc/tangguard/config.yaml`
and `TANGGUARD_DATA_DIR` defaults to `/var/lib/tangguard`. An explicitly empty
path variable is an error. These settings do not change the CLI's initialization
directory or override YAML policy.

If configuration is absent, data is absent or demonstrably empty, and the
identity variable is unset, print first-run guidance to stderr and exit 1
without writing anything. Packagers may supply `/usr/share/tangguard/getting-started.txt`
as a trusted regular UTF-8 text file of at most 16 KiB, outside writable
service state. Display it literally; use generic native guidance when unavailable.
Existing state, unreadable directories, a supplied pin (even empty), or invalid
configuration require diagnostics instead. Never initialize on daemon startup.

```sh
tangguardctl status --json
tangguardctl storage inspect
tangguardctl storage check --json
tangguardctl config check
```

`status` reports administration and recovery readiness separately. An exit code of zero means the administrative query succeeded, **not** that Clevis can recover. `recovery_ready: true` means the unattended service passed startup checks. Before migration, bind both listeners and run a confined recovery POST with a disposable key pair in the private socket directory. Remove the pair before proceeding. Failure stops startup. Serve only after storage and registration checks. Readiness does not retest the worker on each query, verify network reachability or guarantee individual device eligibility. A damaged registration remains isolated; use `storage check` for inventory health.

Use `config validate --file PATH` for an offline file, `config check` to reread the daemon's configured path against the current registration snapshot. It does not apply the candidate. A single-file container bind mount may still refer to the old inode after a host-side replacement; recreate the mount before relying on new contents.

`config check` exits 1 for missing assigned policies, including on disabled
devices. JSON reports `invalid_configuration` with `missing_policies`,
an array of `{device, policy}` pairs. `device list` and `device inspect`
show the **active** problem as `missing_policy` (`"missing_policy":true`
in JSON). This [device-level block](configuration.md#missing-assigned-policy)
does not fail service readiness or `storage check`.

## Operational history

Run these commands against the running server:

```sh
tangguardctl history
tangguardctl history laptop --limit 50 --wide
tangguardctl history --device-id "$device_id" --json
tangguardctl status --json
```

`history` shows the newest 20 retained events across all devices, in
descending event ID order with UTC timestamps. Use `--limit` for 1–1,000
events. `--wide` adds event and device IDs, approval mode, decision origin
and permit counts. Copy the immutable device ID from that view into
`device_id` for the third example.

A name selects the **current registration**. After a rename, query the
new name. Earlier events show `desktop → workstation`. Disabled devices
show `(disabled)`. After purge, use `--device-id` instead of a name to
find retained events marked `(deleted)`. Reusing the name never transfers
the old history. An unknown name returns `device_not_found`; a valid ID
with no retained events returns an empty list.

`requests.consumed` means the last permit was spent. `recovery.succeeded`
means Tang returned a validated success, not that the client received it,
unlocked a disk or booted. See the [event catalogue](storage.md#facts-and-ordering).
Routine pending retries, advertisements and administrative comments are
excluded. Use `device requests list` for actionable requests.

JSON includes `schema_version: 1`, `instance_id`, `stream_id` and `events`
even when empty. Each event includes `event_id`, RFC 3339 `occurred_at`,
`event`, `device_id`, historical `device_name`, `current_name` (null after
purge) and `device_status` (`enabled`, `disabled` or `deleted`). `source`,
`mode`, `origin` and `permits` appear when applicable. `--wide` only
affects text.

`status` reports history separately from recovery readiness. In JSON,
`history.recording` is `ok`, `degraded` if recording failed at least once
since startup, or `unavailable` if statistics cannot be read. Check the
service logs for gaps. Recording continues after a recoverable failure;
missing events are not reconstructed. Even `ok` cannot guarantee a
complete log. `history.retained_events` and `history.retained_bytes`
are omitted when unavailable. `history.max_bytes` is the active logical
budget (`history.max_size`, default `10MiB`), not disk usage. Oldest
events are evicted first across all devices. The permanent administrative
audit is separate.

## Local recovery decisions

Set `approval: {mode: required}` on a named policy for manual approval.
No backend listener, certificate or continuously running CLI is needed.
After a protected client attempts recovery, check the device and exact
source IP, then choose **one** action with the ID from the listing:

```sh
tangguardctl device requests list
tangguardctl device requests list laptop
tangguardctl device requests approve laptop A7K2M9W4RQ
# Alternatively, deny the source:
tangguardctl device requests deny laptop A7K2M9W4RQ --reason "Unexpected boot"
```

Decisions take effect immediately without a confirmation prompt. A pending
POST gets 403. Approval permits **later** matching retries, up to the device's
volume count within the grant lifetime. Clients doing a one-shot decrypt must retry.
Denial persists for this device and exact IP across keys. Clients sharing
an IP can share a grant or denial. Review the source before deciding.

The list includes active candidates, unused grants and recent matching
denied demand. Deny an unused grant to revoke remaining permits, or approve
recent denied demand to reverse the restriction. Use `device denials list`
for inactive denials and `device denials clear` to lift one without granting.

IDs are ten case-insensitive characters. Routine retries and restart preserve
them; changed membership, a decision or permit use invalidates them. List
again after a conflict. Decision output shows the **new** ID. `--json`
returns `schema_version: 1` and `requests` with device, ID, source, status,
`volumes`, `spent`, `remaining` and applicable UTC expiry and actor. Filter by device
if the fleet exceeds 16,384 rows. Both decisions accept `--reason`; all
three commands support `--socket`.

The socket actions are `requests.list`, `requests.approve` and `requests.deny`.
Only the latter two accept `request_id` and require both it and `name`.
Committed decisions log `origin=local`, the device, source, selected ID and
outcome at info level. The optional comment stays in the durable audit.

## Transport and authorization

HTTP over a filesystem Unix stream socket only, default `/run/tangguard/admin.sock`. Run the CLI under the daemon's effective UID. Both ends check Linux `SO_PEERCRED`; socket mode 0600. Refuse symlinks, non-sockets, unsafe ownership or permissions and active listeners. A stale owned socket can be replaced only on connection refusal. Keep the socket out of backups. The CLI ignores HTTP proxy settings, refuses redirects and does not fall back to database access.

Use an exact bodyless GET without query or path normalization for these diagnostics:

| Route | Result |
|---|---|
| `/v1/status` | Active instance, readiness and history recording statistics |
| `/v1/storage/inspect` | Current in-memory instance and revision |
| `/v1/storage/check` | Recheck the open database, path identity, integrity, schema and audit consistency under serialization |
| `/v1/config/check` | Validate configured YAML without activating it |

For read-only history use `POST /v1/history` with a compact
[HistoryRequest](../../internal/storage/history_local.go), for example
`{"name":"laptop","limit":20}`. Supply at most one of `name` and
`device_id`. The same content type, request size and canonical encoding
rules apply as for devices. The client limits history replies to 2 MiB.

For [device administration](devices.md#local-provisioning) use `POST /v1/devices` with `application/json`, a compact [Request](../../internal/storage/devices.go) without trailing newline, maximum 4096 bytes. Actions: create, list, inspect, rename, binding, enable, disable, denials.list, denials.clear, source.add, source.remove, source.set, policy.set, keys.list, purge.preview, purge.commit. A supplied instance pin is checked before mutation. The daemon uses its active configuration. The optional `reason` on mutations is a persistent local audit comment. Only `denials.clear` accepts and requires exactly one of `source` (one IP address) or `all: true`.

`purge.preview` returns the revision and inventory digest under serialization. The CLI holds no transaction or lock during confirmation. `purge.commit` requires the instance pin, name, device ID, revision, digest and explicit key-loss acknowledgement, plus missing-key acknowledgement when applicable. The daemon rechecks the target and current inventory before committing intent. See [permanent cleanup](devices.md#permanent-cleanup).

Use `tangguardctl` and `tangguard` from the same development build. Until the first supported release, the v1 administrative protocol may change between builds. From that release onward, breaking changes require a new protocol version.

The wire response is one compact newline-terminated JSON object in the fixed field order of [Response](../../internal/admin/protocol.go). Check `protocol_version: 1` independently of CLI JSON and database schema. No additional, duplicated or differently cased fields. The client limits diagnostic responses to 4096 bytes except for configuration checks (192 KiB for up to 1,024 missing assignments). Device responses are limited to 8 MiB. No persistent connections; at most 16 active administrative connections, 3-second request read and 10-second write/client timeouts. SIGTERM or SIGINT stops admission, allows up to five seconds for HTTP shutdown and releases the socket and instance lock. Recovery draining is separate future work.

Unknown routes and unsupported requests fail. CLI operational errors include `admin_unavailable`, `invalid_admin_response`, `storage_unhealthy`, `invalid_configuration` and `invalid_instance_pin`. Never echo raw wire, configuration or database errors. See [offline diagnostics](storage.md#offline-cli) for a stopped daemon.
