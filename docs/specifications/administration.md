# Local administration

[ADR-0036](../decisions/0036-local-administration.md) · CLI-001 · STATE-001

Start the daemon with the independently recorded `TANGGUARD_INSTANCE_ID`, read-only YAML and private writable data directory. It holds the instance lock until shutdown. Prepare `/run/tangguard` as the service UID, mode 0700 (e.g. systemd `RuntimeDirectory=tangguard` and `RuntimeDirectoryMode=0700`). Keep ancestor directories trusted. A custom `admin.socket` requires the same private parent under `/run/tangguard`. Use `--socket /absolute/path` on the CLI for non-default paths.

```sh
tangguardctl status --json
tangguardctl storage inspect
tangguardctl storage check --json
tangguardctl config check
```

`status` reports administration and recovery readiness separately. An exit code of zero means the administrative query succeeded, **not** that Clevis can recover. Use `config validate --file PATH` for an offline file, `config check` to reread the daemon's configured path against the current registration snapshot. It does not apply the candidate. A single-file container bind mount may still refer to the old inode after a host-side replacement; recreate the mount before relying on new contents.

## Transport and authorization

HTTP over a filesystem Unix stream socket only, default `/run/tangguard/admin.sock`. Run the CLI under the daemon's effective UID. Both ends check Linux `SO_PEERCRED`; socket mode 0600. Refuse symlinks, non-sockets, unsafe ownership or permissions and active listeners. A stale owned socket can be replaced only on connection refusal. Keep the socket out of backups. The CLI ignores HTTP proxy settings, refuses redirects and does not fall back to database access.

Use an exact bodyless GET without query or path normalization for these diagnostics:

| Route | Result |
|---|---|
| `/v1/status` | Active instance and readiness |
| `/v1/storage/inspect` | Current in-memory instance and revision |
| `/v1/storage/check` | Recheck the open database, path identity, integrity, schema and audit consistency under serialization |
| `/v1/config/check` | Validate configured YAML without activating it |

For [device administration](devices.md#local-provisioning) use `POST /v1/devices` with `application/json`, a compact [Request](../../internal/storage/devices.go) without trailing newline, maximum 4096 bytes. Actions: create, list, inspect, rename, binding, enable, disable, source.add, source.remove, source.set, policy.set, keys.list, purge.preview, purge.commit. A supplied instance pin is checked before mutation. The daemon uses its active configuration. The optional `reason` on mutations is a persistent local audit comment.

`purge.preview` returns the revision and inventory digest under serialization. The CLI holds no transaction or lock during confirmation. `purge.commit` requires the instance pin, name, device ID, revision, digest and explicit key-loss acknowledgement, plus missing-key acknowledgement when applicable. The daemon rechecks the target and current inventory before committing intent. See [permanent cleanup](devices.md#permanent-cleanup).

Use `tangguardctl` and `tangguard` from the same development build. Until the first supported release, the v1 administrative protocol may change between builds. From that release onward, breaking changes require a new protocol version.

The wire response is one compact newline-terminated JSON object in the fixed field order of [Response](../../internal/admin/protocol.go). Check `protocol_version: 1` independently of CLI JSON and database schema. No additional, duplicated or differently cased fields. The client limits diagnostic responses to 4096 bytes and device responses to 8 MiB. No persistent connections; at most 16 active administrative connections, 3-second request read and 10-second write/client timeouts. SIGTERM or SIGINT stops admission, allows up to five seconds for HTTP shutdown and releases the socket and instance lock. Recovery draining is separate future work.

Unknown routes and unsupported requests fail. CLI operational errors include `admin_unavailable`, `invalid_admin_response`, `storage_unhealthy`, `invalid_configuration` and `invalid_instance_pin`. Never echo raw wire, configuration or database errors. See [offline diagnostics](storage.md#offline-cli) for a stopped daemon.
