# Configuration, storage and operations

## Host time

**Protected recovery requires accurate, continuously synchronized server
time.** Configure Chrony, systemd-timesyncd or an equivalent trusted host
service. Ensure synchronization before enabling protected work, including
after a cold boot or restore. Monitor it on the host. A running service
alone does not demonstrate synchronization. For example, check the selected
source, offset and leap status with `chronyc tracking` on Chrony hosts.

If time is suspect, keep protected recovery offline, correct the host clock
and reconcile outstanding decisions before reconnecting. Check container
access to `CLOCK_BOOTTIME` if elapsed time is unavailable. Never grant the
container clock-setting privileges. A plausible wrong UTC reading after
restart may make expired authority appear current; see
[ADR-0039](../decisions/0039-authorization-continuity.md).

Unattended HTTP recovery and enforcement of stored denials do not require
synchronization. TLS certificate validation and [grouped approvals](../deployment/private-pki.md)
have their own time requirements.

## Configuration

See the [v1 configuration contract](configuration.md) for field definitions, complete examples and effective validation rules. Unattended and locally approved recovery need no certificates, backend listener or reverse proxy:

```yaml
version: 1
recovery:
  listen: ":9090"
admin:
  socket: /run/tangguard/admin.sock
policies:
  unattended: {approval: {mode: none}}
  manual: {approval: {mode: required}}
```

Ansible can distribute this file to multiple hosts. Use [local decisions](administration.md#local-recovery-decisions) for `manual`. The following [M4 design fragment](configuration.md#backend-access-m4-design) requires the private identities described in [PKI-001](../protocol/README.md) for remote operation. Top-level `backend` configures the listener; policy-level `backends` names aliases and their permissions. The WSS address must match the server certificate.

```yaml
backend:
  listen: ":9443"
  public_url: "wss://approval.example.com:9443"
policies:
  protected:
    approval:
      mode: required
      inactivity_timeout: 120s
      grant_lifetime: 120s
      # Optional: absolute_lifetime: 1h
    backends:
      home:
        respond: true
```

For **optional HTTPS recovery**, set `TANGGUARD_PUBLIC_URL=https://tang.example.com` in `instance.env` and replace only the recovery section. This example assumes a same-network-namespace proxy and a private loopback origin:

```yaml
recovery:
  listen: "127.0.0.1:9090"
  trusted_proxies: ["127.0.0.1/32"]
```

The public URL determines the binding URL, not the listener protocol. Require the proxy to **overwrite** `X-Forwarded-For` with the verified client IP, preserve the raw request target, disable caching and retries, and redact paths. For nginx use `proxy_set_header X-Forwarded-For $remote_addr;` with a verified incoming peer, never `$proxy_add_x_forwarded_for`. Do not normalize request paths or forward chunked bodies. Prevent untrusted access to the origin. Loopback is not shared across separate network namespaces; for other topologies use a restricted private network and verify the actual proxy peer. Never forward a backend certificate identity over HTTP.

**NET-004.** Recovery and backend listeners MUST use separate addresses and route sets with independent limits. No plaintext approval or management endpoint. Only local administrators may access the CLI socket through restricted directory and socket permissions. Do not mount it into the proxy. Unavailable backend credentials must never cause a plaintext fallback or relax a protected policy.

**CFG-001.** Load strict versioned YAML at startup. Reject unknown or duplicate keys, invalid counts and nonpositive durations. Validate CLI mutations against the same effective configuration: reject missing policies, empty role grants, duplicate identities, invalid CIDRs and empty source lists. Require an additional deliberate opt-in for unrestricted unattended access. Both recovery modes support zero enrolled backends.

YAML owns settings and named policies, including [backend roles](configuration.md#backend-access-m4-design). Reject `devices` and backend registration maps. The CLI owns assignments, source lists, backend identities and optional per-device overrides for inactivity and absolute pending lifetime on protected devices. Resolve defaults → policy → explicit timing override; removing an override restores inheritance. Require positive representable durations and the [grant bounds](authorization.md); no absolute cap unless configured. Reject a cap shorter than inactivity. Overrides cannot disable a policy cap or change approval mode or backend.

Validate a candidate against **all** assignments before activation. Block only devices with a [missing assigned policy](configuration.md#missing-assigned-policy). Reject invalid overrides and implicit weakening to unrestricted unattended recovery. A configured backend alias grants no access until [confirmed enrollment](../deployment/private-pki.md#review-access-before-enrollment). For v1 validate offline or via local preflight and apply YAML on restart. A failed candidate cannot partially apply. Provision replacements and reassign before removing a policy to avoid interruption. See [storage and precedence](storage.md).

**STATE-001.** Follow [ADR-0018](../decisions/0018-persistent-operational-metadata.md), [ADR-0039](../decisions/0039-authorization-continuity.md) and the [storage contract](storage.md). Validate expected storage before service. Persist immutable key generations, registrations, revocations, suspensions and indefinite denials. Resume only eligible, unexpired server interactions and grants after local revalidation. Require fresh authentication for remote actions. A remote operation cannot lift administrative restrictions. Reversing a local recovery decision requires [explicit delegation](../decisions/0044-backend-permissions.md).

**CLI-001.** The local CLI is the administrative authority. Specify provisioning, inspection, backend registration/revocation and suspension workflows with non-secret output, stable failure codes and explicit handling of partial writes. No arbitrary remote command execution. Key deletion, private export and root CA management remain local.

The first command performs [file preflight](configuration.md#offline-validation). See [device administration](devices.md#ongoing-administration) and [local decisions](administration.md#local-recovery-decisions) for currently supported operations. Key rotation is planned.

```text
tangguardctl config validate
tangguardctl device create automation --volumes 1 --policy unattended --allow-source 2001:db8::10/128
tangguardctl device create laptop --volumes 1 --policy protected --allow-source 2001:db8:20::/64
tangguardctl device list
tangguardctl device inspect laptop
tangguardctl device inspect laptop --json
tangguardctl device keys list laptop
tangguardctl device set laptop --name personal-laptop
tangguardctl device keys rotate personal-laptop
tangguardctl device set personal-laptop --enabled false --reason "Reported missing"
tangguardctl device set personal-laptop --enabled true
```

Support structured JSON output for automation. Provide list, source add/remove/set, policy reassignment, timing overrides, disablement, key inventory and explicit historical key retirement. Return the immutable ID, recovery URL and verified signing thumbprint to the local operator; keep URLs out of logs. Register backends locally and revoke by stable identity. Derive device scope from the assigned policy, never a separate CLI grant. Rename preserves ID, keys and bindings. Disabling a device never deletes keys.

**CLI-001 · Maintenance.** `device list`, `device inspect` and `device keys list` MUST surface the server's [rotation recommendations](../security-defaults.md) on demand, even on unattended-only installations. In human mode show a concise warning naming the device, affected roles and UTC due date for upcoming or due rotation; distinguish retained-key review and unknown age. Suggest migration verification, never deletion by age. Coalesce identical dates. Keep unrelated commands quiet.

With `--json`, return structured `key_maintenance` as defined in the [status contract](../protocol/README.md#key-maintenance-status), without prose on stdout or advisory chatter on stderr. A scheduled `device list --json` can drive fleet reporting. Advisory status alone must not change success exit codes, trigger mutations or conceal actual failures. YAML `key_rotation` is a sibling of `approval`; assignment selects the policy, not a second CLI-owned schedule.

`tangguardctl device denials list NAME [--json]` reviews current restrictions.
`tangguardctl device denials clear NAME (--source IP | --all) [--reason TEXT] [--json]`
uses the local Unix socket. Resolve the name under the same lock as the
decision. Remove only matching denials in one audited transaction. Never
infer bulk intent or create denials through clear. Neither this command nor a
scoped backend clear can undo suspension or revocation, replay demand,
send a new prompt or issue a grant. The next eligible POST follows current policy.

**OPS-001.** Ship a non-root OCI image and both system and user Quadlet examples first. Follow [portable installation](../decisions/0034-portable-installations.md) and [unattended update and drain requirements](../decisions/0035-unattended-updates.md). Document persistent mounts, SELinux, secret ownership, systemd restart behavior, resource restrictions, optional proxy configuration and graceful shutdown. No container engine socket. Make liveness independent of backend connectivity; report device and backend degradation separately without leaking credentials. Use the [rootful bridge or rootless pasta commissioning checks](../deployment/podman-networking.md). Verify application readiness and the peer seen by TangGuard from two external clients over each supported IP family before enabling source-based policies. If port forwarding rewrites addresses, change topology rather than allowlisting a shared gateway.

Daemon logs default to JSON on stderr at `info`; support an explicit text alternative when configuration lands. Apply the same field allowlist at every level. Keep CLI output independent. See [command conventions and compatibility](../development.md).

**OPS-002.** Back up key sets, registrations, denials and authoritative configuration consistently. Restore to an isolated instance; verify fingerprints, old bindings, revocations and outstanding denials before accepting traffic. A missing volume must never look like a new deployment.
