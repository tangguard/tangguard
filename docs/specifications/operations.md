# Configuration, storage and operations

Illustrative only; schema not frozen. IDs abbreviated.

```yaml
version: 1
policies:
  unattended: {approval: {mode: none}}
  protected: {approval: {mode: required, backend: home}}
backends:
  home:
    permissions: [approval.respond, device.read]
    devices: [laptop]
devices:
  automation:
    id: "<generated-a>"
    allowed_sources: ["2001:db8::10/128"]
    policy: unattended
  laptop:
    id: "<generated-b>"
    allowed_sources: ["0.0.0.0/0", "::/0"]
    policy: protected
```

**CFG-001.** Load strict versioned YAML at startup. Reject unknown or duplicate keys, missing permissions or references, duplicate identities, invalid CIDRs, empty source lists, invalid counts and nonpositive durations. Require an additional deliberate opt-in for unrestricted unattended access. A valid configuration with zero backends is supported for unattended use. A disconnected configured backend is different from an invalid configuration.

**STATE-001.** Separate read-only configuration from private durable data and ephemeral authorization. Validate expected storage before service. Persist keys and registration metadata; preserve revocations across restart. Selection of metadata store and conflict resolution are open (RFC-004). A remote operation must never override a local prohibition.

**CLI-001.** The local CLI is the administrative authority. Specify provisioning, inspection, backend registration/revocation and suspension workflows with non-secret output, stable failure codes and explicit handling of partial writes. No arbitrary remote command execution. Key deletion, private export and root CA management remain local.

**OPS-001.** Ship a non-root OCI image and Podman Quadlet examples first. Document persistent volumes, SELinux, secret ownership, systemd restart behavior, resource restrictions, trusted proxy configuration and graceful shutdown. No container engine socket. Make liveness independent of backend connectivity; report device and backend degradation separately without leaking credentials.

**OPS-002.** Back up key sets, registrations and authoritative configuration consistently. Restore to an isolated instance; verify fingerprints, old bindings and revocations before accepting traffic. A missing volume must never look like a new deployment.
