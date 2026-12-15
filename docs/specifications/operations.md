# Configuration, storage and operations

Illustrative only; schema not frozen. IDs abbreviated. An unattended-only deployment needs no certificates, backend listener or reverse proxy:

```yaml
version: 1
recovery:
  listen: ":9090"
  public_url: "http://tang.example.com:9090"
admin:
  socket: /run/tangguard/admin.sock
policies:
  unattended: {approval: {mode: none}}
devices:
  automation:
    id: "<generated-a>"
    allowed_sources: ["2001:db8::10/128"]
    policy: unattended
```

For approval, provision the private identities described in [PKI-001](../protocol/README.md) and merge the following entries into the corresponding mappings. `backend` configures one server listener; `backends` names the registered clients and their scopes. The WSS address must match the server certificate.

```yaml
backend:
  listen: ":9443"
  public_url: "wss://approval.example.com:9443"
policies:
  protected: {approval: {mode: required, backend: home}}
backends:
  home:
    permissions: [approval.respond, device.read]
    devices: [laptop]
devices:
  laptop:
    id: "<generated-b>"
    allowed_sources: ["0.0.0.0/0", "::/0"]
    policy: protected
```

For **optional HTTPS recovery**, replace only the recovery section. This example assumes a same-network-namespace proxy and a private loopback origin:

```yaml
recovery:
  listen: "127.0.0.1:9090"
  public_url: "https://tang.example.com"
  trusted_proxies: ["127.0.0.1/32"]
```

The public URL determines the binding URL, not the listener protocol. Require the proxy to overwrite source metadata, preserve the raw request target, disable caching and retries, and redact paths. Prevent untrusted access to the origin. Loopback is not shared across separate network namespaces; for other topologies use a restricted private network and verify the actual proxy peer. Never forward a backend certificate identity over HTTP.

**NET-004.** Recovery and backend listeners MUST use separate addresses and route sets with independent limits. No plaintext approval or management endpoint. Only local administrators may access the CLI socket through restricted directory and socket permissions. Do not mount it into the proxy. Unavailable backend credentials must never cause a plaintext fallback or relax a protected policy.

**CFG-001.** Load strict versioned YAML at startup. Reject unknown or duplicate keys, missing permissions or references, duplicate identities, invalid CIDRs, empty source lists, invalid counts and nonpositive durations. Require an additional deliberate opt-in for unrestricted unattended access. A valid configuration with zero backends is supported for unattended use. A disconnected configured backend is different from an invalid configuration.

**STATE-001.** Separate read-only configuration from private durable data and ephemeral authorization. Validate expected storage before service. Persist keys and registration metadata; preserve revocations across restart. Selection of metadata store and conflict resolution are open (RFC-004). A remote operation must never override a local prohibition.

**CLI-001.** The local CLI is the administrative authority. Specify provisioning, inspection, backend registration/revocation and suspension workflows with non-secret output, stable failure codes and explicit handling of partial writes. No arbitrary remote command execution. Key deletion, private export and root CA management remain local.

**OPS-001.** Ship a non-root OCI image and Podman Quadlet examples first. Document persistent volumes, SELinux, secret ownership, systemd restart behavior, resource restrictions, optional proxy configuration and graceful shutdown. No container engine socket. Make liveness independent of backend connectivity; report device and backend degradation separately without leaking credentials. Use the [rootless pasta reference and commissioning checks](../deployment/podman-networking.md). Verify application readiness and the peer seen by TangGuard from two external clients over each supported IP family before enabling source-based policies. If port forwarding rewrites addresses, change topology rather than allowlisting a shared gateway.

**OPS-002.** Back up key sets, registrations and authoritative configuration consistently. Restore to an isolated instance; verify fingerprints, old bindings and revocations before accepting traffic. A missing volume must never look like a new deployment.
