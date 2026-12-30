# TangGuard

TangGuard is a standalone server for network-bound disk encryption with
[Clevis](https://github.com/latchset/clevis) and [Tang](https://github.com/latchset/tang).
It gives each device independent Tang keys and a URL, checks the source
network and can require a human decision before forwarding to upstream Tang.

> **Experimental — Alpha 2.** Evaluate the published standalone server with
> real, non-production encrypted volumes. Keep an independently tested
> passphrase, current backups and recovery console access. Never rely on
> TangGuard as your only unlock method. Key rotation is not available yet.
> Review the [known risks](docs/security/accepted-risks.md) before binding.
> [Report security concerns privately](SECURITY.md).

Check [Releases](https://github.com/tangguard/tangguard/releases) for a
published prerelease. Use the installation guide from the matching tag;
`main` may describe an image that is not yet available.

[Verify a published image](docs/verification.md) from a trusted checkout
with `./scripts/verify v0.1.0-alpha.2`. Use the printed digest to pin the image.

Start with the [installation and disposable Clevis test](docs/alpha.md)
for Podman Quadlet or Compose. Then follow the [volume binding and recovery checks](docs/alpha.md#evaluate-a-non-production-volume).
For [Fedora 45 clients](docs/clients/README.md), see the boot configuration,
HTTPS trust and troubleshooting guide.
Configuration, storage formats and upgrade procedures may change before stable release.
The Linux CLI handles [storage initialization](docs/specifications/storage.md#offline-cli)
and [device provisioning](docs/specifications/devices.md#local-provisioning).
Choose unattended recovery or [manual approval](docs/specifications/administration.md#local-recovery-decisions).
The first protected attempt returns 403. Approving a request permits a
later matching retry, by default once within 120 seconds. Source addresses
are constraints, not device identities: clients behind NAT can share an IP.
Use [`tangguardctl history`](docs/specifications/administration.md#operational-history)
to review recent decisions and recovery outcomes.
External backends and Home Assistant are [planned](ROADMAP.md).

## When to use TangGuard

If reaching an ordinary Tang server is enough to authorize recovery, use
Tang directly. Choose TangGuard when devices need separate keys, different
source networks or a local approval step. The server checks policy before
passing a request to an isolated Tang process. Clevis still performs the
unlock on the client. A source IP does not prove which machine is asking.

```mermaid
flowchart LR
    C[Clevis client] -->|Device URL| G[TangGuard]
    A[Local administrator] -->|Optional CLI decision| G
    G -->|Eligible request| T[One-shot Tang worker]
    T -->|Response| G
    G -->|Recovery response or refusal| C
```

## Build from source

With Git and rootless Podman or Docker (see [runtime image and first-run instructions](docs/development.md#runtime-image)):

```sh
./scripts/dev build
./bin/tangguardctl version --json
./bin/tangguardctl config validate --file examples/config/fleet.yaml --json
./scripts/dev check
```

The binaries now require a compatible Linux libc and `libsqlite3.so.0`. Use `./scripts/dev shell` to run them inside the reference environment.

Protected recovery requires [synchronized host time](docs/specifications/operations.md#host-time).
Configure NTP or an equivalent service on the server host. Direct unattended
HTTP recovery has no synchronization prerequisite.

For example, a home automation host can recover unattended from a specific IPv6 address. A laptop can request approval from any network. Both use ordinary Clevis bindings. A device URL selects keys; it does not prove which computer is calling.

The [standalone design](docs/decisions/0023-standalone-transport.md) needs one container and no public CA. Clevis uses HTTP directly or HTTPS through an optional reverse proxy. Prefer HTTPS or a protected tunnel over untrusted networks. Approval backends connect separately using private mTLS. Unattended-only installations need no backend or certificates.

## Find the right document

- [Secure engineering standard](docs/secure-engineering.md) · [Dependency register and update policy](docs/dependencies.md)
- [GitHub governance and public launch checklist](docs/github-governance.md)
- [Architecture and vocabulary](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Decision records](docs/decisions/README.md)
- [Security defaults, rotation reminders and their rationale](docs/security-defaults.md)
- Server requirements: [devices and workers](docs/specifications/devices.md) · [authorization](docs/specifications/authorization.md) · [configuration and operations](docs/specifications/operations.md)
- Configuration: [v1 contract](docs/specifications/configuration.md) · [unattended example](examples/config/unattended.yaml) · [mixed fleet](examples/config/fleet.yaml) · [editor schema](schemas/config-v1.schema.json)
- [Backend protocol draft](docs/protocol/README.md) · [Acceptance tests and migration](docs/testing.md)
- [RFC-001: Tang worker results and reproduction](docs/research/RFC-001.md)
- TG-004: [worker isolation](docs/research/TG-004-landlock.md), [resource limits](docs/research/TG-004-limits.md), [Debian slim runtime](docs/research/TG-004-slim.md), [image scanner comparison](docs/research/TG-004-scanners.md), [source reconstruction](docs/research/TG-004-sources.md) and [historical retrieval](docs/research/TG-004-snapshot.md)
- TG-006: [authorization resource measurements](docs/research/TG-006-resources.md)
- [RFC-003: Native Go mTLS and private trust](docs/research/RFC-003.md) · [Built-in and external PKI enrollment](docs/deployment/private-pki.md)
- [RFC-014: Post-quantum backend TLS qualification](docs/research/RFC-014.md)
- [RFC-015: Compact pairing response investigation](docs/research/RFC-015.md)
- [RFC-004: Storage comparison](docs/research/RFC-004.md) · [State ownership](docs/specifications/storage.md) · [Backup and standby restore](docs/deployment/backup-and-restore.md)
- [RFC-006: Clevis boot compatibility, retries and manual recovery](docs/research/RFC-006.md)
- [RFC-010: Licensing and OCI redistribution](docs/research/RFC-010.md) · [Release checks](docs/licensing.md)
- [RFC-011: Podman source preservation](docs/research/RFC-011.md) · [Quadlet networking and commissioning](docs/deployment/podman-networking.md)
- [RFC-012: Independent Clevis bindings](docs/research/RFC-012.md) · [Redundancy and failure drills](docs/deployment/independent-bindings.md)
- [Milestones and issue index](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)
- [Original Tang Auth specification](docs/historical/original-tang-auth-spec.md) — **historical only**. See [what changed](docs/architecture.md#evolution-from-the-tang-auth-proposal).

This repository owns the Go server, CLI and draft wire contract. The Python
client and Home Assistant integration are planned in separate private
repositories. Neither is required for unattended or CLI-approved recovery.

## License

Copyright 2026 TangGuard contributors. Original code, documentation, examples and experiments are licensed under [Apache-2.0](LICENSE). Third-party works retain their own terms, including upstream Tang (GPL-3.0-or-later). See [redistribution checks](docs/licensing.md).
