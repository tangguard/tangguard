# TangGuard

TangGuard is a proposed server for network-bound disk encryption with [Clevis](https://github.com/latchset/clevis) and [Tang](https://github.com/latchset/tang). Each device gets its own Tang URL and keys. A policy can restrict source networks, require human approval, or combine both.

**Early development.** The Linux CLI validates configuration files and [initializes storage](docs/specifications/storage.md#offline-cli). The daemon verifies pinned storage and serves [local administration](docs/specifications/administration.md), including [device provisioning and Clevis command generation](docs/specifications/devices.md#local-provisioning). The [HTTP listener](docs/specifications/devices.md#recovery-http-ingress) supports unattended recovery and [manual CLI approval](docs/specifications/administration.md#local-recovery-decisions). External approval backends are planned. Use disposable test data only. See [development and CI](docs/development.md) and the [roadmap](ROADMAP.md).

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

- [Private Alpha 1: installation and disposable Clevis test](docs/alpha.md)

- [Secure engineering standard](docs/secure-engineering.md) · [Dependency register and update policy](docs/dependencies.md)
- [GitHub governance and public v1 launch checklist](docs/github-governance.md)
- [Architecture and vocabulary](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Decision records](docs/decisions/README.md)
- [Security defaults, rotation reminders and their rationale](docs/security-defaults.md)
- Server requirements: [devices and workers](docs/specifications/devices.md) · [authorization](docs/specifications/authorization.md) · [configuration and operations](docs/specifications/operations.md)
- Configuration: [v1 contract](docs/specifications/configuration.md) · [unattended example](examples/config/unattended.yaml) · [mixed fleet](examples/config/fleet.yaml) · [editor schema](schemas/config-v1.schema.json)
- [Backend protocol draft](docs/protocol/README.md) · [Acceptance tests and migration](docs/testing.md)
- [RFC-001: Tang worker results and reproduction](docs/research/RFC-001.md)
- TG-004: [worker isolation](docs/research/TG-004-landlock.md), [resource limits](docs/research/TG-004-limits.md), [Debian slim runtime](docs/research/TG-004-slim.md), [image scanner comparison](docs/research/TG-004-scanners.md), [source reconstruction](docs/research/TG-004-sources.md) and [historical retrieval](docs/research/TG-004-snapshot.md)
- TG-006: [authorization resource measurements](docs/research/TG-006-resources.md)
- [RFC-003: Native Go mTLS and private trust](docs/research/RFC-003.md) · [Built-in and external PKI enrollment](docs/deployment/private-pki.md)
- [RFC-004: Storage comparison](docs/research/RFC-004.md) · [State ownership](docs/specifications/storage.md) · [Backup and standby restore](docs/deployment/backup-and-restore.md)
- [RFC-006: Clevis boot compatibility, retries and manual recovery](docs/research/RFC-006.md)
- [RFC-010: Licensing and OCI redistribution](docs/research/RFC-010.md) · [Release checks](docs/licensing.md)
- [RFC-011: Podman source preservation](docs/research/RFC-011.md) · [Quadlet networking and commissioning](docs/deployment/podman-networking.md)
- [RFC-012: Independent Clevis bindings](docs/research/RFC-012.md) · [Redundancy and failure drills](docs/deployment/independent-bindings.md)
- [Milestones and issue index](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)
- [Original Tang Auth specification](docs/historical/original-tang-auth-spec.md) — **historical only**. See [what changed](docs/architecture.md#evolution-from-the-tang-auth-proposal).

This repository owns the Go server, CLI and wire contract. The [async Python client](https://github.com/tangguard/python-tangguard) implements that contract. The [Home Assistant integration](https://github.com/tangguard/home-assistant) owns notifications and operator interaction. Neither Python component is needed for unattended policies.

## License

Copyright 2026 TangGuard contributors. Original code, documentation, examples and experiments are licensed under [Apache-2.0](LICENSE). Third-party works retain their own terms, including upstream Tang (GPL-3.0-or-later). See [redistribution checks](docs/licensing.md).
