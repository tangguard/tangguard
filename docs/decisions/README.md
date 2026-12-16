# Architecture decisions

Accepted records describe design intent, not completed features. Proposed records require validation. Record revisions in a new numbered ADR, link the original and mark it superseded. Preserve rejected alternatives.

- [0001 · Managed upstream Tang](0001-managed-upstream-tang.md) — Accepted
- [0002 · Independent device endpoints](0002-independent-device-endpoints.md) — Accepted
- [0003 · Explicit recovery policies](0003-explicit-recovery-policies.md) — Accepted
- [0004 · Source addresses as constraints](0004-source-addresses-as-constraints.md) — Accepted
- [0005 · Server owns recovery routing](0005-server-owns-recovery-routing.md) — Accepted
- [0006 · Explicit key provisioning](0006-explicit-key-provisioning.md) — Accepted
- [0007 · Quadlet first](0007-quadlet-first.md) — Accepted
- [0008 · External approval providers](0008-external-approval-providers.md) — Accepted
- [0009 · Outbound backend sessions](0009-outbound-backend-sessions.md) — Accepted
- [0010 · Mutual TLS identities](0010-mutual-tls-identities.md) — Accepted
- [0011 · Versioned wire contract](0011-versioned-wire-contract.md) — Accepted
- [0012 · Scoped backend permissions](0012-scoped-backend-permissions.md) — Accepted
- [0013 · Ephemeral authorization](0013-ephemeral-authorization.md) — Accepted
- [0014 · Separate approval from administration](0014-separate-approval-from-administration.md) — Accepted
- [0015 · Native Home Assistant integration](0015-native-home-assistant-integration.md) — Accepted
- [0016 · Independent async Python client](0016-independent-async-python-client.md) — Accepted
- [0017 · Three repositories](0017-three-repositories.md) — Accepted
- [0018 · Persistent operational metadata](0018-persistent-operational-metadata.md) — Accepted
- [0019 · One-time pairing invitations](0019-one-time-pairing-invitations.md) — Proposed
- [0020 · Local administrative authority](0020-local-administrative-authority.md) — Accepted
- [0021 · Invoke upstream tangd on demand](0021-on-demand-workers.md) — Accepted
- [0022 · Migrate with parallel Clevis bindings](0022-parallel-bindings.md) — Accepted
- [0023 · Standalone HTTP recovery and private mTLS backend transport](0023-standalone-transport.md) — Accepted
- [0024 · Prefer explicit rootless pasta and verify source preservation](0024-podman-source-address.md) — Accepted
- [0025 · Return immediately and authorize a later retry](0025-recovery-request-lifecycle.md) — Accepted; timing defaults superseded by 0031
- [0026 · Independent bindings provide alternate recovery paths](0026-independent-bindings.md) — Accepted; separate timing profile superseded by 0031
- [0027 · Offline issuance and explicit backend certificate registration](0027-private-backend-pki.md) — Accepted
- [0028 · Recover backend credentials, never approvals](0028-backend-credential-recovery.md) — Accepted
- [0029 · Minimize dependencies and prefer upstream-aligned maintenance](0029-upstream-maintenance.md) — Accepted
- [0030 · License original work under Apache-2.0](0030-project-licensing.md) — Accepted
- [0031 · Use a two-minute retry window for protected recovery](0031-protected-retry-window.md) — Accepted
- [0032 · Share GitHub policy across public repositories](0032-github-governance.md) — Accepted
- [0033 · Design for one volunteer maintainer](0033-sustainable-maintenance.md) — Accepted
- [0034 · Portable installations with a pinned identity](0034-portable-installations.md) — Accepted
- [0035 · Provisional migrations and bounded shutdown](0035-unattended-updates.md) — Accepted
- [0036 · One operational writer behind a local socket](0036-local-administration.md) — Accepted
