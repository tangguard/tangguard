# ADR-0023: Standalone HTTP recovery and private mTLS backend transport

Accepted · 2026-12-15 · Refines [ADR-0005](0005-server-owns-recovery-routing.md) and resolves the termination question in [ADR-0010](0010-mutual-tls-identities.md).

## Context

Clevis runs before the encrypted system is available. The initramfs may lack current CA roots, and the clock may be outside a certificate's validity period. A mandatory TLS proxy would add boot dependencies even where operators already trust the network. Approval providers run later and can be provisioned with their own trust anchors.

## Decision

Ship one standalone container. Keep three interfaces separate; do not multiplex them.

| Interface | Example | Trust boundary |
|---|---|---|
| Clevis recovery | HTTP `:9090` | Device policy, verified source and optional approval. Only advertisement and recovery routes. |
| Approval backends | WSS `:9443` | Native Go TLS with mandatory client certificates and explicitly provisioned private trust anchors. |
| Local administration | `/run/tangguard/admin.sock` | Unix socket restricted to authorized local administrators. Never published over TCP. |

An unattended-only installation needs neither a backend listener nor a PKI. No public CA, reverse proxy or Home Assistant installation is required. Provision the private PKI explicitly when enabling backends. Certificate validation still requires reasonable time on both backend peers.

For HTTPS recovery, terminate TLS at an optional reverse proxy and isolate the HTTP origin. Bind Clevis to the HTTPS URL directly. TangGuard v1 does not implement native recovery TLS, redirects or automatic transport fallback. The proxy has no authority over backend identity.

## Consequences

Direct HTTP avoids boot-time X.509 validation but exposes request paths and allows on-path interference, including substitution during an approved window. Verify signing thumbprints independently at binding. Prefer HTTPS or a protected tunnel on untrusted networks. Backend mTLS does not secure the recovery path.

TangGuard must enforce limits without an edge proxy. Verify that container networking preserves peer addresses before relying on IP rules. See [configuration](../specifications/operations.md), [RFC-003](https://github.com/tangguard/tangguard/issues/3), [RFC-006](https://github.com/tangguard/tangguard/issues/5) and [RFC-011](https://github.com/tangguard/tangguard/issues/23).
