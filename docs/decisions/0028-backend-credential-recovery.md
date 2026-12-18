# ADR-0028: Recover backend credentials, never approvals

Accepted · 2026-12-15 · [RFC-005](https://github.com/tangguard/home-assistant/issues/1) · [Backend identities](0027-private-backend-pki.md)

## Context

This decision governs backend storage. [ADR-0039](0039-authorization-continuity.md) allows the server to reconcile live interactions after fresh authentication; clients must never restore actions or replay decisions from backup.

An operator expects a Home Assistant configuration backup to restore a working integration. The Core experiment restored a client identity from both encrypted and unencrypted backups. A restored copy could authenticate once the original disconnected. TLS authenticates the credential, not a particular installation of Home Assistant.

## Decision

Include each backend's client key, certificate chain and authenticated private anchors in its own protected configuration storage and normal Home Assistant configuration backups. Prefer encrypted backups. Never transfer TangGuard CA signing keys or Tang private keys to a backend. Keep private credentials outside ordinary config entry fields and use independent TLS contexts per installation.

Persist group configuration but never pending requests, action tokens, grants or group authorization windows. On restore validate the identity and establish a new session. Require fresh interactions. Never silently replace missing credentials or fall back to system trust.

Publish only scoped, read-only maintenance status. Certificate expiry affects authentication. Tang key rotation is [advisory](../security-defaults.md); the local CLI and Home Assistant use the same server-calculated dates. Keep notifications separate per installation even for grouped approvals.

## Consequences

Anyone with readable backup contents can copy a backend identity. Fence the original before restore. Duplicate-session rejection does not revoke a clone. On suspected disclosure revoke locally and re-enroll with a new key. Restoring a retired certificate must not restore its permissions. Renewals require verified durable storage before retiring the old pin. Deleting a local entry does not erase backups or revoke a remote registration.
