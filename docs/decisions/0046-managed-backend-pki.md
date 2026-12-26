# ADR-0046: Pair client-generated keys locally and automate certificate maintenance

Accepted design · 2026-12-26 · [RFC-007](https://github.com/tangguard/tangguard/issues/6)
· PKI-001 · Not implemented in the standalone alphas

Replaces the [invitation proposal](0019-one-time-pairing-invitations.md)
and revises the offline-only issuance decision in
[ADR-0027](0027-private-backend-pki.md). Keep mandatory private mTLS,
explicit leaf registration and [client key custody](0028-backend-credential-recovery.md).

## Context

Home Assistant can create a key before it connects. The operator already
has local administrative access to TangGuard. Use that trusted path for
the first exchange rather than admitting an unregistered network client.
Annual manual renewals risk losing remote approval precisely when a host
reboots. Neither local approval nor unattended recovery needs a CA.

## Decision

Use [client-first pairing](../deployment/private-pki.md) and a private
CA unique to each installation with external backends. The operator
copies a public certificate signing request (CSR) to `tangguardctl`
and returns a bundle containing the certificate, trust and connection
details. The first network connection already uses mutual TLS. No bearer
invitation, redemption endpoint, temporary client key or expiry timer.
Possession of the bundle alone cannot authenticate a client.

Home Assistant asks for the backend alias first and generates the complete
CLI command. Both [transfer envelopes](../deployment/private-pki.md#transfer-format-and-replay)
include a SHA-256 checksum for copy errors. The trusted transfer establishes
initial trust; the checksum does not authenticate the sender.

| Approach | Trade-off |
|---|---|
| Offline or external signer | Keeps signing authority outside the service but needs separate issuance, trust distribution and renewal procedures. Defer external PKI commands and configuration. |
| Single-use invitation | Saves one copy operation but needs bootstrap authentication, expiry, replay protection and recovery from interrupted redemption. Reject for v1. |
| Local approval plus managed issuance | Two copies at pairing. Automates routine maintenance without another listener, service or scheduled job. The installation now holds an online CA key. |

Use one locally protected issuer signing server and client leaves directly.
An intermediate with its root in the same compromise domain offers little
isolation. Keep standard X.509, PKCS#10 and explicit private anchors at
the issuing boundary so a future external signer can replace issuance
without changing device permissions. No additional runtime dependency.

Limit issuance to local enrollment or replacement, maintenance of the
configured server identity and renewal of the authenticated registration's
own credential. No generic remote signing operation. The server selects
the profile and identity, never the CSR. Renewal does not require device
access and cannot grant it. Only [policy roles](0044-backend-permissions.md)
determine device access.

## Consequences

The daemon and coordinated backups now hold signing authority. Application
checks constrain normal issuance, not an attacker controlling the daemon.
Issuer compromise can impersonate the server and subvert in-band rotation.
Recover through independent local administration, never by trusting a
successor announced through compromised credentials. A valid client chain
alone still cannot satisfy the server's registration check.

Automate routine server, client and CA key replacement while trust is
valid. Retain bounded overlap and explicit local repair for lost, expired
or compromised identities. A disconnected integration can miss a trust
transition. See [renewal and recovery](../deployment/private-pki.md#renewal-and-rotation)
and the [planned qualification](../testing.md#managed-backend-pki-acceptance-m4).
