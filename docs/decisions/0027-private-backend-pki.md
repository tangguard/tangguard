# ADR-0027: Offline issuance and explicit backend certificate registration

Accepted · 2026-12-15 · [RFC-003](../research/RFC-003.md) · Refines [ADR-0010](0010-mutual-tls-identities.md) and [ADR-0023](0023-standalone-transport.md)

[ADR-0046](0046-managed-backend-pki.md) supersedes the offline-only
issuer and defers external PKI implementation. The authentication,
registration and revocation requirements below still apply.

## Context

Home installations need a simple private trust setup. Enterprises may already issue server and client certificates. Both need to withdraw one credential while preserving a backend's stable identity, permissions and device assignments.

## Decision

Provide offline CA management in `tangguardctl` by default for protected installations. Also accept external private PKI using standard CSRs, PEM chains and explicitly distributed private trust anchors. Never issue from the serving process. Unattended-only operation needs neither mode.

Use TLS 1.3 with mandatory client authentication on the separate native Go WSS listener. Disable session tickets initially. Verify private chains, validity, role and server DNS/IP SAN. Map the verified client leaf's SHA-256 DER fingerprint to exactly one enabled local backend registration. Allow a bounded overlap of current and replacement fingerprints for renewal. Each registration retains its own stable ID and scopes. Only one live session per registration.

Certificate subjects and URI SANs may be useful inventory metadata but cannot confer registration. A public-key pin alone would also accept a new certificate for the same key. Explicit leaf pins work without custom enterprise naming rules and let the administrator revoke one issuance independently.

## Consequences

Every renewal requires a registration update, even with the same key. Retire old pins on schedule. On key compromise remove every affected issuance. Recheck trust and authority for active sessions; do not rely on handshake-time verification alone. See [lifecycle and incident response](../deployment/private-pki.md). Invitations and automatic renewal are separate work.
