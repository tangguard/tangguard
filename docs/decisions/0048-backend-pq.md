# ADR-0048: Require post-quantum protection on the managed backend channel

Accepted design · 2026-12-27 · [RFC-014](../research/RFC-014.md)
· [TG-008](https://github.com/tangguard/tangguard/issues/16)

## Context

The [managed installation CA](0046-managed-backend-pki.md) may last
15 years. Starting a new classical-only trust chain would require a
transition within that lifetime. [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)
distinguishes key establishment from authentication. A hybrid exchange
alone leaves long-lived signing identities classical.

## Decision

Use one managed v1 profile from the first connection:

- TLS 1.3, `X25519MLKEM768` only, combining X25519 and
  [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final).
- [ML-DSA-65](https://csrc.nist.gov/pubs/fips/204/final) for PKCS#10
  requests, installation CA, both X.509 leaves and both TLS signatures.
  Keep explicit private trust, purpose, SAN, registration and pin checks.
- Require the listener to restrict and verify the actual group and
  authentication profile before upgrade. Reject unsupported credentials
  at enrollment and renewal. No classical fallback, operator algorithm
  switch or negotiation in `hello`. If unavailable, fail backend setup
  visibly; never weaken approval policy.

Clients must support this profile. Restrict and check the group wherever
the supported TLS API permits. Python 3.13/3.14 clients on the tested
stack rely on the authenticated managed listener for group enforcement.
Document this trust assumption explicitly: those clients cannot detect a
classical-only group on a misconfigured, otherwise trusted listener.
Never retry with weaker settings. Requiring independent client enforcement
on every runtime would currently exclude the tested Home Assistant image.

## Consequences

Use standard implementations. Do not fork TLS, parse internal handshake
state or change global OpenSSL settings in Home Assistant. Treat the
Go 1.27.5 startup policy found in RFC-014 as version-specific evidence;
test the shipped binary and client matrix on upgrades. Future profile
changes require explicit compatibility review and authenticated trust
transition. Reuse managed rotation where possible; preserve registration
identity, never active grants.

Larger certificates require measured transfer and resource bounds.
This decision applies only to backend WSS. It makes no post-quantum
claim for upstream Tang, Clevis bindings or disk recovery, and does not
establish FIPS validation.
