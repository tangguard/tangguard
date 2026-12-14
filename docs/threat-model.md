# Threat model

**Goal:** control when the network service performs a Tang exchange. A stolen disk, a public advertisement or a known endpoint alone must not grant protected recovery. This is neither hardware attestation nor protection from a compromised Tang host.

| Boundary | Risk | Required behavior |
|---|---|---|
| Network → edge | Spoofed headers, alternate paths, request floods | Restrict direct listener access, canonical routes, per-source, per-device and global limits. No unguarded worker ports. |
| Client → device | URL disclosure, shared NAT, IP reuse | Treat IDs as public, scope grants to device, key and source. Same-source competition remains possible. |
| Device → worker | Wrong keys, stale volumes, path injection | Resolve registered IDs only; isolate directories; no fallback key set or regeneration on loss. |
| Backend → server | Forged, stale or excessive authority | Authenticate mTLS identity, check device permissions on every decision, reject replays and stale sessions. |
| Phone → HA | Stolen registration, forged events | Validate actor, action and optional device; require unlocked actions. HA and its admins remain trusted. |
| Storage → operator | Lost keys or restored older slots | Protect backups and test recovery. An old LUKS header can restore an old binding. |

**SEC-001.** A compromised backend can decide for its assigned devices. It MUST NOT change its own authority or an unattended boot policy. Credentials for approval, CA issuance and server administration are separate.

**SEC-002.** Neither logs nor diagnostics may contain private keys, tokens, enrollment credentials, raw events, action IDs, full endpoint URLs or recovery payloads. Redact edge access logs too. Audit UTC time, device alias, backend, decision, reason and consumed count using a separate correlation ID. Bound repetitive denials.

**SEC-003.** A decision is not proof of physical presence or fresh biometrics. Notify only for recent demand. Show the observed source and expiry to the operator; avoid precise identifiers on a locked screen. Never infer disk state from permission to forward.

**Residual risk:** a privileged VPS operator controls policy and keys. A stolen backend credential can impersonate its holder until revoked. Blocking the network or exhausting notification limits can deny boot. Maintain tested local recovery independently.
