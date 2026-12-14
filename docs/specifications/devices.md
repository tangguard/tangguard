# Device and worker requirements

Draft v1. MUST indicates an acceptance requirement. SHOULD deviations need a recorded reason. MAY is optional.

**DEV-001.** Provision locally and explicitly. Generate an opaque ID with at least 128 random bits. Separate the immutable ID from a renameable label. Reject duplicate names/IDs. Display the base URL and a verifiable signing thumbprint. Never provision from HTTP traffic.

**DEV-002.** Each device MUST own separate signing and exchange keys. Stage provisioning atomically. Missing, unreadable or corrupt state MUST disable the affected endpoint without generating replacements or selecting another device's keys. Removing configuration or suspending a device retains keys. Never discard historical exchange keys during rotation until bindings have been migrated and verified.

**TANG-001.** Bundle version-pinned upstream Tang and its required tools in the OCI image. Investigate on-demand versus persistent execution before choosing a worker interface (RFC-001). Workers MUST have bounded lifetime or supervision, concurrency and resource limits. Resolve key directories from validated registrations, never arbitrary client paths. A worker failure MUST NOT expose another key set.

**NET-001.** Use a device base URL of `https://tang.example.com/d/<id>` without a trailing slash. Accept only GET `/adv`, GET `/adv/<kid>` and POST `/rec/<kid>` beneath it. Validate the original path before stripping the prefix. Reject queries, encoding, path normalization, doubled separators and wrong methods. Start with bounded ASCII `[A-Za-z0-9_-]{1,128}` for key IDs. Confirm with target versions, including Clevis `/version` probes and fallback behavior, before freezing the allowlist.

**NET-002.** Derive source from the peer or a single overwritten, verified address from a configured trusted proxy. Reject ambiguous input. Parse IPv4/IPv6 with `net/netip`; canonicalize before matching, reject zones and ambiguous mapped forms. Apply source rules to advertisements and recovery alike. Unknown, disabled or forbidden endpoints receive generic failures without notifications.

**NET-003.** For allowed exchanges preserve method, body, content type and response semantics. No cache, alternate worker, redirects to workers, automatic POST retry or body logging. Bound headers, payloads, deadlines and concurrency. Keep workers inaccessible from public, adjacent and untrusted container networks.
