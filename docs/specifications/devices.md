# Device and worker requirements

Draft v1. MUST indicates an acceptance requirement. SHOULD deviations need a recorded reason. MAY is optional.

**DEV-001.** Provision locally and explicitly. Generate an opaque ID with at least 128 random bits. Separate the immutable ID from a renameable label. Reject duplicate names/IDs. Display the base URL and a verifiable signing thumbprint. Never provision from HTTP traffic.

**DEV-002.** Each device MUST own separate signing and exchange keys. Stage provisioning atomically. Missing, unreadable or corrupt state MUST disable the affected endpoint without generating replacements or selecting another device's keys. Removing configuration or suspending a device retains keys. Never discard historical exchange keys during rotation until bindings have been migrated and verified.

**TANG-001.** Bundle version-pinned upstream Tang and its required tools in the OCI image. Use [one-shot execution](../decisions/0021-on-demand-workers.md) per eligible request. Resolve key directories from validated registrations, never arbitrary client paths. A worker failure MUST NOT expose another key set.

**TANG-002.** Separate writable provisioning from read-only serving. Verify each expected active and historical key against the registered inventory. Reject missing, malformed, unexpected or non-regular key entries and symlinks before execution. Tang may generate keys on advertisement or skip corrupt files; never use a successful advertisement alone as a storage check.

**TANG-003.** Check policy before starting workers. Reserve bounded global and per-device capacity before atomically consuming a grant; recheck eligibility at debit. Do not consume a grant on admission rejection. Preserve capacity for unattended recovery. After debit, no refunds or retries. Invoke the fixed executable directly, write one bounded HTTP request and EOF, limit stdout while reading and validate response framing and exit status. Never forward raw subprocess diagnostics. Cancel and reap on timeout, client loss and shutdown.

**NET-001.** Append `/d/<id>` to the configured public recovery origin without a trailing slash. Use `http://tang.example.com:9090/d/<id>` directly or `https://tang.example.com/d/<id>` behind a TLS proxy. The recovery listener itself speaks only HTTP. Accept only GET `/adv`, GET `/adv/<kid>` and POST `/rec/<kid>` beneath the device URL. Validate the original path before stripping the prefix. Reject queries, encoding, path normalization, doubled separators and wrong methods. Start with bounded ASCII `[A-Za-z0-9_-]{1,128}` for key IDs. Return 404 for GET `/version` without forwarding; [RFC-006](../research/RFC-006.md) verified Clevis 25 proceeds without it.

**NET-002.** In direct mode use the actual TCP peer and ignore all forwarding headers. In explicit proxy mode restrict ingress to trusted proxy peers and require one source address overwritten by that proxy from verified peer metadata. Reject missing, repeated, comma-separated or ambiguous values; never fall back to the proxy address. Parse IPv4/IPv6 with `net/netip`; canonicalize before matching, reject zones and ambiguous mapped forms. Apply source rules to advertisements and recovery alike. Unknown, disabled or forbidden endpoints receive generic failures without notifications.

**NET-003.** For allowed exchanges preserve method, body, content type and response semantics. No cache, alternate worker, redirects to workers, automatic POST retry or body logging. Bound headers, payloads, deadlines and concurrency. Keep workers inaccessible from public, adjacent and untrusted container networks.
