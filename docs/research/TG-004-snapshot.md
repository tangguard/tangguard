# TG-004D.4c.2b.1: retrieving historical Debian source

[Issue #12](https://github.com/tangguard/tangguard/issues/12) ·
[Disposable probe](../../experiments/TG-004-snapshot/README.md) ·
[Release policy](../release.md)

**Record a known-good signed index when resolving a revision.** Debian
Snapshot can recover old sources without a workstation cache, but the
first sighting of a descriptor in the archive need not be when stable
published it. A release must retain its own matching source bundle.

## Evidence, 2026-12-17

Fresh signed trixie, trixie-updates and trixie-security `deb-src` indexes
listed `base-files` 13.8+deb13u8 and `openssl` 3.5.7-1~deb13u2,
3.5.9-1~deb13u1 and 3.5.10-1~deb13u1. Neither historical test revision
appeared. These are deliberately older controls, not proposed downgrades.

| Exact source | Snapshot UTC | Result |
|---|---|---|
| `base-files` 13.8+deb13u5 | `debian/20260511T024057Z` | Descriptor first seen; signed March 14 trixie index still listed u4 |
| Same | `debian/20260518T024057Z` | Seven days later the May 16 index listed u5; 2 files, 69,955 bytes |
| `openssl` 3.5.5-1~deb13u2 | `debian-security/20260407T211519Z` | First sighting worked; 4 files, 53,176,497 bytes including upstream signature |

Both resolved from an empty cache. A second pass without network fetches
repeated all checks on the same six files. The cache occupied about 72 MiB
including three signed releases and compressed source indexes. No upstream
build instructions ran. [Earlier reconstruction](TG-004-sources.md) tested
unpacking separately.

## Trust boundary

1. Use [Snapshot](https://snapshot.debian.org/) machine-readable
   `srcfiles?fileinfo=1` results only to suggest archive-specific timestamps
   for `.dsc` files. Never trust their SHA-1 identifiers as integrity proof.
2. The [fixture](../../experiments/TG-004-snapshot/probe.py) fixes the
   timestamps and SHA-256 of each InRelease. Debian 13 `sqv` verified
   the signed text in a read-only networkless container using the separate
   trixie automatic archive or security keyring. Check origin, codename
   and signed dates against the selected historical instant. The standard
   index lacked Valid-Until; the security index required it.
3. The security release dated April 7 21:14:37 UTC expired April 14
   21:14:37 UTC. It was valid at the selected snapshot, not at trial time.
   This is historical evidence only. Keep current APT freshness, signature
   and key checks enabled. A signed date alone cannot prove when Snapshot
   first served an object.
4. Verify compressed `main/source/Sources.xz` by signed size and SHA-256,
   require exact source name/version and verify every listed file. Match
   descriptor identity and the complete SHA-256 payload list. This chain
   relies on Debian archive signatures, not independent upstream or
   uploader signature verification.

Negative controls rejected the wrong signing authority, a modified signed
message, dates before issue and after expiry, an offline miss, and same-size
corruption of InRelease, Sources and the descriptor.

## Implications

Prefer saved authenticated evidence and hash-addressed payloads. Where
discovery is necessary, try a bounded set of candidate dates only after
an authenticated index lacks the exact revision. A seven-day retry is
evidence from one case, not a general guarantee. Support explicit reviewed
timestamps for unresolved revisions and stop on authentication failures.
Do not silently expand trust to other suites, rely on historical service
availability or treat these two samples as coverage of every Debian revision.
