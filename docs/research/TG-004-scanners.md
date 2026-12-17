# TG-004D.4a: final-image scanner comparison

[Issue #12](https://github.com/tangguard/tangguard/issues/12) · [Reproduction](../../experiments/TG-004-scanners/README.md) · [Native watch](../native-monitoring.md)

**Prefer Trivy for the next qualification trial. Defer CI admission.**

See the [subsequent trust review](TG-004-scanner-trust.md) for executable
provenance, database evidence and a wrong-manifest control.

One tool covered the observed Debian and Go dependencies and produced a
replayable SPDX document. Neither candidate established independent database
publisher provenance or supplied all [redistribution evidence](../licensing.md).
Keep the native watch and Go checks. No change to release policy.

## Sample and controls

2026-12-17, local rootless Podman, AMD64 runtime from the build-context
follow-up, image config SHA-256 `500caba365e828976bca8acfd94cb80c5b6b2fb76bc9512ae6100e25b10c4271`.
Compared the original Debian slim base with the final image. Scanners read
Docker archives offline, without credentials, checkout, engine socket or
capabilities. Only Grype import had a writable host cache. The scanners
used two Go execution threads each. Wall times include container startup;
they are local samples, not hosted CI estimates.

| Observation | Trivy 0.77.0 | Syft 1.58.0 + Grype 0.124.0 |
|---|---:|---:|
| SPDX 2.3 generation | 0.42 s | 2.07 s |
| Runtime vulnerability scan | 0.47 s | 2.57 s |
| Compressed DB / expanded DB | 148 MiB / 1.9 GiB | 231 MiB / 3.0 GiB |
| Base → runtime binary package/advisory pairs | 241 → 194 | 226 → 179 |
| Differences replaying own SPDX instead of image | 0 | 0 |
| Missing database | refused | refused |
| Stale control | accepted | refused |

Grype's initial offline import took 46.57 s separately. Setting its maximum
age to one second produced an age error. Trivy with `--skip-db-update`
accepted `UpdatedAt` and `NextUpdate` set to January 2000, returning the same
194 pairs. The controls exercise different mechanisms. Require an external
age, schema and digest check before offline scanning; reject missing,
expired, future-dated or unverified inputs. Exit zero alone means neither
freshness nor zero findings.

Both detected [the libzstd control](https://security-tracker.debian.org/tracker/CVE-2026-124851)
on `1.5.7+dfsg-1` and stopped reporting it on `1.5.7+dfsg-1+deb13u1`.
All Grype runtime pairs appeared in Trivy. Trivy's additional 15 pairs
mapped to 14 source/advisory pairs, all open in the Debian trixie tracker
(snapshot SHA-256 `172ecf40d840e30eb78773c318a7c05ba0774f40f055eb2ebefca8e9dafa50fb`).
Neither reported an available fix for runtime matches. Database snapshots
differed by about seven hours. These counts do not measure exploitability,
false-positive rates or completeness. Keep individual findings private.

## Inventory gaps

Both matched 84 dpkg names and binary versions, with source mappings
consistent with 60 distinct source/version pairs, including binNMUs. Both
identified Go 1.27.5 and both modules found by `go version -m` in the
shipped daemon and CLI. Neither established a release version or complete
Go license declarations. Syft listed 2,473 files, including the C launcher
with SHA-1 only. Trivy listed no SPDX files and omitted the launcher.

Generate a small independent SHA-256 inventory of application artifacts,
including launcher, dispatcher, notices and onboarding, with reviewed
licenses, release revision and platform manifest digest. Reconcile SPDX
against dpkg, Go metadata and this inventory. Check layers too: both the
onboarding template and its substituted version shipped in different layers.
Repeat on native ARM64 before selection. Source collection and reconstruction
remain separate gates.

## Trust and maintenance

[Frozen inputs](../../experiments/TG-004-scanners/fetch.sh) pin archive
hashes and verify signed checksum lists with GitHub Actions OIDC workflow
identities. Cosign 3.1.6 matched GitHub's published AMD64 SHA-256
`318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6`;
this bootstrap relied on GitHub release metadata. Anchore identities
reference `main`, Trivy a release tag. Review workflow revisions and
verifier bootstrap before admission, especially after the
[Trivy compromise](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23).

Verified the [Trivy DB](https://github.com/aquasecurity/trivy-db/blob/a5cad78003bdae0b3dd36ec5f2878f161b27c9c5/.github/workflows/cron.yml)
OCI manifest and layer digests (13:12 UTC update); Cosign found no
signature for that manifest. Verified the [Grype DB](https://github.com/anchore/grype-db/blob/9243c468450ca5c0d62d266d7ab823659b0c0140/.github/workflows/daily-db-publisher-r2.yaml)
v6.1.11 archive against its HTTPS listing (06:19 UTC build). No independent
publisher attestation was established for either. A pinned digest prevents
substitution after selection but cannot authenticate the original feed.
Resolve that trust requirement before automation. Avoid maintaining two
daily feeds and reconciling duplicate reports on the strength of one sample.
