# Verify a TangGuard image

Before deploying, run this from a **previously trusted checkout** containing
the verifier. Use the release tag you intend to run, not `alpha`. The
verifier can check Alpha 1 and Alpha 2 even though their original source
archives predate this command. Do not fetch and execute an unreviewed
verifier from the image or release you're checking.

```sh
./scripts/verify v0.1.0-alpha.2
```

Use Linux, Python 3.11 or newer, curl, Skopeo and a recent GitHub CLI with
`gh release verify` and `gh attestation verify`. Sign in to `gh` with
read access to public repository metadata and attestations. The CLI
requires authentication even for public releases. Asset and GHCR downloads
use anonymous access. No root privileges, TangGuard service, container engine,
encrypted volumes or publication credentials are needed for this standard check.

The verifier checks GitHub's immutable release attestation, the signed
commit and asset digests, `SHA256SUMS`, provenance and the signed OCI index.
It requires the expected repository, GitHub-hosted release workflow and
build invocation. It checks the version tag against the index, then pulls
**both** Linux AMD64 and ARM64 images by digest into temporary storage and
checks the manifests, configurations, layers, version and revision. It does
not execute either image or use temporary Actions artifacts.

On success use the printed `ghcr.io/tangguard/tangguard@sha256:…` reference
instead of a mutable tag. A pass establishes consistency with signed release
evidence. It does not prove that the build infrastructure was uncompromised,
that the binaries were built from the stated sources or that the software
has no vulnerabilities. Read the [security assessment](security/accepted-risks.md)
for the release before use.

## Full verification

```sh
./scripts/verify v0.1.0-alpha.2 --full
```

Use a non-root AMD64 or ARM64 account with Git, Go (`go version -m`),
Podman or Docker and several GiB free under `$HOME`. Podman is preferred;
set `CONTAINER_ENGINE=docker` to select Docker. The local Git object database
must contain the release commit. If needed, fetch the tag without checking
it out. Keep the trusted verifier checkout in place.

Full mode also downloads all release assets, including Debian sources.
It checks the application archive against Git and `go.sum`, reconstructs
license notices, checks embedded sources and reconciles SPDX with both
images. It uses the [pinned scanner](release.md#experimental-runtime-spdx)
and a fresh vulnerability database to compare offline image and SPDX scans.
Only the scanner runs in a container. The counts reflect **today's feed**,
not necessarily the findings at publication. The comparison baseline is
the version named in the output, not necessarily the preceding release.
Findings require review; their presence alone does not mean verification
failed.

Keep the reported `~/tangguard-review-…` directory private. It contains
release files, scan reports and diagnostic logs. Remove it when you no
longer need the evidence. Standard mode removes its temporary downloads.

## Automation and troubleshooting

```sh
./scripts/verify v0.1.0-alpha.2 --json
./scripts/verify v0.1.0-alpha.2 --verbose
```

Exit codes: `0` verified, `1` verification failed or could not complete,
`2` invalid arguments. On failure stop and investigate before using the
image. Check GitHub authentication, tool versions, connectivity and free
space. `--verbose` sends detailed diagnostics to stderr; keep them private.
`--json` emits a single object on stdout with `schema_version: 1` and `ok`.
On success, published releases include `version`, `revision`, `index`,
`image`, `sha256sums`, `platforms`, `run` and `mode`. Full checks add `scans`,
`baseline` and the private `evidence` path. Failures include an `error`
code. Check exit status and `ok` before consuming `image`.

## Maintainers: pending candidates

```sh
./scripts/verify --candidate 50860093007
```

Replace the example with the original build run ID while the artifacts
are available. Follow the [release runbook](release.md#server-alpha-operator-runbook)
for additional prerequisites, private review and approval. Candidate checks
always include full verification. Only release-mode candidates can produce
a suggested approval comment. Published verification never requests approval.
