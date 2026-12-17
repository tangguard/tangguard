# TG-004D.4c.3a: scanner trust review

[Issue #12](https://github.com/tangguard/tangguard/issues/12) ·
[Comparison](TG-004-scanners.md) · [Dependency register](../dependencies.md)

**2026-12-17: keep Trivy 0.77.0 in research.** Both Linux archives have
verifiable provenance. Both contain Go advisory matches requiring review,
and native ARM64 behavior remains untested. The database has a separate
publisher verification gap. Qualify offline SPDX independently of that feed.

## Executable

Tier 2 development tool, maintained upstream by Aqua. The TangGuard
maintainer owns review. One tool covered both inventories in the comparison;
Syft plus Grype adds a second executable without resolving feed provenance.
The [scanner](https://github.com/aquasecurity/trivy/tree/4443afacf0ed5869ea54462418ba06d9aaecdc0d)
and database builder are Apache-2.0. Keep them out of distributed artifacts;
their licenses do not settle rights to redistribute third-party feed data.

The latest [immutable release](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0)
was published December 1. Both archives matched the [previously verified
checksum list](../../experiments/TG-004-scanners/fetch.sh), rechecked with
Cosign against the tagged GitHub Actions identity. SHA-256:

```text
c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6  trivy_0.77.0_Linux-64bit.tar.gz
fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595  trivy_0.77.0_Linux-ARM64.tar.gz
```

GitHub release membership and build attestations also passed for each
downloaded file. Repeat from the download directory with trusted GitHub CLI:

```sh
set -eu
repo=aquasecurity/trivy
for arch in 64bit ARM64; do
  file=trivy_0.77.0_Linux-$arch.tar.gz
  gh release verify-asset v0.77.0 "$file" -R "$repo"
  gh attestation verify "$file" -R "$repo" \
    --source-digest 4443afacf0ed5869ea54462418ba06d9aaecdc0d \
    --signer-workflow "$repo/.github/workflows/reusable-release.yaml"
done
```

These checks share trust in GitHub and the upstream workflow. They cannot
exclude a compromised build. After the [March incident](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23),
use reviewed archive hashes rather than installer actions or moving tags.
The [published advisories](https://github.com/aquasecurity/trivy/security/advisories)
reviewed did not list 0.77.0 as affected, including the database extraction
issue fixed in 0.71.1. Check embedded code separately.

`go version -m` on the extracted executables gave 378 identical `dep` rows.
`govulncheck -mode=binary` returned six matches on each: Go 1.27.4 and
`golang.org/x/net` v0.62.0, with fixes in 1.27.5 and v0.64.0 respectively.
The HTTP proxy, IDNA and form parsing paths have limited apparent exposure
in a networkless local scan. JSON parsing is directly relevant to OCI
inputs. Symbol presence alone establishes neither reachability nor safety.
Recheck upstream fixes and the module diff before admission; retain detailed
results privately. Prefer an upstream update to maintaining a custom build.

## Image identity control

On AMD64, Trivy `image --input /image --format spdx-json` on a reused OCI
layout reported the older configuration `500caba365e8…`, despite all 84
installed Debian name/version pairs matching the current inventory.
Package agreement alone would have accepted the wrong image.

Copy the verified `runtime` reference into a fresh private destination:

```sh
lab=$(mktemp -d)
skopeo copy --preserve-digests oci:dist/linux-amd64/image:runtime "oci:$lab/selected:runtime"
```

The copy contained only manifest `16cb560ad1a7…`. Repeating the scan on
that layout reported the expected configuration `c0f1e6d503da…`, all layer
diff IDs and all 84 package versions. Require the exact full manifest digest
against `redistribution.json` before scanning, then check the scanner's
configuration identity. Bind the SPDX document explicitly to the manifest;
an image ID is a configuration digest. Preserve this multi-manifest regression
case and check missing application files as described in the comparison.

Both runs used a non-root, networkless, read-only Podman container with
no capabilities, no new privileges, 128 PIDs, 768 MiB memory and 512 MiB
temporary space. Mount only the verified executable and selected layout
read-only. Keep credentials, engine sockets, plugins and the checkout out.
Use `--offline-scan --skip-db-update --skip-java-db-update --skip-check-update
--skip-version-check --cache-backend memory`. SPDX output required no feed.

## Database

The [publication workflow](https://github.com/aquasecurity/trivy-db/blob/a5cad78003bdae0b3dd36ec5f2878f161b27c9c5/.github/workflows/cron.yml)
schedules ORAS pushes every six hours without an evident signing step.
The 19:43 UTC `ghcr.io/aquasecurity/trivy-db:2` manifest was
`sha256:563cebbf4e99aefc61fbf663a645765686919bb2eaa9b141830d13ec1be2830e`.
Cosign found no signatures. GitHub attestation lookups for the manifest
and layer returned 404, inconclusive alone. No independent publisher
verification was established. HTTPS and digest checks protect transfer
and subsequent reuse but still trust the initial registry publication.

Before automated vulnerability scanning, require verified publisher
evidence or an explicit maintainer decision accepting registry trust.
Independently verify the selected manifest and layer, reject malformed,
missing or future-dated metadata, and enforce a proposed 48-hour maximum
age from database `UpdatedAt`, not local download time. This TangGuard
limit allows eight scheduled intervals. Test stale and missing feeds,
Debian backports and native ARM64; a failed check cannot count as a clean
scan. Keep the existing native watch and Go checks active independently.
