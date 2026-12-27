# Platform inventories

For [TG-004](https://github.com/tangguard/tangguard/issues/12) produce two
views of **one platform manifest**, never a moving tag or multi-platform
index. The primary SPDX SBOM describes effective installed software. The
[redistribution v1 schema](../schemas/redistribution-v1.schema.json) describes
the package history and application files needed for [source and notice
review](licensing.md). The inventory is the first step; SPDX generation,
complete source reconstruction and publication are separate gates.

## Inspect a local build

Use a trusted checkout, local engine and private workspace. After the
[runtime build](development.md#runtime-image), run `./scripts/dev runtime-inventory`.
Full CI runs it after the runtime smoke test. The command writes to
`dist/linux-amd64/` or `dist/linux-arm64/`:

- `image/` is the exported OCI layout. Use the `runtime` reference for
  subsequent inspection. A reused layout can contain unreachable blobs;
  distribute only verified content reachable from the selected manifest.
- `redistribution.json` identifies the exported manifest and its ordered
  layer digests and uncompressed diff IDs. Compression can change the
  manifest digest. Any later conversion requires new verification.
  Consume the report only after a successful command.

The [reader](../scripts/release/inventory.py) verifies blob sizes and
SHA-256 hashes, platform and decompressed layer hashes against the engine
snapshot. It reads tar members without extracting them. This establishes
internal consistency, not publisher identity. Use a single local writer.

## Experimental runtime SPDX

For local research only, after `runtime-inventory`. See the [trust
review](research/TG-004-scanner-trust.md) for admission blockers and
verification commands. Use a non-root Linux account, host Go matching
`go.mod`, Skopeo, and the pinned Debian runtime base already available
locally. Obtain the upstream Trivy 0.77.0 Linux `64bit` or `ARM64`
archive separately and verify it as in the review. Example for AMD64:

```sh
TANGGUARD_TRIVY_ARCHIVE="$HOME/Downloads/trivy_0.77.0_Linux-64bit.tar.gz" \
  ./scripts/dev runtime-sbom
```

The [experiment](../scripts/release/sbom.py) checks the architecture-specific
archive SHA-256 before extracting just the executable. It runs offline
in a restricted container with only the executable and a fresh, read-only
single-manifest Skopeo copy mounted. No feed, registry login or scanner
installation is needed. The command checks the selected manifest digest
and Trivy's configuration ID independently. Regenerating the inventory
invalidates `sbom.spdx.json` in the same directory.

Compare installed Debian names, versions (including epochs) and architectures
exactly. Compare each Go executable's modules, hashes and standard library
against `go version -m`, `go.sum` and the compiler pin. Trivy has no image
CLI option to supply additional file records. Add the installed application
files from the verified layers, including the launcher, scripts, onboarding
and notices, with SHA-256 and SPDX-required SHA-1. Record both creators,
the platform and manifest digest. Namespaces and creation times vary.
License conclusions still require independent notice review.

### Independent schema check

Use the [SPDX 2.3.1 corrected schema](https://github.com/spdx/spdx-spec/blob/v2.3.1/schemas/spdx-schema.json)
for SPDX 2.3 documents. The original 2.3 schema used `OPERATING_SYSTEM`
instead of `OPERATING-SYSTEM`. In a private directory with the downloaded
schema and generated file, using a separate system `jsonschema` installation:

```sh
set -e
echo '4126dc29f15e92feec92e9622f4939131ad58b125d6f578aa93e980a6e6f3212  spdx-schema.json' | sha256sum -c -
python3 -I - <<'PY'
import json, jsonschema
with open("sbom.spdx.json") as doc, open("spdx-schema.json") as schema:
    jsonschema.validate(json.load(doc), json.load(schema))
PY
```

The AMD64 trial selected the intended manifest from the two-manifest
layout in the trust review. All 84 installed Debian packages, both modules
and the Go standard library per executable, and 12 installed application
files reconciled. The document passed schema validation. Native ARM64
qualification and scanner admission remain outstanding. Only synthetic
controls run in CI; this document is not release clearance.

## Experimental vulnerability scan

Use the same prerequisites as [runtime SPDX](#experimental-runtime-spdx)
and allow roughly 3 GiB of temporary space. With `TANGGUARD_TRIVY_ARCHIVE`
exported, run `./scripts/dev runtime-scan` after `runtime-inventory`.
This regenerates the verified SPDX document from the selected OCI image.
Only the separate Skopeo database download requires network access.

Under the [provisional trust decision](dependencies.md#tg-004d-trivy--research-only),
the [collector](../scripts/release/vulnerabilities.py) resolves
`ghcr.io/aquasecurity/trivy-db:2` anonymously over HTTPS, copies by digest
and checks the manifest, single layer size and SHA-256. It accepts only the
two expected regular files. Schema 2 `UpdatedAt` must be UTC, no later than
the host clock and at most 48 hours old before and after scanning. This is
a project limit covering eight nominal publication intervals. Save the
printed manifest and layer digests and update time with private trial notes.

The scanner reads the same temporary database read-only in two networkless
containers. Both reports must identify the verified image configuration,
Debian and both Go executables. Compare advisory IDs, installed package
versions, severity, status, fixes and multiplicities per target. The output
is the full native SPDX-scan report in `dist/linux-<arch>/vulnerabilities.json`
(0600). Keep it private. Regenerating the inventory or SPDX invalidates it.
A successful command means the scans agreed, not that the image is safe.
There is no severity gate, scheduled feed retrieval or release admission.

On 2026-12-18 the rootless Podman AMD64 trial matched the direct scan of
the same manifest using database `UpdatedAt` 01:19:06 UTC. Trivy 0.77.0
remained the latest stable release; the upstream advisory list and six
AMD64 binary advisory matches from the [review](research/TG-004-scanner-trust.md)
were unchanged. Keep native ARM64 and Docker trials, scanner admission and
release enforcement as pre-publication work.

## Notice archive

`./scripts/dev runtime-notices` checks the native platform's existing
`redistribution.json` against a fresh reading of the unique `runtime`
reference. It verifies the blobs and image digest without starting a
container, accessing a network or extracting image paths on the host.
Running the inventory command again invalidates the previous notice archive.

The [collector](../scripts/release/notices.py) writes `notices.tar.gz`
alongside the inventory. Its `index.json` identifies the platform manifest,
maps each package record to its notice, and gives SHA-256 checksums for
every payload. Contents:

- `debian/<package>/<version>/<architecture>/copyright` preserves the
  copyright text visible during each installation, including superseded
  and removed revisions.
- `common-licenses/` contains Debian's common texts and aliases. The
  collector follows sibling links within its in-memory layer view. It
  writes only regular files to the archive.
- `tangguard/`, `go/`, `go-sqlite3/` and `go-yaml/` contain the application
  licenses, Go patent grant and YAML notice copied from the build.

For Debian package documentation, apply [OCI whiteouts](https://github.com/opencontainers/image-spec/blob/v1.1.1/layer.md#whiteouts)
to inherited paths before adding same-layer files, irrespective of tar order.
Log each marker. Preserve previously collected texts, but resolve every
active package again after each layer. Missing or conflicting evidence,
unexpected layouts, unsafe links, malformed markers and whiteouts affecting
common licenses or application notices require review. The collector sorts paths,
normalizes timestamps and ownership, and checks every member before replacing
the output. Compare the archive digest across repeated runs with the same
inputs and toolchain. This preserves the supplied texts; it does not infer
license expressions or determine whether the complete release is compliant.

## Interpretation

Each package record starts at the layer where the name/architecture first
appears or changes revision. A later dpkg snapshot can leave it `installed`,
replace it (`superseded`) or drop it (`removed`). Reinstallation starts a
new record. Keep source name and version separate from the binary version,
including epochs and Debian binary-only rebuilds. Collect source for the
union of all records, not only those marked installed. The inventory records
`built_using` and `static_built_using` separately on every package, as arrays
of exact Debian source names and versions. Empty arrays mean no declared
inputs in that field, not proof that no code was embedded.

TangGuard release formats are provisional until first publication. Amend
them in place during rehearsal and increment the format version for
incompatible changes after publication. Persistent storage follows its
own [migration rules](specifications/storage.md#schema-7-and-provisional-upgrades).

Application records hash the daemon, CLI, worker, dispatcher, onboarding
and notices. An overwritten file retains a superseded record. The reader
targets TangGuard's Debian images with complete dpkg status snapshots,
ordinary files and gzip or plain tar layers. It rejects ambiguous replacements
of watched paths, missing required files and unreviewed application paths.
It cannot attribute arbitrary files copied outside the watched directories
or packages installed and removed within one build step. Review layout
changes together with the Containerfile and repeat independent checks
against dpkg and the [source trial](research/TG-004-sources.md).

## Application sources

Use a clean checkout of the reviewed revision. Prepare `./scripts/dev image`
and the native runtime inventory first. The following commands run without
network access or host mounts:

```sh
./scripts/dev source-archive
./scripts/dev source-verify
```

`source-archive` exports HEAD with `git archive` and adds `REVISION` plus
a file-based Go module proxy from a fresh, verified module cache. The single
`dist/tangguard-source.tar.gz` can be used on both supported architectures.
Keep the archive from one build and verify that same file on each native
platform before release. See [BUILDING.md](../BUILDING.md) for recipient
instructions. Refresh the documented Go checksums with the compiler pin.

`source-verify` runs the trusted archive's build in a fresh non-root
development container with the image's module proxy hidden. It checks the
revision against HEAD, verifies the module inputs, runs `make build` and
compares all three executables and seven notice files byte-for-byte against
the verified native OCI inventory. It tests reconstruction, not authenticity
of an arbitrary archive or reproducibility of the full OCI manifest.

In the AMD64 comparison, `go mod vendor` omitted the embedded `h1:` module
checksums, changed both Go executable hashes and broke notice lookup with
`go list -m`. The file proxy preserved both the original module archives
and the existing build procedure. No vendored tree is tracked in Git.

## Debian source collection

Run `./scripts/dev runtime-sources` after `runtime-inventory` on the native
platform. The [collector](../scripts/release/sources.py) rechecks the OCI
export and takes every distinct source name/version pair from the inventory,
including the union of `Built-Using` and `Static-Built-Using`. Count a pair
only once per platform, even if both fields name it.
It runs `apt-get update` and `apt-get source --download-only --only-source`
in a fresh container using the Containerfile's pinned Debian base. APT
authenticates repository metadata and downloads. No checkout, engine socket
or cache is mounted. Source packages are never installed or executed.

The collector checks each `.dsc` identity and its SHA-256 payload list,
including sizes and shared originals. Missing, extra or conflicting files
stop collection. On success `dist/linux-<arch>/debian-sources.tar` contains
the original files, `IMAGE` (the OCI platform manifest digest) and
`SHA256SUMS`. Check the digest against `redistribution.json` and run
`sha256sum -c SHA256SUMS` inside a clean unpacked copy. Keep the verified
archive with the release inputs; regenerating the inventory invalidates
the working copy. Retain the actual source for recipients rather than
relying on a future download. This is just the Debian part of the
[corresponding source](licensing.md#oci-images-and-binaries).

Alpha assembly independently rechecks this set against the OCI layers,
descriptors, payloads, `IMAGE` and `SHA256SUMS`. It also produces
`linux-<arch>-embedded-notices.txt` from the exact `debian/copyright` files
inside the verified `.debian.tar.xz` packages. An unfamiliar packaging layout
requires review. This additional release asset travels with the common
license texts in `linux-<arch>-notices.tar.gz` and the complete source
archives, through both GitHub Releases and the GHCR source bundle.

### When a revision is no longer available

Check APT diagnostics. For a confirmed missing version, use the
[historical retrieval procedure](research/TG-004-snapshot.md) to choose
a reviewed UTC timestamp whose signed source index lists that revision.
For example:

```sh
TANGGUARD_DEBIAN_SNAPSHOT=20260518T024057Z ./scripts/dev runtime-sources
```

This adds that Debian and Debian Security snapshot alongside the live
repositories. Only those two historical entries ignore `Valid-Until`;
signature checks and live repository freshness remain enabled. The timestamp
selects an archive, not cryptographic proof of its date. If the combination
cannot supply every exact version, stop and review the release inputs.
Never substitute a newer revision or bypass signature failures.

### Qualification

For alpha candidates export `TG_VERSION=0.1.0-alpha.2` before
`./scripts/dev runtime-check` and retain it through `source-archive` and
`source-verify`. Use a clean committed tree. The image labels and version
command identify the same Git commit; the application archive records
`VERSION` alongside `REVISION` for the networkless rebuild. Omit the
variable for ordinary development. Never reuse an issued version.

Run full collection and independent offline reconstruction for every release
platform before publication. For an on-demand download check, select
`collect_sources` in the manual Go verification workflow. Its temporary
archive stays on the runner. Ordinary PRs, pushes and weekly runs exercise
offline fixtures only for this collector. The daily native watch is separate.

## Server alpha operator runbook

[Server alpha](../.github/workflows/alpha.yml) is a single manual dispatch
with a protected GitHub Environment review before publication.
Private repositories can rehearse but cannot promote. Build again after
the visibility change. Use only a reviewed, CI-green `main` commit
including the installation guide. Keep write access limited to trusted
maintainers. No PR, push, tag or schedule publishes. Do not use this workflow
for stable releases. The [stable release gates](https://github.com/tangguard/tangguard/issues/74)
remain separate.

1. In Actions choose **Server alpha → Run workflow → main**. Enter an
   unissued `0.1.0-alpha.N`, leaving candidate and approval empty and resume
   off. Select `rehearse` to stop after qualification without requesting
   approval. Supply a reviewed
   Debian snapshot timestamp if live indices lack historical revisions
   (see above). Do not rerun individual jobs:
   start a fresh run after failures. Treat all public Actions downloads
   and logs as public disclosure: clear inputs and redistribution terms
   before dispatch. Each platform artifact contains its matching source.
2. Both native runners build and test independently. The two
   `linux-*` artifacts expire after seven days. Budget roughly 1 GiB
   of temporary Actions storage for both, plus headroom; check private
   Actions quotas and billing before starting. Raw vulnerability reports
   stay on ephemeral runners. Only digests and aggregate counts leave them.
   Fresh native runners rescan the downloaded layouts and original SPDX
   documents before signing. A different fingerprint stops signing. A
   read-only runner downloads both artifacts by ID with digest enforcement,
   repeats assembly, verifies the hosted attestation and reconstructs the
   notices from the OCI layers. Review its summary against the [reviewed
   baseline](../.github/alpha-baseline.json). It compares Debian inventory
   and normalized findings even if counts are unchanged. Update the baseline
   by reviewed PR after publication using `packages`, `findings` and
   `advisories` from each `aggregate.json`. Never commit raw findings.

   **Independent local verification is mandatory for every publication.**
   Separate hosted runners check consistency within GitHub's trust boundary.
   On a separate non-root Linux AMD64 or ARM64 host, use a clean checkout
   of a **previously trusted verifier revision**. Fetch `origin/main` and
   review its commit without checking out or running the candidate. Prepare
   Git, Python 3.11+, Go (for `go version -m`), curl, Skopeo, Podman or Docker
   and a recent `gh` with `attestation verify` and read access to Actions,
   contents and attestations. No publication credentials are needed.
   Allow several GiB of private space under `$HOME`. After `qualify` passes,
   use the original build run ID from the workflow URL, including on resume:

   ```sh
   ./scripts/verify --candidate "$RUN"
   ```

   See [verification](verification.md) for output and prerequisites.
   The command downloads both ZIPs, verifies their hashes, reassembles
   the signed assets and checks the hosted signer, workflow, invocation and
   source revision. It compares the exported application tree with local
   Git objects and module sources with `go.sum`. It checks notices, Debian
   sources, OCI inventories and SPDX contents without executing the images.
   It obtains the digest-pinned scanner base and checks the Trivy archive
   against the reviewed pin (or use `TANGGUARD_TRIVY_ARCHIVE` for a local
   archive). The scanner runs offline against both images and SPDX documents.
   This is independent artifact verification, not an independent reproduction
   of the binaries. A compromised build could still supply malicious binaries
   alongside legitimate sources. Independently rebuild for significant alpha
   changes; require independent rebuilding before stable publication.

   Compare the printed revision, version and artifact IDs with the reviewed
   candidate. Keep the printed `~/tangguard-review-…` directory private:
   it retains downloads, attestations, `verification.log`, `results.json` and
   both `review-*/vulnerabilities.json` reports. Inspect changes privately.
   The command compares normalized results with each native replay and the
   reviewed baseline. The fingerprint includes the image configuration digest and
   normalized findings with multiplicities, not timestamps or database
   metadata. It differs from the build's raw `scan.sha256`. A local
   cross-scan can supply the private report only with a matching fresh
   native rescan; it cannot replace that job. Stop for missing evidence or
   differences, including feed changes; investigate and rebuild as needed.
   Review findings, freshness, license notices, corresponding
   sources and exact commit. The experimental scan is evidence, not automatic
   security clearance. Check [accepted security risks](security/accepted-risks.md)
   against both candidate images. Confirm the release scope, controls and
   review dates with the maintainer. Record any new or revised decision
   before promotion; rebuild if the reviewed commit changes. Stop for overdue
   reviews or unresolved material issues. Rehearsals and historical build-only
   runs are audit-only; they never emit a publication comment. Historical
   builds without aggregate evidence require manual fingerprint comparison.
   Separately, the owner checks immutable release settings:

   ```sh
   gh api repos/tangguard/tangguard/immutable-releases
   ```

   Require `enabled` and `enforced_by_owner`; only an administrator can
   query this setting. Before first promotion, an owner must create or
   verify the linked `tangguard/tangguard` container package. If absent,
   push a **data-only placeholder** under `:bootstrap` with the OCI
   source label `https://github.com/tangguard/tangguard`, using a trusted
   maintainer login. Check existing versions, package access inheritance
   and workflow write access. Only with explicit owner approval, set
   package visibility to public (irreversible). Confirm anonymous access
   to the placeholder. Do not use any candidate tag for bootstrapping.
3. **Owner approval:** review the `qualify` summary, signed digests,
   version, revision, artifact IDs and risk assessment. Under **Review
   deployments**, select `alpha-release`. Use the two lines from the
   successful local verification only after reviewing the decision. Enter in
   the review comment: `Verified SHA256SUMS: ` followed by the lowercase
   64-character digest calculated **locally**, then `Accept SR-001` on
   the next line only if you accept SR-001 for this candidate.
   Choose **Approve and deploy**. Otherwise
   reject the deployment. The comment records a separate risk decision
   in the run's approval history: experimental non-production standalone
   use only, subject to the safeguards in the summary, reassessment within
   30 days of approval while current, sooner on changed circumstances
   or a shorter risk-specific deadline. Review every candidate separately.
   On publication mark the previous prerelease superseded in the
   [risk register](security/accepted-risks.md), retaining its history. Link the
   decision in the release issue. Resolve any other outstanding risks
   separately before approval. Retiring SR-001 requires updating this gate.

   Never paste the CI digest as evidence of local verification. The comment
   binds the owner's assertion to the exact candidate; GitHub cannot prove
   the local checks actually ran. No second dispatch is needed. The protected job checks
   the run's approval record, fails closed on missing or ambiguous evidence,
   downloads the same immutable IDs and revalidates
   both exports, the evidence digest and the build attestations for
   `SHA256SUMS` and `oci-index.json` against this workflow and source SHA.
   It stages and downloads draft assets, publishes the immutable prerelease
   and verifies the signed release. It checks anonymous asset retrieval,
   then publishes and retrieves the same files at `<version>-source` on
   GHCR before copying any runtime image. It checks anonymous index and
   platform retrieval by digest before advancing `alpha`. No `latest` tag.
4. The read-only `recipient` job runs `bash scripts/release/verify-public`
   after promotion. It checks release attestations and downloads all assets,
   the GHCR source bundle and both runtime platforms without registry or
   download credentials. Failure requires investigation, not replacement.
   For a separate local check, use `./scripts/verify "$TAG" --full`
   from a trusted checkout. To inspect the release manually, verify
   `gh release verify v0.1.0-alpha.2`, download the assets, check
   `gh release verify-asset v0.1.0-alpha.2 SHA256SUMS` and
   `sha256sum --strict -c SHA256SUMS`. Use an unauthenticated client to
   download the [matching GHCR source bundle](alpha.md#get-the-image) and pull
   `ghcr.io/tangguard/tangguard@sha256:<sha256 of oci-index.json>` on both
   platforms. Record access and results in the owning release issue.
   Preserve release assets and matching source for as long as images are supplied.

### Environment controls

In **Settings → Environments → alpha-release**, restrict deployment to
the selected branch `main` only (no tag rules), require the sole maintainer
as reviewer, allow self-review and disable administrator bypass. Do not
add credentials. `scripts/release/require-approval` pins both numeric IDs;
review changes to the reviewer or environment in a PR. Only `promote` has
package and release write permissions. A missing environment, recreated
environment, wrong reviewer, absent risk comment or rerun cannot authorize
publication. Keep main unchanged through publication. Review environment
settings before each release; the protected job itself checks the recorded
decision without an administration token.

### Continue a partial promotion

GitHub and GHCR have no shared transaction. A failure may leave a draft,
public SHA/version tags or a published prerelease without a channel
update. Inspect all three before proceeding. Never delete or overwrite
an issued release or repoint its version. If attestation verification
fails, hold distribution and investigate. A corrected build needs a new
commit and version. Only `alpha` moves; GHCR tags are mutable by registry
administrators, so deployments should prefer the verified digest.

The workflow retries only GitHub's exact missing-attestation response for
the expected tag and commit, for up to 120 seconds of backoff. Other errors
stop immediately. After a stop, verify the cause and review the public
release, tag, signed checksums, anonymous downloads and registry tags.
Do not resume drafts, expired artifacts, a changed main SHA, failed signatures
or unexplained differences. Never use a fresh candidate to fill a gap.

For an already published immutable prerelease, after the issue clears and
the owner confirms continuation, **dispatch a new run** with `resume` enabled,
the original run ID, version and approved digest; leave snapshot empty and
rehearse off. The original run must have successful `review` and `qualify`
jobs and a failed or cancelled `promote` job. Qualification repeats without
rebuilding and requires a new environment approval and risk decision.
For a failed recipient check alone, run the read-only verification separately.
The workflow never creates or edits the
release in this mode. It requires the exact tag commit and asset set, verifies
the release and `SHA256SUMS` attestations and compares every anonymous asset.
The only allowed existing tags are a prefix of `<version>-source`, `sha-<commit>`,
`<version>`, then `alpha` (which may still point to an older version). Existing
source files and runtime indexes must match. Only missing steps are published;
the complete multi-platform pull by digest is repeated. Finish step 4 above.

Maintenance: Dependabot monitors pinned GitHub actions. Rehearse artifact
transport after runner, Skopeo, CLI, scanner or action changes. Disable
the workflow if a prerequisite is retired. Never grant a standing PAT
to the release runner.
