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

Missing or conflicting evidence, unexpected documentation layouts, unsafe
links and documentation whiteouts require review. The collector sorts paths,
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
union of all records, not only those marked installed.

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
export and takes every distinct source name/version pair from the inventory.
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

Run full collection and independent offline reconstruction for every release
platform before publication. For an on-demand download check, select
`collect_sources` in the manual Go verification workflow. Its temporary
archive stays on the runner. Ordinary PRs, pushes and weekly runs exercise
offline fixtures only for this collector. The daily native watch is separate.
