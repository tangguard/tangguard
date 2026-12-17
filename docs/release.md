# Platform inventories

For [TG-004](https://github.com/tangguard/tangguard/issues/12) produce two
views of **one platform manifest**, never a moving tag or multi-platform
index. The primary SPDX SBOM describes effective installed software. The
[redistribution v1 schema](../schemas/redistribution-v1.schema.json) describes
the package history and application files needed for [source and notice
review](licensing.md). The inventory is the first step; SPDX generation,
authenticated source collection and publication are separate gates.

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

## Debian source collection policy

The [historical retrieval trial](research/TG-004-snapshot.md) informs the
next collector. Save authenticated index evidence and exact revision
references alongside the manifest while sources are available. Recheck
cached bytes against that evidence. Use fresh signed repositories for live
resolution and a separately verified, timestamped archive for historical
misses. Failure to authenticate is a hard error, not a reason to downgrade
verification or substitute another version.

Run synthetic resolver and integrity checks in full CI. When implemented,
run complete Debian source collection on changes to source inputs (base
digest, Debian package selection, collector or trust configuration), explicit
manual requests and every release. Ordinary Go edits and the weekly
verification schedule do not trigger it. Require independent offline source
reconstruction before release. This is separate from the daily native watch.
