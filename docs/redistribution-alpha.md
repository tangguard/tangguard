# Alpha 2 redistribution assessment

This assessment covers the standalone Linux AMD64 and ARM64 images for
`0.1.0-alpha.2`. It records the distribution choices, not approval of a
particular build. Use the [release checks](release.md#server-alpha-operator-runbook)
to verify the exact candidate. Reassess changes to versions, linkage, build
inputs, notices or distribution channels before publishing.

## What recipients need

Obtain the [source bundle](alpha.md) for the version on the image label.
It contains **both** platforms. Verify `SHA256SUMS` against the signed
release before using any files. For the selected `linux-<arch>`:

1. Match the platform digest in `oci-index.json` to `redistribution.json`
   and the `IMAGE` file in `debian-sources.tar`. The platform digest differs
   from the multi-platform index digest.
2. Read `notices.tar.gz` (including `index.json` and `common-licenses/`)
   **and** `embedded-notices.txt`, each with the platform prefix. The
   former covers installed and superseded package revisions; the latter
   covers the exact sources declared in `Built-Using` and
   `Static-Built-Using`. The SPDX document describes the final filesystem.
3. Use `tangguard-source.tar.gz` for the application, module sources and
   build recipes. Use the platform's `debian-sources.tar` for the Debian
   descriptors, original sources and packaging changes. Follow the
   [application rebuild instructions](release.md#application-sources).

## Distribution choices

| Component | Terms and treatment |
|---|---|
| TangGuard | Apache-2.0 for original work, not the whole image. Retain the license, attribution and change notices. |
| CLI additions | [Cobra and pflag](research/cli-cobra.md) link only into `tangguardctl`. Include Cobra's Apache-2.0 text and pflag's BSD-3-Clause license, attribution and disclaimer in both platforms' notices. Preserve the upstream archives with licenses, including the unlinked Windows-only mousetrap module, in the offline application sources. |
| Go binaries | Preserve Go's BSD license and patent grant, the MIT go-sqlite3 wrapper license, and go-yaml's Apache-2.0 license, NOTICE and MIT text for the libyaml ports. The service uses Debian's shared SQLite library; the public-domain dedication for SQLite core does not cover every packaging file. |
| Tang 15 | GPL-3.0-or-later. Distribute the Debian executable separately within the image, with its source and packaging. The worker exchanges Tang HTTP over standard streams, without linking Tang into the Go service. Revisit the [aggregate assessment](research/RFC-010.md#process-boundary) if this changes. |
| Tang libraries | Keep JOSE and OpenSSL Apache-2.0 terms, actual http-parser and Jansson permission texts, zlib notices and the BSD-3-Clause option for zstd where offered. Keep file-specific terms. |
| Shared libraries | Preserve glibc's LGPL terms and file exceptions. Recipients can rebuild the image with compatible replacement libraries. Do not prohibit modification or reverse engineering for debugging those changes. |
| Base utilities | Include even unused packages and earlier layers. Supply matching source for GPL-2.0-only utilities such as `mawk`, GPLv3 tools and Berkeley DB plus accompanying software using it. Retain the GCC runtime exception where applicable; it does not exempt distribution of the libraries themselves. |

### Rust code embedded in Debian `sqv`

Debian ships `sqv` in the base image. A dynamically replaceable library
alone cannot account for Rust code compiled into this executable. Use the
source and recombination route in [LGPLv3 §4(d)(0)](https://www.gnu.org/licenses/lgpl-3.0.html#section4)
with [GPLv3 §6(d)](https://www.gnu.org/licenses/gpl-3.0.html#section6).
Supply the library sources, application sources, packaging and build
instructions together. Retain the GPLv3 and LGPLv3 texts as well as the
original notices and recipients' license choices.

- Use LGPL-3.0 for the combination: `sequoia-sqv`, `buffered-reader`,
  `sequoia-openpgp` and `sequoia-policy-config` offer LGPL-2.0-or-later;
  `nettle` and `nettle-sys` offer LGPL-3.0 as an alternative to GPL terms.
- Use MIT where offered for Rust standard library code and dual-licensed
  crates. Keep the actual notices for code with separate terms, including
  Apache-2.0, `subtle` (BSD-3-Clause) and `xxhash-rust` (BSL-1.0). Do not
  apply the LLVM exception to unrelated compiler or runtime files.
- Preserve the Unicode data notices in `idna-mapping` and `regex-syntax`
  in addition to the code licenses. The `gzip` notice refers to `GFDL-3`;
  the supplied text for its GFDL-1.3 documentation is `common-licenses/GFDL-1.3`.

### Rebuild with a replacement library

Use an isolated Debian 13 build environment on the target architecture.
Enable signed Debian source indexes, install the standard build tools and
the `rust-sequoia-sqv` build dependencies with
`apt-get build-dep --only-source rust-sequoia-sqv=1.3.0-3`.
These include Debian's Cargo registry and
build-only tools. The source bundle is not a complete compiler environment.

From a clean directory containing the verified, unpacked Debian source
archive, run as an unprivileged user. The example uses the Alpha 1 revisions;
check them against the platform inventory. `dpkg-source` applies Debian's
patches. Make your compatible changes in `replacement/` before building.

```sh
sha256sum --strict -c SHA256SUMS
dpkg-source -x rust-buffered-reader_1.3.1-2.dsc replacement
dpkg-source -x rust-sequoia-sqv_1.3.0-3.dsc sqv
cd sqv
printf '\n[patch.crates-io]\nbuffered-reader = { path = "../replacement" }\n' >> Cargo.toml
CARGO_NET_OFFLINE=true dpkg-buildpackage -b -us -uc
```

Check that Cargo compiled `buffered-reader` from the replacement path.
The rebuilt binary package is in the parent directory. Use the same
approach with compatible crate names and versions for other replacements.
This tests the ability to recombine, not byte-for-byte reproduction.

On 2026-12-20 the AMD64 trial used the archived `sqv` and `buffered-reader`
sources, added a public constant to the replacement library and built with
networking disabled after provisioning. Cargo reported the replacement path
and the rebuilt package's `sqv --version` reported 1.3.0. This was a build
and startup check with package tests disabled, not an ARM64 relinking test
or a test of signature verification.

## Before distribution

Publish matching source and notices anonymously at the same GHCR repository
under the versioned `-source` tag, and as GitHub release assets, before the
runtime images. Keep both accessible for as long as their binaries are
available, including older digests. Verify retrieval without maintainer
credentials. Follow the [redistribution checklist](licensing.md) for changes
or missing evidence. The declared Debian relationships do not prove the
absence of other embedded code.
