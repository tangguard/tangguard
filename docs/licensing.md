# Redistribution checks

[RFC-010 evidence](research/RFC-010.md) · [AMD64 source collection trial](research/TG-004-sources.md) · [Dependency admission](dependencies.md)

[ADR-0030](decisions/0030-project-licensing.md) selects [Apache-2.0](../LICENSE) for original project work. Give recipients the license, mark modified files prominently, retain relevant source notices and reproduce applicable NOTICE attribution under §4. Use `SPDX-License-Identifier: Apache-2.0` where a file needs an explicit identifier. Never replace upstream headers. These release requirements do not declare the research image ready to ship.

## Review the artifact, not just the repository

1. Compare exact resolved versions, hashes, upstream owners, license texts, attribution, exceptions and use (executed, linked, embedded, separately installed) against the last approved inventory. Include native libraries, generated code, assets, all shipped layers and every architecture.
2. Record SPDX expressions with the correct `AND`, `OR` and `WITH` semantics, chosen alternatives, evidence, copyrights and obligations. Keep scanner results separate. Block release on missing terms, unexplained files, unresolved conflicts or incompatible conditions. A license change always requires explicit review.
3. Generate SPDX SBOM and readable notices per artifact. Include required license texts, attribution and disclaimers; preserve applicable NOTICE content, identify modified files and retain source headers. Avoid a boilerplate NOTICE without a reason. Verify contents of the actual downloadable archive, not just the working tree.
4. Bind notices, corresponding source, checksums and provenance to immutable release digests. Verify retrieval as an ordinary recipient before promotion and periodically thereafter. Repeat on dependency-only rebuilds.

## OCI images and binaries

See the [standalone alpha assessment](redistribution-alpha.md) for distribution
choices, embedded library terms and a replacement-library rebuild.

Use the [platform redistribution inventory](release.md) for the all-layer
package history. The primary SPDX document describes the merged filesystem.
Require both to identify the same platform manifest.

Preserve Debian copyright files, their symlink targets and common licenses or provide verified equivalents. Include Go runtime and compiled dependency notices alongside standalone binaries and in the image. Keep package-level attribution even for tools that never run. Compare build graph, native linkage, dpkg records, filesystem and layers. Deleting a file in a later layer does not remove it from an earlier distributed layer.

Review the [embedded source records and notices](release.md#interpretation)
per platform. For example, Debian's `sqv` includes Rust code beyond its
own source package. Check both `Built-Using` and `Static-Built-Using` against
the build inputs. Review the library terms, including LGPL replacement or
relinking requirements, Unicode data notices and file-level exceptions.
Preserving the source and Debian copyright text alone does not establish
compliance. Stop if additional attribution or reconstruction inputs are missing.

For network releases provide matching machine-readable source alongside binaries at no additional charge. Archive exact source packages (`.dsc` and every referenced file), patches, preferred modification sources, build and installation scripts and relevant configuration. Include our own release sources and build recipes. Ensure each archived item may itself be redistributed. Verify hashes and demonstrate reconstruction. Index by image digest and platform, not a moving tag. A public upstream URL or SBOM alone is insufficient.

- [GPLv3 §§1, 4–6](https://www.gnu.org/licenses/gpl-3.0.html#section6): use §6(d) with clear directions next to the download and equivalent access. A separate server does not transfer our responsibility. Evaluate installation information if shipping User Products.
- [GPLv2 §3](https://www.gnu.org/licenses/old-licenses/gpl-2.0.html#section3): provide equivalent source access from the same designated place. Do not assume a link to another host satisfies this. Publish matching source through the same distribution channel as the image.
- [LGPLv2.1 §§4–6](https://www.gnu.org/licenses/old-licenses/lgpl-2.1.html): provide covered library source, notices and terms. Preserve modification and reverse engineering rights for debugging modifications. Check that shared libraries really are replaceable with compatible versions; static linking can require relinkable objects or another compliant route.

Keep corresponding source available throughout binary availability, including supported mirrors and old digests. Retain an internal archive after withdrawal and review outstanding obligations before deletion. Do not rely on a written offer: its separate conditions (including minimum three-year periods in GPLv2 §3(b) and GPLv3 §6(b)) are not a universal download retention rule. Review physical distribution, appliances, ambiguous combinations, exceptions and source gaps with qualified counsel before shipping.

## Python and Home Assistant

Use [PEP 639](https://peps.python.org/pep-0639/) metadata with an SPDX expression for the actual distribution and explicit `license-files`. Build and inspect both sdist and wheel, including `PKG-INFO`, `METADATA`, license paths and vendored files. Check the published project URL and dependency licenses. Do not include Core or its dependency tree merely to test against it.

Keep GitHub's root license detectable. Check the exported Marketplace package and installed `custom_components/tangguard` subtree for the license and any required notices, not just the root repository. Review images, translations and branding separately. Private testing must not accidentally publish the repository or artifacts.
