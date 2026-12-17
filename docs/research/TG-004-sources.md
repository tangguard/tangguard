# TG-004D.4b: layer inventory and corresponding source

[Issue #12](https://github.com/tangguard/tangguard/issues/12) · [Reproduction](../../experiments/TG-004-sources/README.md) · [Redistribution gates](../licensing.md)

**Use the union of package revisions across shipped layers.** The AMD64
runtime contained 84 installed binaries from 60 source revisions. Collecting
just those revisions would omit four still distributed in its base layer.

## Local sample, 2026-12-17

The [scanner trial](TG-004-scanners.md) image matched a rebuild of the
application from `aa327c3717bb7a9c241eff726e79bfb5a316bc03`. The local
linux/amd64 OCI manifest SHA-256 was
`d2a619dfdba5f1e96485470befca968b72dd4a3d0377ba9f45ecc19bba3e39c5`,
config `500caba365e828976bca8acfd94cb80c5b6b2fb76bc9512ae6100e25b10c4271`.
Compression or registry conversion can change the manifest digest.

- Verified the saved config and ordered uncompressed layer hashes. Indexed
  3,821 members across eight layers, including file hashes, links, ownership
  and modes. The two dpkg status files matched the corresponding dpkg-query
  snapshots. Later layers contained application files including both versions
  of the onboarding text. The fixture assumes this layout.
- Recorded 78 base and 84 final packages, 91 distinct binary name/version
  pairs. Matched architecture, version, source mapping and archive hashes
  against APT indexes. Preserved dereferenced copyright files and common
  licenses for both stages. A binary rebuild suffix is not a source revision:
  `libjansson4` `2.14-2+b3` maps to `jansson` `2.14-2`.

| Source | Base only | Final |
|---|---|---|
| glibc | `2.41-12+deb13u5` | `2.41-12+deb13u6` |
| openssl | `3.5.9-1~deb13u1` | `3.5.10-1~deb13u1` |
| libzstd | `1.5.7+dfsg-1` | `1.5.7+dfsg-1+deb13u1` |
| shadow | `1:4.17.4-2` | `1:4.17.5-0+deb13u1` |

Downloaded 64 exact source revisions: 203 distinct files, 365,696,116 bytes.
Verified sizes and SHA-256 against authenticated Sources indexes and matched
every descriptor's payload list, including signatures and shared originals.
All 64 unpacked offline with nonempty `debian/control` and `debian/rules`.
This verifies source reconstruction, not compilation of Debian itself.

## Application and notices

Used a fresh module cache and no network. `go mod verify` and `make build`
passed with Go 1.27.5, go-sqlite3 v1.14.55 and go-yaml v4.0.0. The dev
toolchain reproduced the following shipped SHA-256 values:

```text
70f2895b31e23a5e4bbfc56872d8415831a21dc7d24bf24037d4e4ae6ab892b3  tangguard
cfb22c49eda2a6a711e640be622c22d6109c9490927967a952d3b55f3775ff2d  tangguardctl
a41868e274505b9fdbd069710d9d182d800fc55f687c86d7bbe57a180d5116e3  tangguard-worker
```

Matched the dispatcher, template and generated instructions to Git sources.
All six application notice files matched: project, Go, go-sqlite3 and
go-yaml licenses, supplemental MIT terms and YAML NOTICE. In disposable
copies, a same-size modification of the Tang descriptor and a changed
daemon hash each prevented inventory generation.

## Before release

Collect at build time before exact Debian revisions disappear. Store shared
payloads by digest, retaining a complete per-platform index and accessible
source alongside every release. Recheck the actual downloadable image,
including ARM64, against the inventory and SPDX. Review licenses and
redistribution of source archives themselves, including bundled components.
Verify signed provenance, clean recipient builds and retrieval independently.
The local trial neither publishes source nor supplies release clearance.
