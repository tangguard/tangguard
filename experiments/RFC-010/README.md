# RFC-010: reproduce the redistribution inventory

Linux amd64, rootless Podman, Python 3, Go, binutils and [Syft 1.57.2](https://github.com/anchore/syft/releases/tag/v1.57.2) on PATH. The linux_amd64 tarball SHA-256 matched GitHub's release metadata `ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b`. Run from this directory. Use only this trusted disposable image; the script executes its tools, including APT as container root in a temporary layer.

```sh
podman build -t localhost/tg-rfc010 .
out=$(mktemp -d)
python3 inventory.py "$out/audit"
diff -u inventory.tsv "$out/audit/inventory.tsv"
podman run --rm --network none localhost/tg-rfc010 ldd /usr/libexec/tangd
CGO_ENABLED=0 go build -trimpath -o "$out/probe" probe.go
go version -m "$out/probe"
readelf -d "$out/probe"
```

Debian indexes are live, not a frozen snapshot. Compare rather than overwrite the checked-in sample. Build or source downloads may fail as revisions disappear. No service is started. The Go probe is separate from the image.

`inventory.py` records the local image ID, saves a local Docker archive, generates SPDX JSON and correlates Debian package names and versions with dpkg. It bundles dereferenced copyright files and common licenses in `notices.tar`, verifies nonempty entries and records their hashes. `source.log` records a sample download and digests, **not** a source distribution. `indexed` means the exact source revision appeared in the current signed indexes; missing matches require investigation even when the script succeeds.

The [sample](inventory.tsv) contains unreviewed scanner output, not SPDX conclusions. Keep large archives outside Git. See [findings and release gaps](../../docs/research/RFC-010.md).
