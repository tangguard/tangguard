# RFC-004 storage lab

From this directory on Linux/amd64 with Go 1.25+, a C compiler and rootless Podman:

```sh
go test -race -v -tags sqlite_omit_load_extension ./...
go vet -tags sqlite_omit_load_extension ./...
podman build -t localhost/tg-rfc011 ../RFC-011
podman build -t localhost/tg-rfc004 .
sh run.sh
podman build -t localhost/tg-rfc001 ../RFC-001
podman run -i --rm --network none --read-only --cap-drop=ALL \
  --tmpfs /tmp:size=32m,mode=1777 -e RFC004_LAB=yes \
  --entrypoint sh localhost/tg-rfc001 < restore.sh
```

Reuse local RFC-001/011 images if present. Image builds and initial module downloads need network access. The CGO probe needs a libc compatible with Debian 13. The Go tests use temporary directories. The VM uses a fresh 64 MiB image on runner tmpfs, no host devices, no network and no KVM. Never run `init` or `vm.sh` on the host. A successful VM run exits zero with `DONE check` after both abrupt restarts and the failed writes.

The separate unprivileged restore fixture runs Tang's listener on isolated loopback to test key compatibility only. It simulates rotation by hiding the historical generation, then removes the original directory before each restore. Only the aggregate result belongs in reports. The ephemeral tar files and adjacent checksum list are test inputs, not a backup format. See [results and limitations](../../docs/research/RFC-004.md).
