# RFC-011: dual-stack source address lab

Run from this directory on Linux/amd64 with rootless Podman and Go 1.25+. Allow several GiB for the build and VM. The image build downloads Debian packages. The experiment itself needs no external network, KVM, host root, disks or keys.

```sh
podman build -t localhost/tg-rfc011 .
sh run.sh
```

`run.sh` compiles a static Go probe in a temporary directory, mounts just the fixture read-only and runs a network-disabled container. `vm.sh` assembles an initramfs and boots a diskless QEMU guest using software emulation. The guest has no external NIC. **Do not run `init` or `guest.sh` on the host.** They initialize a disposable OS, its routing, nested Podman storage and network namespaces.

The guest reports package versions and the generated Quadlet commands. The base image digest is pinned; kernel and tools follow Debian trixie updates. Compare versions before comparing results. `RFC-011 PASS` and exit 0 mean all assertions passed. The runner times out after five minutes of emulation.

`probe.go` compares the TCP peer to the effective address for each synthetic client. `/observe`, `/allow`, `/grant`, `/shared-grant` and `X-Lab-Source` exist only in this test. Never deploy the probe as a service. See the [report](../../docs/research/RFC-011.md) for the matrix and limitations.
