# TG-004D.1 · Debian 13 slim runtime investigation

2026-12-17 · [Issue #12](https://github.com/tangguard/tangguard/issues/12) · [Reproduce](../../experiments/TG-004-slim/README.md) · [Dependency review](TG-004A.md)

Use Debian 13 slim for the production target. Retain the distribution shell,
package database, utilities and notices. Only six packages were added to the
base. Avoid the maintenance cost of reconstructing the dynamic loader,
libraries and licensing tree by hand.

## Measurements

TangGuard `48a9ce8`, AMD64, rootless Podman 5.8.11, Linux
`7.3.8-300.fc45.x86_64`, SELinux disabled. The [fixture](../../experiments/TG-004-slim/Containerfile)
uses the reviewed Debian multi-platform digest and unstripped native
development builds. Podman local image sizes are not compressed transfer sizes.

| Image | Local bytes | Installed Debian packages |
|---|---:|---:|
| Debian 13 slim | 81,265,866 | 78 |
| Fixture with executables and notices | 105,771,249 | 84 |

The delta was 24,505,383 bytes. Added `adduser` 3.152, `jose` and `libjose0`
14-2, `libjansson4` 2.14-2+b3, `libhttp-parser2.9` 2.9.4-6+b2 and `tang-common`
15-2. The base already supplied `libsqlite3-0` 3.46.1-7+deb13u2. No base
package changed. All five trusted executables resolved their libraries.
Go, GCC, Make, Git, Clevis and Gitleaks were absent from the runtime PATH.

Daemon `/proc/1/status` RSS was 12,856 KiB after startup, 14,256 KiB after
provisioning and inspection, and 13,512 KiB after restore. Each sample showed
eight threads. These snapshots exclude separate workers and CLI processes.
They do not establish peak or cgroup memory, or qualify the 256 MiB target.

## Rootless ownership and recovery

- The image runs as `10001:10001`. Default rootless mapping could not write
  the private host directory. `--userns=keep-id:uid=10001,gid=10001` mapped
  the calling `1000:1000` to that identity for both initialization and service.
  Bind the dedicated installation at its identical path for `init`. No
  recursive ownership changes or subordinate UID handling were needed.
- Initialization repeated without changes. Supplying a different UUID at
  startup failed. Run the daemon directly as PID 1 with the separately
  recorded pin, read-only configuration, writable data, a read-only root,
  no automatic writable tmpfs mounts, no capabilities and no new privileges.
  Administration worked with `podman exec`; SIGTERM produced exit zero.
- This Podman rejected `uid=` on `--tmpfs`. An empty mode-0700 tmpfs directly
  on the socket directory belonged to container root. Instead, prepare
  `/run/tangguard` in the image and mount
  `--tmpfs /run:rw,noexec,nosuid,nodev,size=1m,tmpcopyup`. This preserved
  `10001:10001` and mode 0700; the socket was 0600. `/tmp` needed no writes.
- Host files remained owned by the caller: configuration and database 0600,
  data directory 0700, keys 0400. After stopping the daemon, a host-user tar
  archive restored into a separate directory with the original permissions.
  The original external pin worked, storage checks passed, device inspection
  matched and the device tree was byte-identical. Direct confined Tang
  advertisements returned 200 before and after restore. These are offline
  archive and worker checks, not a live backup or a public recovery endpoint.

## Production follow-up

Carry the base, non-root identity, package pins and narrowly scoped build
inputs into the production target. Verify both architectures, rootful
Podman, Docker Compose, SELinux, and supported Quadlet versions independently;
do not assume `tmpcopyup` portability. The lab used no external runtime network.
Full recovery load, authenticated package and source inventories, scanner
qualification, release notices and corresponding source remain release gates.
