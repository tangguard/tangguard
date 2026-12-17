# TG-004 worker resource lab

Linux AMD64, rootless Podman, Bash, Git and four available logical CPUs numbered 0–3. Reuse the development and [RFC-006](../RFC-006/README.md) images. Build missing images first (network and several GiB required). From the repository root:

```sh
CONTAINER_ENGINE=podman ./scripts/dev image
sh experiments/RFC-006/build.sh runner debian13
bash experiments/TG-004-limits/run.sh
```

Run only the wrapper. Set `DEV_IMAGE` to override the local build image. The benchmark uses no external network, existing installation, disk image, KVM or device passthrough. It builds the Go harness and [research launcher](../TG-004-landlock/probe.c) in a temporary directory, then mounts that directory read-only. Fixture keys, requests, replies and the initramfs live in the runner's disposable tmpfs. The guest PID 1 mounts virtual filesystems, configures its own cgroup and powers off the diskless VM. No RFC-006 disk setup scripts run.

Expect a Clevis size summary, three `LIMITS PASS` markers and three native profiles. A mismatch, worker timeout during a normal trial, unsuccessful recovery, missing cgroup feature or failed fault check stops the experiment. Keep only aggregate measurements. CPU numbers depend on host load, affinity topology and emulation; see [interpretation](../../docs/research/TG-004-limits.md).
