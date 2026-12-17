# TG-004: one-shot worker confinement probe

[Results and limitations](../../docs/research/TG-004-landlock.md). Linux AMD64, rootless Podman, Bash and Git. From the repository root, build the existing development and RFC-006 fixture images if absent (network and several GiB required):

```sh
CONTAINER_ENGINE=podman ./scripts/dev image
sh experiments/RFC-006/build.sh runner rocky9 rocky10 fedora45 debian13
bash experiments/TG-004-landlock/run.sh
```

Run only the wrapper. It compiles a static research probe with the local development image, runs it under rootless Podman and boots four diskless QEMU TCG guests. Only the guest kernels come from the distribution images. The initramfs contains the probe as PID 1, Debian Tang and libraries, synthetic keys and a marker. The guest powers off after both checks. No RFC-006 disk setup or boot scripts run. The wrapper uses no network, bind-mounts only temporary fixture inputs read-only and generates private keys inside container tmpfs. Set `DEV_IMAGE` to override the local build image.

Expect five `BOTH PASS` markers. Each pair tests the same Landlock rules with and without a sample seccomp filter. `chmod=0` means success; `unix_connected=1` means a connection to a disposable local listener succeeded. The probe never sends an administration command. The sample filter deliberately covers only two AMD64 syscalls. Do not install the experiment as a worker launcher.
