# TG-004D.1 · Disposable Debian slim runtime

Run from the repository root with rootless Podman (tested on 5.8.11, AMD64),
the [development prerequisites](../../docs/development.md), Bash, Python 3,
GNU tar, diff and a host supporting the worker sandbox:

```sh
bash experiments/TG-004-slim/run.sh
```

The builds need registry and Debian mirror access. The script stages only
three native executables and notices in a private build context. It uses
network-disabled, read-only containers for measurements, initialization,
wrong-pin refusal, administration, direct sandboxed advertisements and an
offline archive round trip. Only disposable directories are relabeled.
The exit trap removes the fixture container, image tag and temporary tree.
As with normal development, local build caches and `bin/` can remain.

Look for `PASS` and exit zero. Review the package diff and measurements
against the [research record](../../docs/research/TG-004-slim.md).
This image is local research only; do not publish it.
