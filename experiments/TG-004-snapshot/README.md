# TG-004D.4c.2b.1: historical source replay

[Results and limits](../../docs/research/TG-004-snapshot.md). Disposable
Linux AMD64 trial using Python 3.11+, curl, rootless Podman and Debian's
`sqv`. Run at the repository root. Allow 100 MiB of private cache space
plus the helper image. Only the initial pull and online probe require
network access. No package is installed, unpacked or executed.

```sh
set -eu
base=docker.io/library/debian@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d
podman pull "$base"
lab=$(mktemp -d)
exp=experiments/TG-004-snapshot
python3 -IB "$exp/probe.py" "$lab/cache"
python3 -IB "$exp/probe.py" --offline "$lab/cache"
python3 -IB "$exp/controls.py" "$lab/cache"
```

The online probe checks discovery hints against frozen timestamps. Both
passes verify the same pinned InRelease objects, signed SHA-256 index
entries and all payloads. The verifier receives only signed bytes on stdin.
It can report missing keys for additional signatures because it receives
only the matching trixie automatic keyring. Require a zero exit and an
authenticated message. The controls intentionally produce verifier errors;
expect eight `Rejected` lines and a successful script exit. Discard the lab
after review. Do not refresh pins automatically if upstream evidence changes.

To compare the live repositories, run this separately with network access
in a disposable writable container using the same `base`:

```sh
podman run --rm --pull=never "$base" sh -ec '
  sed -i "s/^Types: deb$/Types: deb-src/" /etc/apt/sources.list.d/debian.sources
  apt-get update -o APT::Update::Error-Mode=any >/dev/null
  apt-cache showsrc --only-source base-files openssl | grep -E "^(Package|Version):"
'
```
