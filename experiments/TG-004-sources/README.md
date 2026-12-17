# TG-004D.4b: reproduce the source collection trial

[Results and boundaries](../../docs/research/TG-004-sources.md). Run at the
repository root on Linux AMD64 with rootless Podman, Skopeo, Bash, Git,
GNU utilities and Python 3.11+. Use a trusted clean checkout and fresh local
images. Allow several GiB for disposable files. Never use a real installation.

```bash
set -eu
export CONTAINER_ENGINE=podman
./scripts/dev image
./scripts/dev runtime
lab=$(mktemp -d)/audit
exp=experiments/TG-004-sources
bash "$exp/collect.sh" "$lab"
```

The collector uses the default onboarding image reference. It runs dpkg-query
and tar offline in the base and runtime. It then uses a disposable writable
base container as container root for APT, mounting only the private Debian
output. APT authenticates current indexes using Debian's keyring; the trial
requires every exact revision to remain available. On failure inspect
`apt.log` and `build.log`. Never substitute the newest version.

The offline rebuild uses the local development toolchain, an archive of HEAD,
and a file proxy exported from the development image into `modules.tar`.
`go-source.tar` records the installed Go tree excluding `bin` and `pkg`.
`inventory.json` indexes the manifest, layers, package versions, notice
hashes, source files and top-level evidence. `deb_sha256` comes from
Packages, not a reconstruction of a `.deb` from installed files.

For the separate offline unpack test, first build a disposable helper with
network access. Use the same AMD64 Debian base as the runtime.

```bash
podman build --pull=never -t localhost/tg-source-unpack -f - <<'EOF'
FROM docker.io/library/debian@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d
RUN apt-get update -o APT::Update::Error-Mode=any && apt-get install -y --no-install-recommends dpkg-dev
EOF
bash "$exp/unpack.sh" "$lab"
grep -c '^Reconstructed ' "$lab/unpack.log"
```

Run only against the fresh private collection. The inventory recheck compares
the saved indexes with their saved InRelease checksums; it relies on APT's
original signature verification. `dpkg-source --no-check` relies on the
already verified SHA-256 chain instead of uploader keys. Extraction is
unprivileged and offline with read-only input. It applies Debian patches and
checks recipes without executing them. Keep logs, images and archives private;
discard the disposable files and helper after review.
