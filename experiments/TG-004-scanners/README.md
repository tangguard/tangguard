# TG-004D.4a: offline image comparison

[Results and limitations](../../docs/research/TG-004-scanners.md). Research only.
Use Linux AMD64, rootless Podman, Skopeo, trusted Cosign 3, Bash, curl, GNU
tar/coreutils, Python 3.11+ and Go. Allow 10 GiB of private temporary storage.
Use only a trusted disposable TangGuard build. Never upload the working
directory, which contains full reports. Run from the repository root:

```bash
set -eu
umask 077
./scripts/dev runtime
lab=$(mktemp -d)/audit
exp=experiments/TG-004-scanners
bash "$exp/fetch.sh" "$lab"
base=docker.io/library/debian@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d
podman pull "$base"
image=$(podman image inspect localhost/tangguard:dev --format '{{.Id}}')
podman save -o "$lab/image.tar" "$image"
podman save -o "$lab/base.tar" "$base"
podman run --rm --read-only --network none --cap-drop=ALL \
  --security-opt=no-new-privileges --entrypoint dpkg-query "$image" \
  -W '-f=${Package}\t${Version}\t${source:Package}\t${source:Version}\n' > "$lab/dpkg.tsv"
curl -fsSL https://security-tracker.debian.org/tracker/data/json -o "$lab/debian.json"
python3 "$exp/scan.py" "$lab"
python3 "$exp/compare.py" "$lab"
```

The dated database pins can disappear. Stop on missing inputs or failed
verification. Grype normally rejects databases older than 120 hours. For a
deliberate historical replay only, append `--historical` to the scan command
to relax that limit; the one-second negative control still applies. Never
use a historical replay as a current scan. The tracker is live and build
inputs may change. Inspect private logs for the cause of each negative exit.
Comparison prints observations, not a pass/fail release check. `layers.json`
records selected application files, including overwritten versions, not a
complete merged filesystem. Remove the disposable directory after review.
