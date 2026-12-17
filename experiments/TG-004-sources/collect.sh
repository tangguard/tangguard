#!/bin/bash
# Run from a clean TangGuard checkout, using the local trusted production build.
set -euo pipefail
umask 077
lab=$(realpath -m "${1:?new private output directory}")
[[ $lab != "$PWD" && $lab != "$PWD/"* && $(podman info --format '{{.Host.Security.Rootless}}') == true ]]
if [[ -n $(git status --porcelain) ]]; then
    echo "Use a clean checkout for the source archive" >&2
    exit 1
fi
mkdir -m 700 "$lab"
exp=experiments/TG-004-sources
image=$(podman image inspect localhost/tangguard:dev --format '{{.Id}}')
base=$(awk '/^FROM .*debian:.* AS runtime$/ {print $2}' Containerfile)
base=$(podman image inspect "${base/:trixie-slim/}" --format '{{.Id}}')
offline=(podman run --rm --pull=never --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges)
# shellcheck disable=SC2016 # dpkg-query fields
fmt='${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n'
for stage in base image; do
    id=${!stage}
    podman image inspect "$id" > "$lab/$stage.json"
    "${offline[@]}" --entrypoint dpkg-query "$id" -W "-f=$fmt" > "$lab/$stage.tsv"
    paths=(common-licenses)
    while read -r pkg _; do paths+=("doc/$pkg/copyright"); done < "$lab/$stage.tsv"
    if [[ $stage == image ]]; then paths+=(doc/tangguard); fi
    "${offline[@]}" --entrypoint tar "$id" -chf - -C /usr/share "${paths[@]}" > "$lab/$stage-notices.tar"
done
skopeo inspect --raw "containers-storage:$image" > "$lab/manifest.json"
podman save -o "$lab/image.tar" "$image"
mkdir "$lab/debian"
cp "$lab/"*.tsv "$lab/debian/"
podman run --rm --pull=never -i --user=0 -v "$lab/debian:/audit:Z" "$base" \
    sh -s < "$exp/debian.sh" > "$lab/apt.log" 2>&1
bash "$exp/rebuild.sh" "$lab"
python3 "$exp/inventory.py" "$lab"
