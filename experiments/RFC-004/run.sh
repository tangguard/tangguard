#!/bin/sh
set -eu
cd "$(dirname "$0")"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
go build -tags sqlite_omit_load_extension -o "$dir/probe" .
cp init vm.sh "$dir/"
podman run --rm --network none --cap-drop=ALL --tmpfs /tmp:size=1g \
    -v "$dir:/lab:ro,Z" localhost/tg-rfc004
