#!/bin/sh
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
CGO_ENABLED=0 go build -o "$tmp/experiment" .
podman run --rm --network none --read-only --cap-drop=ALL \
    --security-opt=no-new-privileges --pids-limit=512 \
    --tmpfs /tmp:rw,nosuid,nodev,size=32m,mode=1777 \
    -v "$tmp/experiment:/experiment:ro,Z" localhost/tg-rfc001
