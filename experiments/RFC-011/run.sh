#!/bin/sh
set -eu
cd "$(dirname "$0")"
lab=$(mktemp -d)
trap 'rm -rf "$lab"' EXIT
CGO_ENABLED=0 go build -o "$lab/probe" .
cp vm.sh init guest.sh "$lab/"
podman run --rm --network none -v "$lab:/lab:ro,Z" localhost/tg-rfc011
