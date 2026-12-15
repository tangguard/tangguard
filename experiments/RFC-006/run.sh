#!/bin/sh
set -eu
cd "$(dirname "$0")"
os=${1:?specify rocky9, rocky10, fedora45 or debian13}
shift
case "$os" in
    rocky9|rocky10|fedora45|debian13) ;;
    *) exit 2 ;;
esac
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
CGO_ENABLED=0 go build -o "$dir/server" server.go
cp prepare run.py peers.py guest.sh "$dir/"
if [ "${1:-}" = --dual ]; then
    shift
    cp ../RFC-012/dual.py "$dir/"
    set -- dual.py "$@"
else
    set -- run.py "$@"
fi
podman run --rm --network none --tmpfs /var/tmp:exec,size=1g -v "$dir:/out:Z" \
    "localhost/rfc006-$os" bash /out/guest.sh
podman run --rm --network none --tmpfs /tmp:size=1g --cap-drop=ALL -e VERBOSE -v "$dir:/lab:ro,Z" \
    --entrypoint python3 localhost/rfc006-runner -u "$@"
