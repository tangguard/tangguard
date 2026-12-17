#!/bin/bash
# Use only after inventory.py verifies all inputs against the APT indexes.
set -euo pipefail
lab=${1:?private collection directory}
python3 "$(dirname "$0")/inventory.py" "$lab"
podman run --rm --pull=never --network=none --cap-drop=ALL --security-opt=no-new-privileges \
    --userns=keep-id -v "$lab/debian/sources:/src:ro,Z" localhost/tg-source-unpack sh -ec '
    cd /tmp
    for dsc in /src/*.dsc; do
        dpkg-source --no-check -x "$dsc" tree
        test -s tree/debian/control
        test -s tree/debian/rules
        rm -rf tree
        echo "Reconstructed $dsc"
    done
' > "$lab/unpack.log" 2>&1
