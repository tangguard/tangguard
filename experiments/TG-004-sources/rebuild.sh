#!/bin/bash
set -euo pipefail
umask 077
lab=${1:?private collection directory}
key=$(cat Containerfile go.mod go.sum | git hash-object --stdin)
dev=$(podman image inspect "localhost/tangguard-dev:$key" --format '{{.Id}}')
git rev-parse HEAD > "$lab/revision"
git archive --format=tar HEAD > "$lab/tangguard.tar"
printf '%s\n' "$dev" > "$lab/builder"
podman run --rm --pull=never --network=none --cap-drop=ALL --security-opt=no-new-privileges \
    --userns=keep-id -e HOME=/tmp -e GOPATH=/tmp/go -v "$lab:/audit:Z" "$dev" sh -ec '
    tar -cf /audit/modules.tar -C /opt/modules .
    tar -cf /audit/go-source.tar -C /usr/local/go --exclude=./bin --exclude=./pkg .
    mkdir /tmp/build /tmp/proxy
    cd /tmp/build
    tar -xf /audit/tangguard.tar
    tar -xf /audit/modules.tar -C /tmp/proxy
    export TANGGUARD_MODULE_PROXY=file:///tmp/proxy GOPROXY=file:///tmp/proxy
    go mod download
    go mod verify
    make build
    go version -m bin/tangguard bin/tangguardctl > /audit/go-build.txt
    cd bin
    sha256sum tangguard tangguardctl tangguard-worker LICENSE* PATENTS-Go go-yaml/* > /audit/rebuilt.sha256
' > "$lab/build.log" 2>&1
