#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
key=$(cd ../.. && cat Containerfile go.mod go.sum | git hash-object --stdin)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
run=(podman run --pull=never --rm --network none)
cp ../TG-004-landlock/probe.c bench.go lab.sh "$tmp/"
chmod 755 "$tmp"
"${run[@]}" -v "$tmp:/build:Z" --workdir /build --userns keep-id --entrypoint sh \
    "${DEV_IMAGE:-localhost/tangguard-dev:$key}" -ec '
    gcc -DRESOURCE_LAB -static -Wall -Wextra -Werror -O2 probe.c -o launcher
    CGO_ENABLED=0 GOCACHE=/tmp/cache go build -o bench bench.go'
"${run[@]}" --entrypoint sh localhost/rfc006-debian13 -ec 'cat /boot/vmlinuz-*' >"$tmp/kernel"
"${run[@]}" --tmpfs /tmp:exec,mode=1777 -v "$tmp:/build:ro,Z" --entrypoint sh \
    localhost/rfc006-runner /build/lab.sh
