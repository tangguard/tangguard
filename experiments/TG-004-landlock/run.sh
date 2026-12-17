#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
key=$(cd ../.. && cat Containerfile go.mod go.sum | git hash-object --stdin)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
run=(podman run --pull=never --rm --network none)
"${run[@]}" -i --entrypoint sh "${DEV_IMAGE:-localhost/tangguard-dev:$key}" \
    -ec 'gcc -static -Wall -Wextra -Werror -O2 -x c -o /tmp/probe - && cat /tmp/probe' \
    <probe.c >"$tmp/init"
chmod 755 "$tmp/init"
chmod 755 "$tmp"
# shellcheck disable=SC2016 # The inner shell expands the algorithm name.
"${run[@]}" --user 65534:65534 --cap-drop=ALL --security-opt=no-new-privileges \
    --tmpfs /tmp:mode=1777 -v "$tmp:/probe:ro,Z" --entrypoint sh localhost/rfc006-runner -ec '
    cd /tmp
    mkdir A B
    for alg in ES512 ECMR; do
        jose jwk gen -i "{\"alg\":\"$alg\"}" -o "A/$alg.jwk"
    done
    echo disposable > B/marker
    chmod 400 A/*
    chmod 500 A
    chmod 600 B/*
    timeout 15 /probe/init'
for os in rocky9 rocky10 fedora45 debian13; do
    "${run[@]}" --entrypoint sh "localhost/rfc006-$os" \
        -ec 'if test -f /etc/debian_version; then cat /boot/vmlinuz-*; else cat /lib/modules/*/vmlinuz; fi' \
        >"$tmp/$os"
done
cp guest.sh "$tmp/"
"${run[@]}" --tmpfs /tmp:exec -v "$tmp:/probe:ro,Z" --entrypoint sh \
    localhost/rfc006-runner /probe/guest.sh
