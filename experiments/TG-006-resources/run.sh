#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
key=$(cat Containerfile go.mod go.sum | git hash-object --stdin)
cache=${XDG_CACHE_HOME:-"$HOME/.cache"}/tangguard/"$key"
mkdir -p "$cache"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
run=(podman run --pull=never --rm --network none)
image=${DEV_IMAGE:-localhost/tangguard-dev:$key}
lab=/workspace/experiments/TG-006-resources
cat >"$tmp/overlay.json" <<EOF
{"Replace":{"internal/storage/resources_test.go":"$lab/resources_test.go","internal/storage/resource_meter.go":"$lab/meter.go"}}
EOF
"${run[@]}" --userns keep-id --cap-drop=ALL --security-opt=no-new-privileges \
    -v "$PWD:/workspace:ro,z" -v "$cache:/cache:z" -v "$tmp:/build:Z" -w /workspace \
    -e HOME=/tmp -e GOPATH=/cache/go -e XDG_CACHE_HOME=/cache "$image" \
    go test -mod=readonly -tags libsqlite3,sqlite_omit_load_extension,tg_resources \
    -overlay=/build/overlay.json -c -o /build/lab ./internal/storage
if [[ ${1:-} == vm ]]; then
    "${run[@]}" --userns keep-id -v "$PWD:/workspace:ro,z" -v "$tmp:/build:Z" \
        -e CGO_ENABLED=0 -e GOCACHE=/tmp/cache "$image" go build -o /build/init "$lab/guest.go"
    "${run[@]}" --entrypoint sh localhost/rfc006-debian13 -ec 'cat /boot/vmlinuz-*' >"$tmp/kernel"
    cp experiments/TG-006-resources/vm.sh "$tmp/"
    chmod 755 "$tmp"
    "${run[@]}" --tmpfs /tmp:exec,mode=1777 -v "$tmp:/build:ro,Z" --entrypoint sh \
        localhost/rfc006-runner /build/vm.sh
    exit
fi
if (($#==0)); then set -- home small burst pressure idle fleet active candidates grants denials combined long migration live; fi
meters=()
if [[ ${PROFILE:-0} == 1 ]]; then
    mkdir "$tmp/profiles"
    meters=(-v "$tmp/profiles:/profiles:Z" -e TG_METERS=/profiles)
fi
for profile in "$@"; do
    echo "profile=$profile"
    "${run[@]}" --userns keep-id --cap-drop=ALL --security-opt=no-new-privileges \
        --cpus=1 --memory=256m -v "$tmp:/build:ro,Z" -e TG_PROFILE="$profile" \
        "${meters[@]}" -e FULL_VIEW="${FULL_VIEW:-0}" -e GOMAXPROCS=1 "$image" taskset -c "${CPU:-0}" /build/lab \
        -test.run '^TestResourceLab$' -test.v -test.timeout 20m
    if ((${#meters[@]})); then
        "${run[@]}" --userns keep-id -v "$tmp:/build:ro,Z" -e HOME=/tmp "$image" sh -ec '
            cd /build
            go tool pprof -top -nodecount=12 lab profiles/cpu
            go tool pprof -top -nodecount=12 -alloc_space -base profiles/before lab profiles/after
            go tool pprof -top -nodecount=12 -inuse_space lab profiles/after'
    fi
done
