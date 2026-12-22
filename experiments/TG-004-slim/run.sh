#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
test "$(podman info --format '{{.Host.Security.Rootless}}')" = true
test "$(id -u)" != 0
umask 077
lab=$(mktemp -d)
name=tg-slim-${lab##*/}
image=localhost/${name,,}
cleanup() {
    podman rm -f --ignore "$name" >/dev/null
    podman rmi --ignore "$image" >/dev/null
    chmod -R u+rwX "$lab"
    rm -rf "$lab"
}
trap cleanup EXIT

CONTAINER_ENGINE=podman ./scripts/dev build
ctx=$lab/build
mkdir -p "$ctx/notices"
cp experiments/TG-004-slim/Containerfile bin/{tangguard,tangguardctl,tangguard-worker} "$ctx/"
cp -r bin/{LICENSE,LICENSE-Go,LICENSE-go-sqlite3,go-yaml} "$ctx/notices/"
chmod 0755 "$ctx"/tangguard*
chmod -R a+rX "$ctx/notices"
podman build -t "$image" "$ctx"
base=$(awk '/^FROM /{print $2}' "$ctx/Containerfile")
common=(--pull=never --network=none --cap-drop=ALL --security-opt=no-new-privileges
        --read-only --read-only-tmpfs=false)
for ref in "$base" "$image"; do
    podman image inspect --format 'image bytes: {{.Size}}' "$ref"
    podman run --rm "${common[@]}" "$ref" dpkg-query -W | sort > "$lab/packages"
    wc -l < "$lab/packages"
    if [[ $ref == "$base" ]]; then cp "$lab/packages" "$lab/base"; fi
done
diff -u "$lab/base" "$lab/packages" || test $? = 1
root=$lab/install
mkdir "$root"
# Default rootless mapping must not get access to this host-private directory.
podman run --rm "${common[@]}" -v "$root:$root:Z" "$image" test ! -w "$root"
common+=("--userns=keep-id:uid=10001,gid=10001")
podman run --rm "${common[@]}" "$image" sh -ec '
    test "$(id -u)" = 10001
    for binary in /usr/local/bin/tangguard /usr/local/bin/tangguardctl \
                  /usr/libexec/tangguard-worker /usr/libexec/tangd /usr/bin/jose; do
        ldd "$binary"
    done
    for tool in go gcc make git clevis gitleaks; do
        if command -v "$tool"; then exit 1; fi
    done' > "$lab/links"
if grep 'not found' "$lab/links"; then exit 1; fi
awk '/=>/{print $1}' "$lab/links" | sort -u
init() {
    podman run --rm "${common[@]}" -v "$root:$root:Z" -w "$root" "$image" tangguardctl init --json
}
pin=$(init | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["changed"]; print(d["instance_id"])')
init | python3 -c 'import json,sys; d=json.load(sys.stdin); assert not d["changed"] and d["instance_id"]==sys.argv[1]' "$pin"
ctl() { podman exec "$name" tangguardctl "$@"; }
daemon() {
    podman run "$@" "${common[@]}" \
        --tmpfs /run:rw,noexec,nosuid,nodev,size=1m,tmpcopyup \
        -v "$root/config.yaml:/etc/tangguard/config.yaml:ro,Z" \
        -v "$root/data:/var/lib/tangguard:rw,Z" "$image"
}
start() {
    daemon -d --name "$name" -e TANGGUARD_INSTANCE_ID="$pin" >/dev/null
    for _ in {1..50}; do
        if ctl status --json > "$lab/status" 2>/dev/null; then break; fi
        sleep .1
    done
    if ! test -s "$lab/status"; then podman logs "$name"; exit 1; fi
    python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["instance_id"]==sys.argv[1] and d["admin_ready"] and d["recovery_ready"]' "$pin" < "$lab/status"
    podman exec "$name" sh -ec '
        test "$(stat -c "%u:%g:%a" /run/tangguard)" = 10001:10001:700
        test "$(stat -c "%u:%g:%a" /run/tangguard/admin.sock)" = 10001:10001:600
        test ! -w /etc/tangguard/config.yaml
        test ! -w /tmp
        grep -Eq "^CapEff:[[:space:]]+0+$" /proc/1/status
        grep -Eq "^NoNewPrivs:[[:space:]]+1$" /proc/1/status
        grep -E "^(Uid|CapEff|NoNewPrivs|VmRSS|Threads):" /proc/1/status'
    ctl storage check --json >/dev/null
}
advertise() {
    # This fixture has exactly one device. Pass only that generation as fd 3.
    podman exec "$name" sh -ec '
        set -- /var/lib/tangguard/devices/*/generations/1
        test "$#" = 1
        printf "GET /adv HTTP/1.1\r\nHost: worker\r\nConnection: close\r\n\r\n" |
            /usr/libexec/tangguard-worker 3<"$1"' > "$lab/adv"
    grep -q '^HTTP/1.1 200 OK' "$lab/adv"
}
stop() {
    podman stop -t 10 "$name" >/dev/null
    test "$(podman inspect --format '{{.State.ExitCode}}' "$name")" = 0
    podman rm "$name" >/dev/null
}
if daemon --rm -e TANGGUARD_INSTANCE_ID=00000000-0000-4000-8000-000000000000 2>"$lab/error"; then exit 1; fi
grep -q invalid_instance_pin "$lab/error"
start
ctl device create lab --volumes 1 --policy unattended --allow-source 192.0.2.1/32 --json >/dev/null
advertise
ctl device inspect lab --json > "$lab/before"
podman exec "$name" grep -E '^(VmRSS|Threads):' /proc/1/status
stop
test -z "$(find "$root" \( ! -uid "$(id -u)" -o ! -gid "$(id -g)" \) -print -quit)"
stat -c '%a %u:%g %n' "$root/config.yaml" "$root/data" "$root/data/state.db" "$root"/data/devices/*/generations/1/*.jwk
tar -C "$root" -cf "$lab/backup.tar" .
root=$lab/restore
mkdir "$root"
tar -C "$root" --same-permissions -xf "$lab/backup.tar"
start
advertise
ctl device inspect lab --json > "$lab/after"
cmp "$lab/before" "$lab/after"
stop
diff -r "$lab/install/data/devices" "$root/data/devices"
echo "PASS: offline restore, device identity and key bytes"
