#!/bin/sh
# Run in an isolated RFC-001 runner only. No persistent keys or archive.
set -eu
test "$(id -u)" != 0
test "${RFC004_LAB:-}" = yes
umask 077
cd "$(mktemp -d)"
mkdir active
url=http://127.0.0.1:19090
start() {
    /usr/libexec/tangd -l -p 19090 "$1" &
    pid=$!
    for _ in $(seq 1 50); do
        if curl -sf "$url/adv" >/dev/null; then return; fi
        sleep .1
    done
    exit 1
}
stop() {
    kill "$pid"
    wait "$pid" 2>/dev/null || :
}
bind() {
    jose jwk gen -i '{"alg":"ES512"}' -o active/sig.jwk
    jose jwk gen -i '{"alg":"ECMR"}' -o active/exc.jwk
    thp=$(jose jwk thp -i active/sig.jwk -a S256)
    start active
    printf '%s' "$1" | clevis encrypt tang "{\"url\":\"$url\",\"thp\":\"$thp\"}" >"$1.jwe"
    stop
}
bind old
tar cf stale.tar active
mv active/sig.jwk active/.sig.jwk
mv active/exc.jwk active/.exc.jwk
bind new
sha256sum active/*.jwk active/.*.jwk >manifest
tar cf current.tar active manifest
rm -r active manifest
tar xf stale.tar
start active
if clevis decrypt <new.jwe >/dev/null 2>&1; then exit 1; fi
stop
rm -r active
tar xf current.tar
sha256sum -c --status manifest
start active
for label in old new; do
    test "$(clevis decrypt <"$label.jwe")" = "$label"
done
stop
echo 'Restored old and new bindings; stale backup rejected new binding'
