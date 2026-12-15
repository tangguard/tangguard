#!/bin/sh
set -eu
test "$(hostname)" = lab
grep -q 'rfc011.lab=1' /proc/cmdline
uname -r
dpkg-query -W podman passt netavark crun
ip link set lo up
ip netns add clients
ip link add lab0 type veth peer name lab1 netns clients
ip link set lab0 up
ip addr add 192.0.2.1/24 dev lab0
ip -6 addr add 2001:db8:11::1/64 dev lab0 nodad
ip route add default via 192.0.2.254
ip -6 route add default via 2001:db8:11::fe
client() { ip netns exec clients "$@"; }
client ip link set lo up
client ip link set lab1 up
for id in 2 3 4; do
    client ip addr add "192.0.2.$id/24" dev lab1
    client ip -6 addr add "2001:db8:11::$id/64" dev lab1 nodad
done
probe=/lab/probe
exercise() {
    "$probe" wait 192.0.2.1:19090
    client "$probe" exercise "$1"
}
"$probe" serve &
pid=$!
exercise baseline
client nft -f - <<'EOF'
table inet synthetic {
    chain postrouting {
        type nat hook postrouting priority srcnat;
        ip saddr 192.0.2.0/24 snat ip to 192.0.2.4
        ip6 saddr 2001:db8:11::/64 snat ip6 to 2001:db8:11::4
    }
}
EOF
client "$probe" exercise nat
client nft delete table inet synthetic
kill "$pid"
"$probe" proxy &
pid=$!
"$probe" wait 127.0.0.1:19091
"$probe" origin
client "$probe" exercise proxy
kill "$pid"

tar -C /lab -cf /tmp/probe.tar probe
rootless() {
    runuser -u probe -- env HOME=/home/probe XDG_RUNTIME_DIR=/run/user/1000 podman "$@"
}
container() {
    engine=$1
    mode=$2
    shift 2
    # Check that each network stanza generates the flags under test. The
    # guest runs no systemd, so launch the equivalent Podman command below.
    mkdir -p /tmp/units
    {
        printf '[Container]\nImage=localhost/probe\nNetwork=%s\n' "$mode"
        if [ "$mode" != host ]; then echo 'PublishPort=19090:19090'; fi
    } >/tmp/units/lab.container
    flag=
    if [ "$engine" = rootless ]; then flag=-user; fi
    QUADLET_UNIT_DIRS=/tmp/units /usr/libexec/podman/quadlet -dryrun $flag >/tmp/unit
    grep -E -- "--network[= ]$mode" /tmp/unit
    if [ "$mode" != host ]; then grep -Eq -- '--publish[= ]19090:19090' /tmp/unit; fi
    "$engine" run -d --name lab --pull=never --network "$mode" "$@" \
        localhost/probe /probe serve
    # A userspace forwarder can accept connections before the Go listener exists.
    retries=5
    until "$engine" logs lab | grep -q 'listener ready'; do
        retries=$((retries-1))
        [ "$retries" -gt 0 ] || return 1
    done
    exercise "$mode"
    "$engine" rm -f lab
}
podman import /tmp/probe.tar localhost/probe
podman network create --disable-dns --ipv6 --subnet 10.77.0.0/24 --subnet fd00:77::/64 dual
container podman dual -p 19090:19090
rootless import /tmp/probe.tar localhost/probe
container rootless host
container rootless pasta -p 19090:19090
echo 'RFC-011 PASS'
