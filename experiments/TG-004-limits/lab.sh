#!/bin/sh
set -eu
mkdir /tmp/root
cd /tmp/root
mkdir dev proc cg build fixtures
cp /build/launcher build/
cp /build/bench init
chown 65534:65534 fixtures
chmod 700 fixtures
bench() {
    setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs ./init "$@"
}
bench prepare
for file in /usr/libexec/tangd $(ldd /usr/libexec/tangd | awk '/=> \// {print $3} $1 ~ /^\// {print $1}'); do
    cp -L --parents "$file" .
done
find . -print0 | cpio --null -o -H newc >/tmp/guest.cpio
for cpus in 1 2 4; do
    echo "TCG vcpu=$cpus ram_mib=$((cpus*256))"
    timeout 360 qemu-system-x86_64 -accel tcg -cpu max -smp "$cpus" -m "$((cpus*256))" \
        -nodefaults -display none -serial stdio -no-reboot -nic none \
        -kernel /build/kernel -initrd /tmp/guest.cpio \
        -append 'console=ttyS0 quiet panic=-1 random.trust_cpu=on tg004.lab=1' >/tmp/result
    head -35 /tmp/result
    grep -q '^LIMITS PASS' /tmp/result
done
for cpus in 1 2 4; do
    echo "native affinity=$cpus"
    taskset -c "0-$((cpus-1))" setpriv --reuid=65534 --regid=65534 \
        --clear-groups --no-new-privs ./init native
done
