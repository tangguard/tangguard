#!/bin/sh
set -eu
mkdir /tmp/root
cd /tmp/root
mkdir -p dev proc sys/fs/cgroup tmp
chmod 1777 tmp
cp /build/init /build/lab .
for file in /usr/bin/jose $(ldd ./lab /usr/bin/jose | awk '/=> \// {print $3} $1 ~ /^\// && $2 ~ /^\(/ {print $1}'); do
    cp -L --parents "$file" .
done
find . -print0 | cpio --null -o -H newc >/tmp/guest.cpio
timeout 960 qemu-system-x86_64 -accel tcg -cpu max -smp 1 -m 256 \
    -nodefaults -display none -serial stdio -no-reboot -nic none \
    -kernel /build/kernel -initrd /tmp/guest.cpio \
    -append 'console=ttyS0 quiet panic=-1 random.trust_cpu=on tg006.lab=1' >/tmp/result
head -65 /tmp/result
grep -q '^--- PASS: TestResourceLab ' /tmp/result
grep -q '^TG006 PASS' /tmp/result
