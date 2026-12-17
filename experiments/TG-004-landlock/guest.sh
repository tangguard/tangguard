#!/bin/sh
set -eu
mkdir /tmp/root
cd /tmp/root
cp /probe/init .
mkdir A B dev
for alg in ES512 ECMR; do
    jose jwk gen -i "{\"alg\":\"$alg\"}" -o "A/$alg.jwk"
done
echo disposable > B/marker
chown -R 65534:65534 A B
chmod 400 A/*
chmod 600 B/*
chmod 500 A B
for file in /usr/libexec/tangd $(ldd /usr/libexec/tangd | awk '/=> \// {print $3} $1 ~ /^\// {print $1}'); do
    cp -L --parents "$file" .
done
find . -print0 | cpio --null -o -H newc >/tmp/guest.cpio
for os in rocky9 rocky10 fedora45 debian13; do
    timeout 90 qemu-system-x86_64 -accel tcg -cpu max -m 768 -nodefaults \
        -display none -serial stdio -no-reboot -nic none \
        -kernel "/probe/$os" -initrd /tmp/guest.cpio \
        -append 'console=ttyS0 quiet panic=-1 random.trust_cpu=on' >/tmp/result
    head -15 /tmp/result
    grep -q '^BOTH PASS' /tmp/result
done
