#!/bin/sh
set -eu
cd /
cp /lab/init /init
chmod +x /init
find init usr bin lib lib64 sbin etc home root var lab -print0 |
    cpio --null -o -H newc > /tmp/guest.cpio
timeout 300 qemu-system-x86_64 -accel tcg -cpu max -smp 2 -m 2048 \
    -nodefaults -display none -serial stdio -no-reboot -nic none \
    -kernel /boot/vmlinuz-* -initrd /tmp/guest.cpio \
    -append 'console=ttyS0 quiet panic=-1 random.trust_cpu=on rfc011.lab=1' |
    tee /tmp/result
grep -q '^RFC-011 PASS' /tmp/result
