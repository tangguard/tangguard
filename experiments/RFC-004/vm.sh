#!/bin/sh
set -eu
cd /
cp /lab/init /init
chmod +x /init
find init usr bin lib lib64 sbin etc lab -print0 | cpio --null -o -H newc >/tmp/guest.cpio
truncate -s 64M /tmp/state.raw
mkfs.ext4 -q -m 0 /tmp/state.raw
for phase in seed json sqlite verify; do
    timeout 90 qemu-system-x86_64 -accel tcg -cpu max -m 1536 \
        -nodefaults -display none -serial stdio -no-reboot -nic none \
        -kernel /boot/vmlinuz-* -initrd /tmp/guest.cpio \
        -drive if=none,id=state,file=/tmp/state.raw,format=raw,cache=writeback \
        -device virtio-blk-pci,drive=state,serial=RFC004-LAB \
        -append "console=ttyS0 quiet panic=-1 random.trust_cpu=on rfc004=$phase" \
        >/tmp/log 2>&1 || { tail /tmp/log; exit 1; }
    tail -24 /tmp/log
    case "$phase" in
        json|sqlite) grep -q "^CUT $phase" /tmp/log ;;
        *) grep -q "^DONE $phase" /tmp/log ;;
    esac
done
grep -q '^DONE full' /tmp/log
grep -q '^DONE readonly' /tmp/log
grep -q '^DONE check' /tmp/log
