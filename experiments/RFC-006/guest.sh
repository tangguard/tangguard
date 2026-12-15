#!/bin/bash
# Build the guest kernel/initramfs in the target distro's disposable container.
set -euo pipefail
kernel=$(find /lib/modules/ -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort -V | tail -1)
test -n "$kernel"
if command -v rpm >/dev/null; then
    rpm -q clevis clevis-dracut dracut systemd cryptsetup NetworkManager
else
    dpkg-query -W clevis clevis-dracut dracut systemd cryptsetup network-manager
fi
echo "kernel $kernel"
image=/lib/modules/$kernel/vmlinuz
[[ -f $image ]] || image=/boot/vmlinuz-$kernel
cp "$image" /out/kernel
depmod "$kernel"
dracut -f --kver "$kernel" --no-hostonly --no-early-microcode --no-compress \
    --add 'systemd crypt clevis clevis-pin-tang network-manager' \
    --drivers 'virtio_pci virtio_blk virtio_net dm_mod dm_crypt ext4' \
    --install 'bash ip modprobe mount umount cryptsetup dmsetup mkfs.ext4 cp grep cat sleep mkdir sync clevis-luks-bind clevis-encrypt-tang sed cut tr head tail sort wc rm ls blkid ln' \
    /tmp/guest.img
mkdir /tmp/tree
cd /tmp/tree
cpio -idmu --quiet </tmp/guest.img
test -x init
test -x usr/lib/systemd/systemd-cryptsetup
grep '^ExecStart=.*clevis-luks-askpass -l' usr/lib/systemd/system/clevis-luks-askpass.service
# Keep the root bundle absent unless an explicit trust fixture is appended.
rm -rf etc/ssl/certs etc/pki/tls/certs etc/pki/ca-trust/extracted
mkdir -p etc/ssl/certs etc/pki/tls/certs etc/pki/ca-trust/extracted/pem
mkdir -p etc/systemd/system/clevis-luks-askpass.service.d
find . -print0 | cpio --null -o -H newc --quiet | gzip -1 >/out/initrd
