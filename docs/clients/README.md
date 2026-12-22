# Clevis clients

Start with the [server installation and loopback test](../alpha.md).
The client uses ordinary Clevis with the Tang pin. No TangGuard agent,
Home Assistant or inbound client connection is required.

- [Fedora 45: install, bind, boot and remove](fedora.md)
- [Troubleshoot an unlock](troubleshooting.md)

**Experimental, non-production only.** Keep current backups, console access
and an independently tested passphrase for each volume.

## What was tested

The [Fedora 45 lab report](../research/fedora45.md) covers x86-64 QEMU
guests, LUKS2, ext4 and wired networking. The Server package profile
passed two early volumes, mixed root/data, data only and HTTPS root.
The Workstation package profile passed mixed boot. Additional base guest
tests covered denial, offline recovery, permit exhaustion, certificate
changes and network timing. Success required filesystem markers after
`multi-user.target`, not just server responses.

An operator separately reported two early volumes and mixed boot over
HTTP on Fedora 45 with Alpha 2. In the mixed setup only `rd.neednet=1`
was added to the existing kernel arguments; the data mapping used `_netdev`.

These are not full installer or graphical Plymouth tests. Installed-system
kernel upgrades, complete host-only image regeneration, public-CA HTTPS
boot, reliable native IPv6 timing, Wi-Fi, Silverblue and Kinoite remain
unqualified. For earlier distribution experiments see [RFC-006](../research/RFC-006.md).
