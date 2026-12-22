# Fedora 45 Clevis boot evidence

2026-12-22 · [#141](https://github.com/tangguard/tangguard/issues/141) ·
[Disposable controller and reproduction](../../experiments/fedora45/README.md)

## What ran

Linux AMD64, Podman 5.8.11, QEMU 10.0.13 TCG, two virtual CPUs, 1536 MiB guest RAM, ext4 and
disposable LUKS2 volumes. The local TangGuard runtime (`b90317313592`,
source tree matching `f2a428e`) checked a loopback source from the lab
proxy, not the pre-NAT address. A separate local admin client approved
one pending request per registration. The VM received the ordinary
initial 403 and retried. A positive result requires both the expected
number of 200 responses and guest filesystem markers read by a service
ordered after `multi-user.target`. The server alone cannot confirm unlock.

Versions: Fedora kernel 7.3.8-300.fc45, Clevis 25-1, dracut 111-5,
systemd 262.2-1, cryptsetup 2.8.9-1, NetworkManager 1.58.1-3,
ca-certificates 2026.2.94_v10.0.405-1, curl 8.21.0. The base guest uses
Fedora's container packages. The Server and Workstation variants add
their respective release identity (45-13) and Plymouth 26.134.222-6.
These are package-level checks, not tests of installer defaults, graphical
passphrase entry, a desktop session, Secure Boot or an installed kernel upgrade.

## Boot and approval

| Base guest configuration | Observed |
|---|---|
| Encrypted root, `rd.neednet=1`, no `ip=` | One forward, mounted root |
| Root and data, both UUIDs on the kernel command line | Two forwards, both mounted |
| Root UUID only, `_netdev` for data in crypttab and fstab | Two forwards, both mounted |
| Plain root, `_netdev` data volume | One forward, both mounted |
| Mixed boot, separate registrations | Two independent approvals, one forward per registration, both mounted |
| Mixed boot, `_netdev` in crypttab only | Both mounted in this trial; does not establish reliable filesystem ordering |
| Mixed boot, one permit for two bindings | One forward; fresh pending demand; console passphrase mounted data |
| Mixed boot, 15-second grant, first success delayed 16 seconds after debit | Same fallback and new pending demand |
| Denied root or absent listener | Console passphrase mounted root, no successful forward |
| Proxy started 35 seconds into root boot | One approval and forward, mounted root |

The Server package variant passed the early, mixed, late and HTTPS cases.
The Workstation variant also reached the mixed two-volume target with
one approval. `clevis-luks-askpass.path` and
NetworkManager were already enabled in these package images. The initramfs
has its own path unit. Enabling only the installed system's unit does not
rebuild that image.

## Early networking

Fedora's `dracut-111-5` installs `/usr/lib/dracut/dracut.conf.d/01-dist.conf`
with `hostonly="yes"` **and `hostonly_cmdline="no"`**. Clevis 25's
`50clevis-pin-tang/module-setup.sh` emits `99clevis-pin-tang.conf` and
an ordering drop-in for `clevis-luks-askpass.path` only when host-only
command-line generation is enabled and a Tang binding is detected.
Building a host-only image alone does not imply this setting.

The installed module detected the open bound root in both guest probes.
With the packaged defaults it emitted neither file. Setting
`hostonly_cmdline=yes` produced `rd.neednet=1` and the path unit's
`After=network-online.target` drop-in. A full host-only dracut rebuild
under software emulation timed out. These probes exercised the actual
module with fixture helpers for binary installation and systemd detection;
they did not boot a complete regenerated host-only image.

In the generic image without those files, omitting `rd.neednet=1` produced
no recovery POST before the console fallback. Adding just `rd.neednet=1`
was sufficient in the single-interface DHCP lab. With both generated
files reproduced as an overlay, root recovered without a separate kernel
argument. Check actual boot arguments and image contents before assuming
the distribution adds it. A pass here does not cover Wi-Fi, VLANs or
selection between multiple interfaces.

With static IPv6 and a bracketed literal, one unmodified generic boot
failed to reach the proxy before cutoff; another succeeded. A run with
the Clevis ordering drop-in also succeeded. Successful captures showed
`fec0::15` to port 19090 before translation, including the additional trial
with a lab-only non-tentative address wait. Treat native early IPv6
readiness as timing-sensitive, consistent with [RFC-006](RFC-006.md).
The addresses are specific to QEMU; this is not SLAAC qualification.

## HTTPS

The generic image was built without removing trust files. Its inventory
contained no `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`, the
default file named in this Fedora libcurl. `/etc/ssl/cert.pem` is a
symlink to it on the installed system. The older RFC-006 fixture removed
trust files deliberately and cannot establish Fedora's defaults.

A separate generic dracut rebuild with the following `install_items` entry
produced the exact same SHA-256 for the file extracted by `lsinitrd -f`
as for the installed Fedora file:

```sh
install_items+=" /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem "
```

With DHCP, DNS for `tang.test` and a temporary CA signing a DNS SAN
certificate, the provisioning boot bound over HTTPS. On the measured boot:

- Including the extracted bundle with the test CA allowed approval, retry
  and root activation. A newly issued leaf with the same CA and name also
  worked without rebinding.
- Omitting the bundle produced a TLS handshake failure before any recovery
  POST. This reproduces a possible cause of an empty proxy access log,
  not a diagnosis of a particular installation.
- A certificate for the wrong name and a guest clock advanced to 2037
  each produced repeated connection closes without HTTP. No recovery POST
  was observed. The proxy need not receive a TLS alert for a client to
  reject a certificate.

Separately, OpenSSL verified the public `letsencrypt.org` chain against
the unmodified Fedora bundle (YE1, Root YE, ISRG Root X2, verification
code 0). That public-chain check did not use guest disks, binding data or
a public Tang endpoint. Only the private test CA was exercised end to end
in the isolated VM. No TLS verification bypass was used.
