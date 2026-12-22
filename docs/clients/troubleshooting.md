# Fedora 45 unlock troubleshooting

**At a stuck boot, use the console passphrase.** A prompt can coexist
with Clevis retries. If necessary use the known working boot entry or
rescue environment. Preserve the existing header, keys and passphrase
slot. Don't recreate the registration to fix a connectivity problem.

Work from the last successful step of the [walkthrough](fedora.md).
The server commands below use its `ctl` function. Keep logs private:
redact identifiers, addresses and URLs before sharing. Never post
passphrases, keys, headers or recovery payloads.

## Does it work after manual boot?

On the **client**, repeat the synthetic test in step 3 using the same
configuration. If encryption fails, check the exact advertised URL,
signing thumbprint, DNS and source policy before touching LUKS. If it
works only after login, compare early and installed networking and trust.

```sh
cat /proc/cmdline
nmcli device status
ip address
ip route
getent ahosts tang.example.org
ip route get 192.0.2.10
sudo journalctl -b -u NetworkManager -u clevis-luks-askpass.service \
  -u 'systemd-cryptsetup@*.service'
systemctl --failed
```

Replace the hostname and server IP. `ip route get` shows the selected
source **now**, before any NAT. Use `-b -1` for the preceding boot if
its journal was retained. If the initramfs drops into a shell, check
`ip address`, `ip route`, `/etc/resolv.conf` and `journalctl -b` there
where available. A working desktop connection does not prove early DHCP
or DNS worked.

On the **server**:

```sh
ctl status
ctl device inspect fedora
ctl device requests list fedora
ctl device denials list fedora
```

Check the installation identity, recovery readiness, synchronized time,
policy, allowed sources and whether the device is enabled. Check the
proxy and service logs around the boot. An advertisement GET alone
doesn't create a pending request.

## No request or no proxy access log

- Check the booted kernel and its image, not just the newest one.
  Repeat the `grubby` and `lsinitrd` checks in step 6. Confirm the
  correct LUKS UUID, Tang binding and Clevis dracut module. Enabling
  the installed path unit alone doesn't update the initramfs.
- On wired DHCP try explicit `rd.neednet=1` if absent. For a one-boot
  diagnostic, edit the kernel line at the boot menu before making a
  persistent change. Check address assignment, route and DNS. A hostname
  needs an early resolver; a numeric address test does not check DNS.
- If DNS returns IPv6, check the selected source and allowed `/128`.
  IPv6 may still be tentative when Clevis starts. The [lab](../research/fedora45.md)
  saw inconsistent native timing even with a static address. Check both
  address families before extending any source restriction.
- Check the listener, firewall, port publication and proxy routing.
  A proxy must overwrite the forwarded address and the origin must trust
  only that proxy. See [network checks](../deployment/podman-networking.md).

## HTTP works, HTTPS fails

TLS can fail **before HTTP**, leaving no access log. On the client,
check the clock and the certificate for the exact hostname and port:

```sh
date -u
host=tang.example.org
openssl s_client -connect "$host:443" -servername "$host" \
  -verify_hostname "$host" -verify_return_error \
  -CAfile /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem </dev/null
```

Install `openssl` if needed. Check for successful verification, the
expected name, validity dates and intermediates. The early clock can
differ from the time after synchronization. Don't bypass verification
or replace the hostname with an IP absent from the certificate.

Even a publicly trusted chain needs trust material in the image.
Compare the bundle hashes in step 6, add the dracut `install_items`
entry if missing, rebuild and verify again. The generic Fedora image
lacked this file. The lab reproduced failure without the bundle and
successful private-CA boot with it. A public Let's Encrypt chain was
verified separately against Fedora's bundle, not in an end-to-end boot.

## Request appears but the volume stays locked

- **403 with pending demand:** expected for manual approval. Verify the
  exact source and current ID. Approval authorizes a later retry; it
  cannot complete the original request. Repeat a one-shot decrypt yourself.
  If the ID is stale, list again and review the current request.
- **Denied:** a source denial persists. Check why before reversing it.
  See [local decisions](../specifications/administration.md#local-recovery-decisions).
  Clients sharing a translated IP can share a denial or grant.
- **No eligible request:** check the device URL and effective source.
  Unknown, disabled or disallowed registrations may look alike. A GET
  that worked at enrollment does not prove boot uses the same source.
- **Successful forward:** check the client journal and `sudo clevis luks list
  -d "$dev"`. A permit counts a forward, not an unlocked disk. Check
  the actual mapper and mount with `lsblk -f` and `findmnt --mountpoint /data`.

## Root opens but data does not

Check for fresh pending demand, including under the second registration
if used. A retry can consume another permit. A second volume arriving
after the grant expires needs new approval even with unused permits.
Check the Alpha 2 policy or schema 8 volume count in step 2.

For two early volumes check both `rd.luks.uuid` entries and the image
contents. If root disappeared after adding data with `grubby`, restore
**all** required UUIDs in one invocation as shown in [step 6](fedora.md#6-client-prepare-early-boot).
Check `sudo grubby --info=ALL` before rebooting.

For late data check `_netdev` on **both** the mapping and
mount, the matching mapper name and the installed watcher:

```sh
systemctl status clevis-luks-askpass.path NetworkManager-wait-online.service
sudo findmnt --verify
systemctl status data.mount
```

`data.mount` corresponds to `/data`. An open mapper with a failed mount
points to the filesystem or mount configuration. Fix that before changing
the binding. Retest both network and manual boot from the console.
