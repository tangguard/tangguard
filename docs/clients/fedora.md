# Fedora 45: unlock LUKS2 with Clevis and TangGuard

Use an existing **non-production** installation. Start with a disposable
volume. You need a recovery console, verified data and LUKS header backups,
and a passphrase you have used to unlock **each** volume without networking.
If any is missing, stop. Keep the passphrase slot throughout.

These examples use Bash and `jq` on the server. Run **client** commands on Fedora and **server**
commands on the TangGuard host. Replace the example addresses, UUIDs and
slots. Stop on unexpected output. See [tested scope](README.md) and
[troubleshooting](troubleshooting.md).

## 1. Client: identify the encrypted devices

```sh
sudo dnf install clevis clevis-luks clevis-dracut clevis-systemd cryptsetup dracut-network grubby
findmnt -no SOURCE /
lsblk -o NAME,PATH,TYPE,FSTYPE,UUID,MOUNTPOINTS
sudo cat /etc/crypttab
sudo grubby --info=ALL
```

Trace the root filesystem through any LVM or mapper layers to the
`crypto_LUKS` device. Use **its** UUID, not the filesystem UUID, a logical
volume or the unlocked `/dev/mapper` path. Repeat for data. For each device:

```sh
dev=/dev/disk/by-uuid/REPLACE_WITH_LUKS_UUID
sudo cryptsetup luksUUID "$dev"
sudo cryptsetup luksDump "$dev"
sudo clevis luks list -d "$dev"
sudo cryptsetup open --test-passphrase "$dev"
```

Confirm version 2, the expected UUID and a free keyslot. The last command
checks the passphrase without opening a new mapping. Record the original
slots, boot arguments, `/etc/crypttab`, `/etc/fstab` and dracut settings
privately. Keep a working rescue boot option. If already bound to this
registration, don't bind it again.

To take a header backup, choose a **new** file on protected, independently
accessible storage, not on the volume being backed up:

```sh
sudo cryptsetup luksHeaderBackup "$dev" --header-backup-file /REPLACE/unique-volume-before.img
```

Keep it private: an old header can restore access with an old passphrase.
This does not back up the filesystem.

## 2. Server: register the client

Finish [server preparation](../alpha.md#evaluate-a-non-production-volume)
first. Use a fresh registration, synchronized server time and a stable
`TANGGUARD_PUBLIC_URL` reachable **during boot**. The loopback demo URL
will point back to the client. Verify [source preservation](../deployment/podman-networking.md)
and restrict ingress. Use HTTPS through a trusted proxy or a protected
tunnel on untrusted networks.

```sh
engine=podman  # or docker
ctl() { "$engine" exec tangguard tangguardctl "$@"; }
ctl version
ctl status
ctl device create --help
```

Expect `Recovery ready: true`. Choose **one** version below. Replace
`192.0.2.15/32` with the verified source address as seen by TangGuard;
use `/128` for one IPv6 address. A DHCP reservation can keep it stable.
The examples use the starter `manual` policy for local approval.

**Published Alpha 2:** for one volume:

```sh
ctl device create fedora --policy manual --allow-source 192.0.2.15/32
```

For two volumes sharing one approval, **instead** add this entry under
the existing `policies:` in `config.yaml` before creating the registration.
Use a separate policy so other registrations keep their existing limits.

```yaml
  manual-two:
    approval:
      mode: required
      max_recoveries: 2
```

Run `ctl config check`, then restart the Quadlet or recreate the Compose
container to activate the change. Check `ctl status` again, then run:

```sh
ctl device create fedora --policy manual-two --allow-source 192.0.2.15/32
```

**Schema 8 (post-Alpha 2):** omit `max_recoveries` entirely. Set the
count per registration, using `1` for one volume or `2` for two:

```sh
ctl device create fedora --volumes 2 --policy manual --allow-source 192.0.2.15/32
```

For an existing registration use `ctl device set fedora --volumes 2`.
This revokes pending work and grants; existing bindings remain valid.
See [upgrade instructions](../alpha.md#update-and-back-up).

With one shared registration, bind both volumes to the same URL and
thumbprint. For independent decisions create two one-volume registrations
with different names and use each one's own binding. For unattended
recovery choose `--policy unattended` instead; anyone meeting the source
restriction can request recovery without a human decision.

[Back up the server and restart it](../alpha.md#update-and-back-up).
Print the Tang configuration:

```sh
ctl device binding fedora --json | jq -ec '.binding.config'
```

Transfer this JSON securely. Compare `url` and the signing thumbprint
`thp` with the server over an independent channel. The thumbprint
authenticates the advertisement, not the HTTP transport.

## 3. Client: test before writing a keyslot

For HTTPS, first make sure the installed system trusts the server. For
a private CA, verify the CA certificate independently, then install it:

```sh
sudo install -m 0644 lab-ca.pem /etc/pki/ca-trust/source/anchors/tangguard-ca.pem
sudo update-ca-trust
```

This adds system-wide trust. Use an unused filename. Publicly trusted
certificates normally need no new anchor. Use a matching DNS name and
serve the full intermediate chain.

Paste the single line of JSON at the prompt:

```sh
read -r -p 'Tang configuration JSON: ' cfg
jwe=$(printf '%s' 'fedora test' | clevis encrypt tang "$cfg")
printf '%s' "$jwe" | clevis decrypt
```

With manual approval the first decrypt should fail with 403.
On the **server**, check the source and request ID:

```sh
ctl device requests list fedora
ctl device requests approve fedora REQUEST_ID
```

On the **client**, repeat `printf '%s' "$jwe" | clevis decrypt` and expect
`fedora test`. An unattended registration should succeed immediately.
Let any unused permits expire before the boot test (default 120 seconds).

## 4. Client: bind each volume

Recheck `$dev` and the free slot in `luksDump`. Here `1` is an example,
not a default. Enter the existing passphrase interactively.

```sh
slot=1
sudo clevis luks bind -d "$dev" -s "$slot" tang "$cfg"
sudo clevis luks list -d "$dev"
sudo cryptsetup open --test-passphrase "$dev"
```

Binding writes a new slot and token to the LUKS header. Verify the slot
and URL. Repeat with the correct device, slot and configuration for data.
Refresh protected header backups after changes.

## 5. Client: choose when to unlock

Edit existing entries with `sudoedit /etc/crypttab` and `sudoedit /etc/fstab`.
Preserve mapping names, filesystem types, required options and unrelated
entries. Do not duplicate mappings. Below, `ROOT_UUID` and `DATA_UUID`
mean bare LUKS UUIDs. The example uses ext4 on the data mapper directly.

**Encrypted root only:** retain Fedora's existing root mapping and boot
arguments. A typical crypttab entry is:

```text
luks-ROOT_UUID UUID=ROOT_UUID none x-initrd.attach
```

**Mixed boot (root early, data later):** keep root as above. For data
use `_netdev` so systemd orders both activation and mounting with network
storage. Do not add the data UUID to early boot. Use this same data setup
for **plain root with encrypted data only**.

```text
# /etc/crypttab
luks-DATA_UUID UUID=DATA_UUID none _netdev
# /etc/fstab
/dev/mapper/luks-DATA_UUID /data ext4 _netdev 0 0
```

For late unlock check the installed system's password watcher and network:

```sh
systemctl is-enabled clevis-luks-askpass.path NetworkManager NetworkManager-wait-online
sudo systemctl enable --now clevis-luks-askpass.path
```

The path unit watches systemd password requests, including on future
boots. Confirm the wired connection starts automatically. With plain
root and only late data, skip the early networking and image steps.

**Two early volumes:** if data is needed in the initramfs, use
`x-initrd.attach` for both mappings instead of the late configuration.
Keep a normal local mount for data:

```text
# /etc/crypttab
luks-ROOT_UUID UUID=ROOT_UUID none x-initrd.attach
luks-DATA_UUID UUID=DATA_UUID none x-initrd.attach
# /etc/fstab
/dev/mapper/luks-DATA_UUID /data ext4 defaults 0 0
```

After editing, check the mount point exists, run `sudo findmnt --verify`
and `sudo systemctl daemon-reload`. Resolve errors before rebooting.

## 6. Client: prepare early boot

**`grubby` replaces existing `rd.luks.uuid` arguments.** Passing only the
data UUID can remove the root UUID and prevent boot. For root-only or
mixed boot with root already selected, leave the UUID arguments alone.

Before changing early volumes, run `sudo grubby --info=ALL` and record
every `rd.luks.uuid` in each entry. If the expected root UUID is missing,
first determine how the system selects root. Use `--update-kernel=ALL`
only if every entry should have the same set of early volumes.

For **two early volumes**, supply root and data together. Replace both
placeholders with the bare LUKS UUIDs from step 1. For more volumes,
include one `rd.luks.uuid=luks-UUID` per required device in the same
`--args` string.

```sh
sudo grubby --update-kernel=ALL \
  --args="rd.luks.uuid=luks-ROOT_UUID rd.luks.uuid=luks-DATA_UUID"
sudo grubby --info=ALL
```

Compare each entry with your record. **Do not reboot** if root or any
other required UUID is missing. Restore the complete set together.

If early networking is missing, add:

```sh
sudo grubby --update-kernel=ALL --args="rd.neednet=1"
```

These changes persist across the installed boot entries. Check the
final arguments with `sudo grubby --info=ALL`. Fedora's packaged `hostonly_cmdline=no`
can prevent Clevis from adding networking. On one wired interface with
DHCP and an IPv4 literal, `rd.neednet=1` alone worked. The HTTPS lab
also used `ip=dhcp nameserver=10.0.2.2`; use your own reachable resolver
if DHCP does not supply one. Do not copy the lab address.

**HTTPS early boot, including public CAs:** the initramfs needs its own
trust bundle. In `sudoedit /etc/dracut.conf.d/90-tangguard-ca.conf` add:

```sh
install_items+=" /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem "
```

This copies the current extracted bundle on future builds. Rebuild for
the kernel you intend to boot. Below assumes the running kernel; check
`sudo grubby --default-kernel` and select the matching release if different.

```sh
k=$(uname -r)
img="/boot/initramfs-$k.img"
sudo dracut --force "$img" "$k"
sudo lsinitrd -m "$img" | grep -E 'clevis|network-manager|crypt'
sudo lsinitrd "$img" | grep -E 'clevis-decrypt-tang|clevis-luks-askpass.path|99clevis-pin-tang.conf'
```

Verify cryptsetup, the Tang pin, password watcher and networking are
present. The `99clevis` file is optional with explicit `rd.neednet=1`.
For HTTPS compare the two hashes; they must match:

```sh
bundle=/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem
sha256sum "$bundle"
sudo lsinitrd -f "$bundle" "$img" | sha256sum
```

## 7. Verify a real boot

Reboot from the console into the checked kernel. On the **server**, list
and approve the current request as in step 3 after checking the source.
Clevis must retry. One grant allows the configured number of matching
forwards within 120 seconds by default. A late volume may need fresh
approval. With separate registrations check both names.

On the **client** verify the expected devices, filesystems and known
files, not just the absence of a prompt:

```sh
systemctl is-active multi-user.target
lsblk -f
findmnt --mountpoint /
findmnt --mountpoint /data   # if configured
```

Repeat with the recovery endpoint unreachable from this client and
unlock each volume manually. Resolve any [failures](troubleshooting.md)
before relying on the setup.

## Maintenance and removal

Check new kernel images and arguments before selecting them. Rebuild
early images after trust changes. Renewing a leaf for the same name
under the same trusted CA worked without rebinding. Changing the server's
advertised URL does not rewrite existing tokens.

### Move data from early to late unlock

Keep the Clevis binding and configure the mixed setup in step 5.
Record `sudo grubby --info=ALL` again. **Only if root is now the sole
early LUKS volume for every entry**, replace the two UUIDs with root alone:

```sh
sudo grubby --update-kernel=ALL --args="rd.luks.uuid=luks-ROOT_UUID"
sudo grubby --info=ALL
```

If other early volumes remain, include them alongside root as in step 6.
Before rebooting, verify every entry retains all required UUIDs and
omits only the volume moved to late unlock. Rebuild the affected images
as in step 6 and repeat the boot checks in step 7.

### Remove a Clevis binding

First prove offline unlock again and back up the header. On the **client**
set `dev` again as in step 1, verify `sudo cryptsetup luksUUID "$dev"`
and identify the exact Clevis slot for this URL; never guess or use the
passphrase slot:

```sh
sudo clevis luks list -d "$dev"
sudo cryptsetup luksDump "$dev"
read -r -p 'Confirmed Clevis slot to remove: ' slot
sudo clevis luks unbind -d "$dev" -s "$slot"
sudo cryptsetup open --test-passphrase "$dev"
```

Repeat for every affected device. Restore previous crypttab, fstab and
boot settings, retaining all required unlock selectors. Removing a binding
alone does not change which volumes must open early.
Only if added solely for this setup, remove `rd.neednet=1` with
`sudo grubby --update-kernel=ALL --remove-args="rd.neednet=1"`.
Restore prior unit enablement and remove only dedicated trust files no
other service needs. Run `sudo update-ca-trust` after removing an anchor,
reload systemd and rebuild affected images as above. Verify manual boot
and refresh backups. Older header backups may restore removed slots.

On the **server**, only after checking all dependent clients, disable
the registration with `ctl device disable fedora` (Alpha 2) or
`ctl device set fedora --enabled false` (schema 8). Retain the keys;
disabling is reversible. Back up the installation again.
