# Alpha 2: install TangGuard and verify Clevis recovery

**Experimental, not for production.** Start with the loopback test below.
For a real encrypted volume, follow the [additional checks](#evaluate-a-non-production-volume).
Keep a separately tested passphrase, current backups and console access.
Key rotation is unavailable. Configuration, storage formats and upgrade
procedures may change. Read [SR-001](security/accepted-risks.md) before binding.

This round targets **fresh installations**. No source checkout is required.
Use a separate test host or environment, not an existing Alpha 1 directory.
`recovery.public_url` is no longer valid YAML; the advertised origin now
comes from `TANGGUARD_PUBLIC_URL` in `instance.env`. Initialization does not
migrate existing files or bindings. Keep the original service reachable
for clients that still depend on it.

Choose **one** engine
on a disposable Linux AMD64 or ARM64 host with synchronized time, Landlock
ABI 6 or later, seccomp, Clevis with the Tang pin, and `jq`. This is a
loopback demonstration with synthetic plaintext, not a disk binding.
No Home Assistant, external approval service or certificates are needed.
The [host qualification matrix](https://github.com/tangguard/tangguard/issues/74)
and independent review of the integrated release are outstanding.

## Get the image

Set `engine=podman` for Podman or
`engine=docker` for Compose. For the system Quadlet and rootful Docker,
use a root shell throughout, without UID remapping. For rootless Podman use
your own account. The [public prerelease](https://github.com/tangguard/tangguard/releases/tag/v0.1.0-alpha.2)
and GHCR image require no registry credentials. If the prerelease isn't
available yet, wait for publication. Use the same version throughout.

```sh
engine=podman  # or docker for Compose
image=ghcr.io/tangguard/tangguard:0.1.0-alpha.2
"$engine" pull "$image"
"$engine" run --rm --network=none "$image" version --json
```

Check the version and revision against the release. For digest pinning
verify the [release assets](release.md#server-alpha-operator-runbook)
and replace the entire image reference in the commands and service
definition with `ghcr.io/tangguard/tangguard@sha256:<index hash>`.

The matching source and notices are available as GitHub release assets
and in `ghcr.io/tangguard/tangguard:0.1.0-alpha.2-source`. To retrieve
the entire bundle without running anything, use a fresh directory:

```sh
source_image=ghcr.io/tangguard/tangguard:0.1.0-alpha.2-source
"$engine" pull --platform linux/amd64 "$source_image"
bundle=$("$engine" create --platform linux/amd64 "$source_image" /not-executed)
"$engine" cp "$bundle:/source" ./alpha-sources
"$engine" rm "$bundle"
(cd alpha-sources && sha256sum --strict -c SHA256SUMS)
```

The data-only container is tagged for the packaging runner's architecture
and includes both platforms. Use the version tag, not a digest or `alpha`,
when constructing its name. Compare `SHA256SUMS` with the signed release.
See the [redistribution assessment](redistribution-alpha.md) for license
texts, source mapping and rebuilding with a replacement library.

## Initialize once

For built-in guidance run `"$engine" run --rm --network=none "$image"`.
With no installation mounted, it prints instructions and exits 1 by design.
Choose one method below. Stop on any unexpected error.

Rootless Podman (requires `pasta`, subordinate IDs and a user systemd instance):

```sh
mkdir -m 700 "$HOME/tangguard" && cd "$HOME/tangguard" &&
podman run --rm --network=none --userns=keep-id:uid=10001,gid=10001 \
  -v "$PWD:/install:Z" -w /install "$image" init --host-directory "$PWD"
```

Alternatively, system Podman or Docker Compose, on a fresh host with
`/srv/tangguard` absent. The image runs as `10001:10001` in all three cases:

```sh
mkdir -m 700 /srv/tangguard && cd /srv/tangguard &&
chown 10001:10001 . &&
"$engine" run --rm --network=none -v "$PWD:/install:Z" -w /install \
  "$image" init --host-directory "$PWD" &&
chown -h root:root . instance.env compose.yaml README.md quadlet quadlet/* quadlet/*/tangguard.container
```

Save the printed UUID independently. `instance.env` already contains the
pin and loopback URL. Review `config.yaml` (starter policies `manual` and
`unattended`) and the generated `README.md`. Leave the localhost mapping
and URL in place for this demonstration.

## Start one service

- Rootless Quadlet:

  ```sh
  mkdir -p "$HOME/.config/containers/systemd"
  ln -sT "$PWD/quadlet/rootless/tangguard.container" "$HOME/.config/containers/systemd/tangguard.container"
  systemctl --user daemon-reload
  systemctl --user start tangguard.service
  ```

  Enable lingering for this user if testing unattended startup.
- System Quadlet:

  ```sh
  mkdir -p /etc/containers/systemd
  ln -sT "$PWD/quadlet/system/tangguard.container" /etc/containers/systemd/tangguard.container
  systemctl daemon-reload
  systemctl start tangguard.service
  ```

- Docker Compose v2:

  ```sh
  docker compose config --quiet
  docker compose up -d
  ```

## Check onboarding and administration

```sh
ctl() { "$engine" exec tangguard tangguardctl "$@"; }
ctl version --json
ctl status
ctl config check
ctl device create --help
ctl help device requests approve
```

Confirm the version and saved instance ID and look for `Recovery ready: true`.
Try [host shell integration](specifications/administration.md#optional-shell-completion)
from outside the installation directory after setup. Confirm that `tangguardctl
device cr` completes to `create` and `tangguardctl device list --json | jq .`
prints valid JSON. `ctl init` inside the running container should refuse to
initialize and suggest `status`. Try a rejected source before registration:

```sh
ctl device create demo --policy unattended --allow-source 192.168.0.2/24
```

Expect a choice of `/32` for the host or `192.168.0.0/24` for the subnet.
The failed command must not create `demo`. Stop if it succeeds.

## Test one permit

Run on the same host. Only port 9090 on IPv4 loopback is published.
The example accepts any IPv4 candidate for this disposable protected
registration because the engine can translate the loopback address.
Do not expose it externally. For external tests first verify
[source preservation](deployment/podman-networking.md) and narrow the CIDR.

```sh
cfg=$(ctl device create demo --policy manual --allow-source 0.0.0.0/0 --json |
  jq -ec '.binding.config')
jwe=$(printf '%s' 'alpha test' | clevis encrypt tang "$cfg")
printf '%s' "$jwe" | clevis decrypt
ctl device requests list demo
```

The first decrypt must fail with HTTP 403. Check the source, then replace
`REQUEST_ID` with the displayed selector. Run within 120 seconds of the
attempt. The next decrypt should print `alpha test`; repeating it must fail.

```sh
ctl device requests approve demo REQUEST_ID
printf '%s' "$jwe" | clevis decrypt
printf '%s' "$jwe" | clevis decrypt
ctl device requests list demo
```

To try denial, use the new ID with `ctl device requests deny demo REQUEST_ID`.
Check `ctl device denials list demo` after restarting the service.
[Reversal and clear](specifications/administration.md#local-recovery-decisions)
are distinct operations.

## Evaluate a non-production volume

Use the released standalone image and a separate, persistent server that
can start without unlocking the client. Never depend on TangGuard as the
only unlock method. See [what the boot trials covered](research/TG-018.md).
For Fedora 45 use the [client walkthrough](clients/fedora.md) and
[boot troubleshooting](clients/troubleshooting.md). Choose the Alpha 2
registration commands when using the image above.

1. **Prove manual recovery first.** From a recovery console, unlock the
   intended LUKS2 volume with its passphrase independently of any network
   or automatic unlock. Verify current data backups, keep a protected
   LUKS header backup and identify a free keyslot with `cryptsetup luksDump`.
   Preserve the passphrase slot. Rehearse on a disposable volume first.
2. **Prepare the server.** Use a dedicated account. Start with a fresh
   installation, not the broad `demo` registration. Before starting it,
   replace the loopback port mapping and `TANGGUARD_PUBLIC_URL` in `instance.env`
   with a restricted listener mapping and a stable URL reachable at client
   boot. Restrict ingress to the intended network. Verify [source addresses
   and proxy trust](deployment/podman-networking.md). On untrusted networks
   use a protected tunnel or trusted HTTPS proxy with early-boot trust
   configured. The thumbprint authenticates the advertisement, not HTTP.
3. **Register the client.** On the server, using the `ctl` function above,
   replace the example address with the verified client source. Use the
   actual client volume path and an unused slot in the second command.
   This only prints a command; it does not access the client disk.

   ```sh
   ctl device create laptop --policy manual --allow-source 192.0.2.15/32
   ctl device binding laptop --luks-device /dev/example --luks-slot 1
   ```

   Back up the [server installation](#update-and-back-up) after registration
   and restart it. Transfer the generated command securely. Verify its URL
   and signing thumbprint against the server over an independent channel.
   Repeat the synthetic encrypt/decrypt test from the client with this
   registration and confirm the observed source before binding.
4. **Bind on the client.** With Clevis LUKS support installed, check the
   device and slot again, run the generated `clevis luks bind` command
   interactively and enter the existing passphrase when prompted. Verify
   the new slot with `clevis luks list -d /dev/example`, substituting the
   same path. For encrypted root, install the distribution's early-boot
   Clevis integration, configure networking and rebuild the initramfs.
   Binding alone does not do this.
5. **Verify both paths.** With console access, attempt a fresh unlock.
   On the server use `ctl device requests list laptop`, confirm the expected
   source and approve the current ID with `ctl device requests approve laptop REQUEST_ID`.
   Confirm the client actually unlocks on retry. Then test a separate
   unlock with TangGuard unreachable and enter the passphrase manually.
   If either path fails, stop and resolve it before relying on the setup.
   Keep the manual slot and refresh the protected header backup.

## Update and back up

Stop the selected service with `systemctl --user stop tangguard`,
`systemctl stop tangguard` or `docker compose down`. Back up the entire
installation directory privately with ownership and modes preserved,
including the unit or Compose file, config, pin, database and all keys.
Keep an independent record of the expected UUID and image digest. Follow
the [restore and fencing rules](deployment/backup-and-restore.md); never
start two copies. Do not initialize over missing or damaged state.

**Upgrading from Alpha 2 to schema 11:** After backing up, remove
`max_recoveries` from YAML before starting the new image. Startup sets all
existing registrations to one volume. Review `ctl device list` and use
`ctl device set laptop --volumes 2` for a two-volume client. No rebinding
is required. New registrations require `--volumes` even when disabled;
the examples above target the published Alpha 2 image. To roll back, stop
the new service and restore the coordinated pre-upgrade backup and old image
following the fencing rules above.

For a later test release, verify and pull its exact image, change `Image=`
or `image:`, then reload systemd and start the unit or run `docker compose
up -d`. Check `ctl status`, `ctl version` and the same ciphertext after
approval. Image rollback cannot undo a storage migration. The `alpha` tag
moves; these examples deliberately pin a version. Automatic updates and
rollback still require qualification.
