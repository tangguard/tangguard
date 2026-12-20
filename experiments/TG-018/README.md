# Standalone recovery lab

Run on Linux AMD64 with Go, Python 3 and rootless Podman. Follow
[RFC-006](../RFC-006/README.md) to build the runner and guest images.
Use two locally verified TangGuard images with compatible storage.
Record their immutable digests before testing. From the repository root:

```sh
for guest in rocky9 rocky10 fedora45 debian13; do
    python3 experiments/TG-018/lab.py "$guest" "$candidate" "$previous" || exit 1
done
```

Only run the wrapper. Never run `prepare` on the host. The server and
runner share an isolated network namespace with no published ports.
The guest sees `10.0.2.2`; QEMU translates connections to loopback.
This tests neither source preservation nor a deployed proxy.
The only guest disk is a new 96 MiB file in runner tmpfs. The guest
checks the serial, size and provisioning flag before formatting. The
test passphrase and fast PBKDF are for this fixture only.

Provisioning rejects a wrong thumbprint, checks a real exchange and binds
one LUKS2 slot. It skips RFC-006's scripted fault sequence because the
real server replaces the simulated gate. Each subsequent boot starts
from the same disk snapshot without provisioning files. Require guest
traffic to the lab port and the marker from PID 1 on the mounted root.

1. Boot unattended, then switch to mandatory approval. Wait for a pending
   request, approve it and require consumption. On the next boot deny the
   new request and supply the passphrase via serial three seconds later.
2. Stop the server. Boot once with no listener and once with a listener
   that accepts TCP but never replies. Supply the passphrase at 45 seconds
   in each case. This timing is a test input, not a measured timeout.
3. Restart, clear the denial, return to unattended policy and stop cleanly.
   Copy the stopped installation, fence the original and restore to a fresh
   directory with the original identity pin. Boot with the candidate,
   previous image and candidate again. Do not use this test to infer that
   a database migration can be reversed.

For the separate sustained check, prepare the local Clevis fixture as
for `./scripts/dev runtime-check`. For a stamped candidate supply its
actual version and full revision:

```sh
TG_VERSION="$version" TG_REVISION="$revision" \
TANGGUARD_FLEET_BURST=1 TANGGUARD_SUSTAINED=1 \
    bash scripts/check-runtime podman podman "$candidate"
```

Each phase runs successive batches of 100 parallel HTTP probes for at
least a minute. Check for only 200 or 503, forward progress, a real
Clevis decrypt after each phase and eventual completion for all 100
registrations in the final retry test. Batches include client startup
and drain time. Confirm effective cgroup limits separately before using
results as capacity evidence.
