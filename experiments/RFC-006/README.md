# RFC-006: encrypted boot lab

Use Linux/amd64, rootless Podman and Go (tested with 1.26). Allow several GiB for images. From this directory, build the runner and any guests you want. Package downloads need network access; the subsequent tests run with Podman networking disabled.

```sh
sh build.sh runner rocky9 rocky10 fedora45 debian13
sh run.sh rocky10 http-early:403:60
```

No separate hypervisor setup, KVM, host block device, privileged container or existing Tang server is required. **Never invoke `prepare` on the host.** It runs as guest PID 1 and formats the fixture only after checking its command line, virtual disk serial and size. The weak test passphrase and fast PBKDF are deliberately unsuitable for any real data.

## What runs

1. `guest.sh` builds a generic Dracut image from the selected distribution's installed kernel, systemd, NetworkManager, cryptsetup and Clevis packages. It removes CA bundles. Record the printed versions: repository updates can change them.
2. `run.py` starts an isolated Go gate, backed by fresh keys and one upstream Tang 15 process per forwarded request. A second listener terminates TLS and proxies to the first. The runner creates a 96 MiB raw file in temporary memory, presented to QEMU as the only virtio disk. QEMU uses TCG, two virtual CPUs, 1536 MiB RAM, serial console and user networking local to the runner.
3. A provisioning boot checks wrong and correct thumbprints, individual decrypt commands, a real LUKS2 binding and an ext4 root. The controller supplies the signing thumbprint directly from the generated JWK, independently of HTTP. A test-only init binary checks a file on the mounted root and powers down.
4. Each measurement boots a snapshot using Dracut's `/init` **without** the provisioning script, key or binding configuration. A successful automatic run requires the root marker and exactly one successful recovery forward. The same binding is reused across consecutive cases with the same origin. QEMU header capture checks the guest source and lab port before user-mode NAT. Only share aggregate results; discard console traces.

## Scenarios

For two independent LUKS2 slots, `sh run.sh rocky10 --dual` selects the [RFC-012 controller and cases](../RFC-012/README.md). The single-binding profiles below remain the default.

```sh
for os in rocky9 rocky10 fedora45 debian13; do
    sh run.sh "$os" http-early:403:5 http:503:5 http:drop:5 ipv6:403:5
done
sh run.sh rocky10 tls:403:0 tls-missing:403:0 tls-stale:403:0 tls-early:403:0 tls-late:403:0
sh run.sh rocky10 http:manual:0 http:hold:5 http:deny:130
```

Each argument is `profile:response:seconds`. Default: `http:403:5`. Profiles `http` and `tls` use IPv4. `ipv6` uses HTTP with a bracketed literal. `-early` and `-late` on IPv4 profiles set the recovery RTC to 2021 or 2037. TLS uses a directly trusted temporary self-signed certificate with IP SAN. `tls-missing` omits it, `tls-stale` installs an unrelated one. Negative TLS cases require handshake failures, no recovery POST and no mounted root during 35 seconds.

Responses `401`, `403`, `404`, `429`, `500`, `503` and `drop` (close without response) apply until the given delay from the first POST. `hold` waits before forwarding the first request. The gate then permits one forward within 30 seconds. `manual:0` sends the fixture passphrase on the serial console after the first denial. `deny` returns 403 throughout and uses seconds as the total VM observation window. A harness cutoff does not prove that the client stopped retrying.

`ipv6` adds a lab-only systemd `ExecStartPre` that waits up to about 20 seconds for non-tentative `fec0::15/64` before starting the Clevis agent. `ipv6-native` omits this check and can reproduce early source selection failures. The harness requires **all** observed lab connections to use the configured address, even when a later attempt mounts the root. The static address and QEMU network are specific to this experiment.

Compare `attempts`, last request time and gap statistics in seconds (nearest-rank p95). Successful positive runs print `root mounted True`; expected failures print `False`. Check the exit status. `VERBOSE=1` includes guest diagnostics. See the [research report](../../docs/research/RFC-006.md) for measured coverage.
