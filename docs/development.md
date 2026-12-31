# Building TangGuard

The server and CLI target Linux. Build targets are `linux/amd64` and `linux/arm64`; successful cross-compilation is not recovery certification. The [daemon](specifications/administration.md) requires initialized storage, an independent identity pin and a private runtime directory. It binds `recovery.listen` (starter configuration `:9090` on all interfaces). Use `127.0.0.1:9090` for IPv4 loopback-only development.

## Reference environment

The daemon and provisioning tests require Debian `jose` and `libjose0` with `/usr/bin/jose` (included in the development image). See [dependency admission](dependencies.md#tg-003d-jose--approved).

`build` and `cross` also build the [C worker launcher](decisions/0038-worker-confinement.md). Native builds need GCC, glibc and Linux headers defining Landlock ABI 6. To test actual enforcement on AMD64, build the [RFC-001 fixture image](../experiments/RFC-001/README.md) and run from the repository root:

```sh
podman build -t localhost/tg-rfc001 experiments/RFC-001
CONTAINER_ENGINE=podman ./scripts/test-worker
```

The first container substitutes a negative probe for `tangd` after confinement. The second uses real Tang and Clevis with the generated `binding.argv` configuration and disposable keys on loopback. Neither invokes a LUKS operation. The host must enforce Landlock ABI 6 or later and permit seccomp installation. A passing `check` or `cross` alone does not demonstrate confinement.

Use Git, a POSIX shell and Docker or rootless Podman with Linux containers. Run from a trusted checkout. `./scripts/dev` uses `docker` if present on `PATH`, otherwise `podman`. Set `CONTAINER_ENGINE=podman` or `CONTAINER_ENGINE=docker` to select the CLI explicitly. `podman-docker` automatically gets Podman's `--userns=keep-id` for writable mounts.

The first run builds the pinned `dev` stage locally with network access. The `dev` stage verifies the pinned modules and provides a file-based proxy for offline Make runs. The `build` stage provides the compiler without the additional check tools. Neither is a production image.

The [build context](../.dockerignore) includes Go sources recursively under
`cmd/` and `internal/`. New packages need no rule changes. Use ordinary
dot-free package directory names and put fixtures under `testdata/`. Keep
runtime packaging in `containers/`; explicitly allow new non-Go inputs.
Ignore patterns cannot distinguish extensionless files from package directories,
so `scripts/dev` rejects ambiguous files and symlinks before building.
Full CI compares both engines against the same disposable file list. To
reproduce, run `bash scripts/check-build-context docker` or substitute `podman`.

```sh
./scripts/dev image
./scripts/dev build
./bin/tangguard --help
./bin/tangguard --version
./bin/tangguardctl --help
./bin/tangguardctl version --json
./bin/tangguardctl config validate --file examples/config/fleet.yaml --json
./scripts/dev check
./scripts/dev session-check
./scripts/dev cross
./scripts/dev vulncheck
```

`check` runs module checks, formatting verification, vet, Staticcheck, tests, race detection, a build and a redacted working-tree secret scan. `cross` builds both target directories under `bin/`, includes notices and prints embedded build metadata. `vulncheck` separately accesses the public Go vulnerability database. The wrapper disables networking on all other runs, including `shell`. `fmt` rewrites Go sources. `clean` removes only `bin/`. `rebuild` bypasses the image build cache.

The wrapper mounts the checkout writable and caches under `${XDG_CACHE_HOME:-$HOME/.cache}/tangguard/` keyed by the Containerfile, `go.mod` and `go.sum`. Podman uses keep-id, Docker uses the caller UID/GID. Shared SELinux labels apply to these two paths. Do not mount credentials or a container engine socket. The optional [Dev Container](../.devcontainer/devcontainer.json) uses the same image and `/workspace`; use the wrapper for CI network isolation. On non-Linux hosts run the binaries from `./scripts/dev shell`.

`session-check` compiles the backend test binary before running it in
a separate networkless container. It requests one CPU, 256 MiB and no
swap. Hosted CI requires those cgroup v2 limits. A local run without
delegated controllers checks functionality only. See the [capacity
fixture](testing.md#managed-backend-pki-acceptance-m4).

## Runtime inventory

After `./scripts/dev runtime` or `./scripts/dev runtime-check`, use
`./scripts/dev runtime-inventory` with the same local engine. Requires Python
3.11+ and distribution-provided Skopeo. This exports the existing
`localhost/tangguard:dev` without rebuilding, executing or publishing it.
For opt-in [experimental SPDX generation](release.md#experimental-runtime-spdx)
use `./scripts/dev runtime-sbom` with a locally verified scanner archive.
`./scripts/dev runtime-scan` also downloads the [experimental vulnerability
feed](release.md#experimental-vulnerability-scan) and compares offline scans.
See [release inventories](release.md) for output paths and scope. Run fixture
tests with `python3 -IB -m unittest discover -s scripts/release/tests`.
Run `./scripts/dev runtime-notices` after inventory generation to create
`dist/linux-<arch>/notices.tar.gz` offline. This step only needs Python
and the native platform export. Rebuild older images to include Go's
`PATENTS` grant before generating a new inventory.
For manual release qualification, `./scripts/dev runtime-sources` uses
network access to [collect exact Debian source packages](release.md#debian-source-collection)
for the same export. Full CI runs the small offline tests; select
`collect_sources` on a manual workflow run to exercise the download and
the [offline application rebuild](release.md#application-sources).

## Runtime image

`./scripts/dev runtime` builds `localhost/tangguard:dev` for the native architecture.
The final `runtime` target uses Debian 13 slim and copies the three executables
and notices from `production-build`, independently of `dev`. The source context
omits Git metadata, so local runtime versions report an unknown revision.
No image is pushed. The [HTTP listener](specifications/devices.md#recovery-http-ingress)
serves advertisements, unattended recovery and CLI-approved recovery. Use disposable fixtures only in development. Operators evaluating a released image should follow the [matching alpha guide](alpha.md).

The build embeds `localhost/tangguard:dev` in the first-run `init` example.
For another registry or release channel, pass `--build-arg IMAGE_REF=ghcr.io/tangguard/tangguard:1`
to the image build. This changes the packaged text only; tagging or renaming
an existing image does not rewrite it.

`./scripts/dev runtime-check` builds the runtime and a separate [Clevis
client](../scripts/clevis/Containerfile) with rootless Podman or Docker Engine
(volume subpath support required). Full CI runs this check. Use Bash, Python 3
and a host permitting the [worker sandbox](decisions/0038-worker-confinement.md).
Only the builds need network access. The test checks first-run guidance,
package versions, linkage, identity refusal, provisioning and clean shutdown.

The [fixture](../scripts/clevis-interop.py) uses two new registrations in
temporary storage. Unmodified Clevis encrypts and recovers random secrets over HTTP using
each CLI binding's URL and signing thumbprint. The client shares the server's
isolated loopback and uses real curl. Check the URL and exchange key ID in
each JWE and reject the other registration's signing thumbprint. Compare
the recovered plaintext byte for byte. No LUKS operations,
worker ports or client access to the installation are needed.

Require 404 for both cross-device advertisements and recoveries, 400 for
invalid recovery objects, then successful recovery. Replace the server
container and recover both original ciphertexts. With the daemon stopped,
remove one exchange key and later replace it with invalid bytes. After each
restart the daemon must refuse that binding while the other device still
recovers. Restore the original key and recover both original ciphertexts.
The missing key must also prevent launcher execution of Tang.
Check both advertisement routes, live disable/re-enable and source edits,
including rejection of forged forwarding metadata. In proxy mode simulate
a trusted loopback proxy forwarding an IPv6 source. Unhealthy registrations
must return 503 while healthy peers can still encrypt. Malformed paths and
the administrative status route must return 404.

The server requests one CPU and 256 MiB. Check the cgroup message: local
engines without effective limits provide functional evidence only. Hosted
Docker CI requires the cgroup v2 limits. Send 100 parallel curl POSTs against
one registration, accept only success or temporary overload, then require
another real Clevis recovery. This exercises the per-device cap;
the [release qualification](https://github.com/tangguard/tangguard/issues/74)
also requires bursts on the complete recovery path and native platform tests.

For fleet qualification run `TANGGUARD_FLEET_BURST=1 ./scripts/dev runtime-check`
or manually dispatch **Go verification** on GitHub (leave `collect_sources`
off for this test). Ordinary PR runs keep the shorter runtime check.
The fleet fixture provisions 98 more registrations and sets a 32 KiB
history budget to force eviction. Each of three waves submits one parallel
HTTP recovery probe per device using a public P-521 point, alongside a
history read. Retry only 503 responses, at most 20 batches per wave.
Check for one success event per device in each wave, independently sum
the compact event bytes, then require a real Clevis decryption. Compare
the retained page across container replacement and check storage integrity.

Record first-attempt successes, temporary refusals, slowest curl transfer
per batch and, where available with the memory limit enforced, the server
cgroup peak. These are HTTP worker responses, not 100 simultaneous
initramfs boots. See [TG-019 results](testing.md#tg-019-server-qualification).

With no arguments the entrypoint executes `tangguard` as PID 1. Arguments
go directly to `tangguardctl`, for example `podman run --rm localhost/tangguard:dev version`.
Use `podman exec NAME tangguardctl status` for a running instance. No entrypoint
override is needed for normal startup. To initialize a **new** installation:

```sh
mkdir -m 700 "$HOME/tangguard" && cd "$HOME/tangguard" &&
podman run --rm --network=none --userns=keep-id:uid=10001,gid=10001 \
  -v "$PWD:/install:Z" -w /install localhost/tangguard:dev init --host-directory "$PWD"
```

Append `--public-url http://tang.example.com:9090` to `init` to customize the
advertised origin, or edit `TANGGUARD_PUBLIC_URL` in `instance.env` later.
Port publishing and trusted proxies are separate. See [advertised recovery address](specifications/configuration.md#advertised-recovery-address).
Save the printed instance ID separately. Review `config.yaml` and the generated
`README.md`. The Quadlets and Compose file use `instance.env`. Choose only one
deployment. To manage these files yourself, use `init --no-deployment` instead
and supply the saved `TANGGUARD_INSTANCE_ID` separately.
From the installation directory, a foreground, networkless local check is:

```sh
podman run --rm --name tangguard --network=none --read-only --read-only-tmpfs=false \
  --userns=keep-id:uid=10001,gid=10001 --cap-drop=ALL --security-opt=no-new-privileges \
  --tmpfs /run:rw,noexec,nosuid,nodev,size=1m,tmpcopyup \
  -v "$PWD/config.yaml:/etc/tangguard/config.yaml:ro,Z" \
  -v "$PWD/data:/var/lib/tangguard:rw,Z" \
  --env-file instance.env localhost/tangguard:dev
```

For Docker, use a dedicated directory writable by the mapped UID/GID
`10001:10001` and bind it at `/install` with `-w /install` for `init`.
For example, with rootful Docker without user namespace remapping:

```sh
docker run --rm --network=none -v "$PWD:/install:Z" -w /install \
  localhost/tangguard:dev init --host-directory "$PWD" &&
chown -h root:root . instance.env compose.yaml README.md quadlet quadlet/* quadlet/*/tangguard.container
```

For startup use the same split configuration and data mounts as above,
omit Podman's `--userns` and `--read-only-tmpfs` flags, and replace the `/run`
mount with `--tmpfs /run/tangguard:rw,noexec,nosuid,nodev,size=1m,mode=0700,uid=10001,gid=10001`.
See [ownership observations](research/TG-004-slim.md) and
[bootstrap diagnostics](specifications/administration.md).

## Native Linux and CI

The [SQLite build](dependencies.md#tg-003a-system-sqlite--approved) requires CGO, binutils (`readelf`), `libsqlite3-dev` and a compatible `libsqlite3.so.0` at execution. Make and the development image select `libsqlite3,sqlite_omit_load_extension`; for direct Go commands set `CGO_ENABLED=1` and `GOFLAGS=-tags=libsqlite3,sqlite_omit_load_extension`. Missing tags or disabled CGO must fail compilation. `build` checks ELF imports and runs both version commands. `cross` checks imports without executing foreign code. The reference image includes Debian multiarch SQLite development packages, GCC and libc headers for both targets; native cross builds need `x86_64-linux-gnu-gcc` and `aarch64-linux-gnu-gcc` with the corresponding libraries. Use `./scripts/dev rebuild` to refresh cached Debian packages.

Use the exact Go version in [go.mod](../go.mod), Git, Make, GCC, libc headers and the [pinned tools](dependencies.md#tg-001-build-and-verification-inputs) on PATH. Populate the native module cache with `GOTOOLCHAIN=local GOWORK=off go mod download` after reviewing the lock. Use `make build`, `make check`, `make cross` and `make vulncheck`. Native Make disables automatic toolchain and network module downloads, not host networking. Do not use a parent Go workspace. Nested research modules are not production inputs; use their own reproduction instructions.

GitHub-hosted Linux CI runs the same container commands on PRs and main pushes unless [selective verification](github-governance.md#selective-verification-gov-003) covers every changed path. Weekly and manual runs always use the full suite. Dependabot proposes updates; review compiler, tool and image changes explicitly. Follow **one stable Go release family**. Review new families for compatibility before switching; expedite security fixes and assess rebuilding shipped binaries even when application code is unchanged. Change `go.mod`, image tag, multi-platform digest and register together. Verify both builds and native tests; never silently fetch another compiler.

## TG-003A verification (2026-12-16)

With Go 1.27.5 and Debian `libsqlite3-0` and `libsqlite3-dev` `3.46.1-7+deb13u2`, the AMD64 reference build passed the disposable database profile and SQL extension denial tests. Both binaries imported `sqlite3_libversion` from system SQLite builds for AMD64 and ARM64. Removing CGO or either required tag independently prevented compilation.

The [RFC-004](research/RFC-004.md) Go restart, process crash and restore tests also passed on AMD64 with `go test -race -tags libsqlite3,sqlite_omit_load_extension ./...` from `experiments/RFC-004`. This rerun did not exercise the VM or production storage. ARM64 execution, full-volume and abrupt restart tests, migration and coordinated restore remain acceptance work.

## Compatibility

Exit codes: 0 success, 1 operational failure, 2 usage error. Results use stdout, diagnostics stderr. Local version JSON v1 has `schema_version`, `version`, `revision` (Git HEAD or null without VCS metadata), `go_version`, `sqlite_version` (loaded engine), `os` and `arch`. HEAD does not attest a clean tree. `dev` is not a release. Full runtime component inventory belongs to later packaging work.

Use SemVer for releases, independent of protocol, configuration, backup, database and CLI schemas. Document breaking pre-1.0 API changes. Preserve existing keys and Clevis recovery through supported migration procedures even before 1.0. Validate storage versions before serving, require a recovery point before incompatible migrations and document rollback limits. Rolling back an image does not roll back persistent state.
