# Building TangGuard

The server and CLI target Linux. Build targets are `linux/amd64` and `linux/arm64`; successful cross-compilation is not recovery certification. No daemon is available yet. Running `tangguard` without arguments emits a JSON error on stderr and exits 1 without opening a listener or creating state.

## Reference environment

Use Git, a POSIX shell and Docker or rootless Podman with Linux containers. Run from a trusted checkout. `./scripts/dev` uses `docker` if present on `PATH`, otherwise `podman`. Set `CONTAINER_ENGINE=podman` or `CONTAINER_ENGINE=docker` to select the CLI explicitly. `podman-docker` automatically gets Podman's `--userns=keep-id` for writable mounts.

The first run builds the pinned `dev` stage locally with network access. The root `.dockerignore` limits build inputs to the Containerfile and Go module manifests. The `dev` stage verifies the pinned modules and provides a file-based proxy for offline Make runs. The `build` stage provides the compiler without the additional check tools. Neither is a production image.

```sh
./scripts/dev image
./scripts/dev build
./bin/tangguard --help
./bin/tangguard --version
./bin/tangguardctl --help
./bin/tangguardctl version --json
./bin/tangguardctl config validate --file examples/config/fleet.yaml --json
./scripts/dev check
./scripts/dev cross
./scripts/dev vulncheck
```

`check` runs module checks, formatting verification, vet, Staticcheck, tests, race detection, a build and a redacted working-tree secret scan. `cross` builds both target directories under `bin/`, includes notices and prints embedded build metadata. `vulncheck` separately accesses the public Go vulnerability database. The wrapper disables networking on all other runs, including `shell`. `fmt` rewrites Go sources. `clean` removes only `bin/`. `rebuild` bypasses the image build cache.

The wrapper mounts the checkout writable and caches under `${XDG_CACHE_HOME:-$HOME/.cache}/tangguard/` keyed by the Containerfile, `go.mod` and `go.sum`. Podman uses keep-id, Docker uses the caller UID/GID. Shared SELinux labels apply to these two paths. Do not mount credentials or a container engine socket. The optional [Dev Container](../.devcontainer/devcontainer.json) uses the same image and `/workspace`; use the wrapper for CI network isolation. On non-Linux hosts run the binaries from `./scripts/dev shell`.

## Native Linux and CI

Use the exact Go version in [go.mod](../go.mod), Git, Make, GCC, libc headers and the [pinned tools](dependencies.md#tg-001-build-and-verification-inputs) on PATH. Populate the native module cache with `GOTOOLCHAIN=local GOWORK=off go mod download` after reviewing the lock. Use `make build`, `make check`, `make cross` and `make vulncheck`. Native Make disables automatic toolchain and network module downloads, not host networking. Do not use a parent Go workspace. Nested research modules are not production inputs; use their own reproduction instructions.

GitHub-hosted Linux CI runs the same container commands on PRs, main pushes and weekly. Dependabot proposes updates; review compiler, tool and image changes explicitly. Follow **one stable Go release family**. Review new families for compatibility before switching; expedite security fixes and assess rebuilding shipped binaries even when application code is unchanged. Change `go.mod`, image tag, multi-platform digest and register together. Verify both builds and native tests; never silently fetch another compiler.

## Compatibility

Exit codes: 0 success, 1 operational failure, 2 usage error. Results use stdout, diagnostics stderr. Local version JSON v1 has `schema_version`, `version`, `revision` (Git HEAD or null without VCS metadata), `go_version`, `os` and `arch`. HEAD does not attest a clean tree. `dev` is not a release. Runtime component inventory belongs to later packaging work.

Use SemVer for releases, independent of protocol, configuration, backup, database and CLI schemas. Document breaking pre-1.0 API changes. Preserve existing keys and Clevis recovery through supported migration procedures even before 1.0. Validate storage versions before serving, require a recovery point before incompatible migrations and document rollback limits. Rolling back an image does not roll back persistent state.
