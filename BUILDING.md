# Building TangGuard from the application source archive

The application archive includes the Git export, its commit ID in `REVISION`
and the original Go dependency archives in `modules/`. It builds the Linux
daemon, CLI and C launcher. It does not include the compiler or Debian
packages. For a Git checkout instead, see [development](docs/development.md).

## Prerequisites

Use Linux AMD64 or ARM64, Go **1.27.5** (see `go.mod`), GNU Make, GCC,
binutils, libc development headers and system SQLite headers and library.
On Debian 13 the native packages are `build-essential`, `binutils` and
`libsqlite3-dev`. Install prerequisites before going offline.

The [official Go downloads](https://go.dev/dl/) list these SHA-256 values:

```text
174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91  go1.27.5.linux-amd64.tar.gz
6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb  go1.27.5.linux-arm64.tar.gz
72b8bac669666b1a72706f0703babf8936f316183afd4cdc479adb2a59b34779  go1.27.5.src.tar.gz
```

## Offline build

Verify the archive against the trusted release checksum before extracting
it in an empty directory. From the extracted `tangguard/` directory:

```sh
export GOTOOLCHAIN=local GOWORK=off
export TANGGUARD_MODULE_PROXY="file://$PWD/modules"
export GOPROXY="$TANGGUARD_MODULE_PROXY"
go mod download
go mod verify
if test -f VERSION; then
    export TG_VERSION="$(cat VERSION)" TG_REVISION="$(cat REVISION)"
fi
make build
sha256sum bin/tangguard bin/tangguardctl bin/tangguard-worker
```

The [Makefile](Makefile) enables CGO, `-trimpath`, `libsqlite3` and
`sqlite_omit_load_extension`, sets the C hardening flags, checks dynamic
linkage and copies required notices into `bin/`. Keep these notices with
the executables. Exact binary comparisons require the same build environment,
including native compiler and libraries. See [release verification](docs/release.md)
for the reference procedure and separate Debian source collection.
