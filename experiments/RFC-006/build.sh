#!/bin/sh
set -eu
cd "$(dirname "$0")"
for os in "$@"; do
    case "$os" in
        runner) podman build -q -t localhost/rfc006-runner .; continue ;;
        rocky9) base=docker.io/rockylinux/rockylinux:9 ;;
        rocky10) base=docker.io/rockylinux/rockylinux:10 ;;
        fedora45) base=registry.fedoraproject.org/fedora:45 ;;
        debian13) podman build -q -f Containerfile.deb -t localhost/rfc006-debian13 .; continue ;;
        *) exit 2 ;;
    esac
    podman build -q -f Containerfile.rpm --build-arg BASE="$base" -t "localhost/rfc006-$os" .
done
