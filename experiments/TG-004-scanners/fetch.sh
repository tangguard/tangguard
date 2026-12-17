#!/bin/bash
# Frozen research inputs, never a current security clearance.
set -euo pipefail
umask 077
mkdir -m 700 -- "${1:?new private directory outside the checkout}"
cd "$1"

verify() { printf '%s  %s\n' "$1" "$2" | sha256sum --check --status; }
tool() {
    local repo=$1 version=$2 arch=$3 workflow=$4 pin=$5
    local name=${repo#*/} url="https://github.com/$repo/releases/download/v$version"
    local archive="${name}_${version}_${arch}.tar.gz" sums="${name}_${version}_checksums.txt"
    for file in "$sums" "$sums.sigstore.json" "$archive"; do
        curl --proto '=https' -fsSL --retry 2 -o "$file" "$url/$file"
    done
    cosign verify-blob --bundle "$sums.sigstore.json" \
        --certificate-identity "https://github.com/$repo/.github/workflows/$workflow" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com "$sums"
    grep -Fx "$pin  $archive" "$sums"
    verify "$pin" "$archive"
    tar -xOzf "$archive" "$name" > "./$name"
    chmod 500 "$name"
}
tool aquasecurity/trivy 0.77.0 Linux-64bit reusable-release.yaml@refs/tags/v0.77.0 \
    c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
tool anchore/syft 1.58.0 linux_amd64 release.yaml@refs/heads/main \
    8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8
tool anchore/grype 0.124.0 linux_amd64 release.yaml@refs/heads/main \
    eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe

manifest=862065ea682eb609960e8c4273d30a42c9ecceb898837c3708daff8b036cdada
layer=7692491aec87cf5df2b8e48a9b62384aad5b53bcb76f02d963f511802bb15925
skopeo copy "docker://ghcr.io/aquasecurity/trivy-db@sha256:$manifest" dir:dboci
verify "$manifest" dboci/manifest.json
verify "$layer" "dboci/$layer"
mkdir -p trivy-cache/db
tar -xzf "dboci/$layer" -C trivy-cache/db trivy.db metadata.json
curl --proto '=https' -fsSL --retry 2 -o grype-db.tar.zst \
    https://grype.anchore.io/databases/v6/vulnerability-db_v6.1.11_2026-12-16T00:24:39Z_1797488389.tar.zst
verify e0a6632b4e0b4470306ecfd0565ff3b989979a902c1b3ec502fee3bbfe797fa7 grype-db.tar.zst
