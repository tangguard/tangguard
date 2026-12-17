FROM public.ecr.aws/docker/library/golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build
ENV GOTOOLCHAIN=local GOWORK=off
WORKDIR /workspace
RUN test "$(go env GOVERSION)" = go1.27.5 && gcc --version && make --version
RUN set -eu; \
    case "$(dpkg --print-architecture)" in \
      amd64) other=arm64; triplet=aarch64-linux-gnu ;; \
      arm64) other=amd64; triplet=x86-64-linux-gnu ;; \
      *) exit 1 ;; \
    esac; \
    dpkg --add-architecture "$other"; \
    sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources; \
    apt-get update -o APT::Update::Error-Mode=any; \
    apt-get install -y --no-install-recommends libsqlite3-dev "libsqlite3-dev:$other" \
      "gcc-$triplet" "libc6-dev-$other-cross"; \
    dpkg-query -W libsqlite3-0 libsqlite3-dev; \
    rm -rf /var/lib/apt/lists/*
ENV CGO_ENABLED=1 GOFLAGS=-tags=libsqlite3,sqlite_omit_load_extension

FROM build AS dev
RUN apt-get update -o APT::Update::Error-Mode=any \
 && apt-get install -y --no-install-recommends jose libjose0 \
 && dpkg-query -W jose libjose0 && rm -rf /var/lib/apt/lists/*
RUN GOBIN=/usr/local/bin go install honnef.co/go/tools/cmd/staticcheck@v0.8.2 \
 && GOBIN=/usr/local/bin go install golang.org/x/vuln/cmd/govulncheck@v1.11.0 \
 && GOBIN=/usr/local/bin go install github.com/zricethezav/gitleaks/v8@v8.30.1 \
 && go clean -cache -modcache
COPY go.mod go.sum /opt/inputs/
RUN cd /opt/inputs && go mod download && go mod verify \
 && cp -R "$(go env GOMODCACHE)/cache/download" /opt/modules \
 && go clean -modcache
ENV TANGGUARD_MODULE_PROXY=file:///opt/modules
RUN useradd --create-home --uid 1000 developer
USER developer
ENV GOPATH=/home/developer/go
