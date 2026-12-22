FROM public.ecr.aws/docker/library/golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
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
# Cache .info files for metadata-only modules checked by the offline allowlist.
RUN cd /opt/inputs && go mod download && go mod verify && go list -m all \
 && cp -R "$(go env GOMODCACHE)/cache/download" /opt/modules \
 && go clean -modcache
ENV TANGGUARD_MODULE_PROXY=file:///opt/modules
RUN useradd --create-home --uid 1000 developer
USER developer
ENV GOPATH=/home/developer/go

FROM build AS production-build
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY Makefile LICENSE ./
COPY cmd/ cmd/
COPY internal/ internal/
COPY scripts/check-linkage scripts/
COPY launcher/worker.c launcher/
COPY third_party/go-yaml/LICENSE-MIT third_party/go-yaml/
ARG TG_VERSION
ARG TG_REVISION
RUN make build && mkdir /notices && mv bin/LICENSE* bin/PATENTS-Go bin/go-yaml /notices/

FROM docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS runtime
RUN set -eu; \
    case "$(dpkg --print-architecture)" in \
      amd64) tang=15-2 ;; arm64) tang=15-2+b2 ;; *) exit 1 ;; \
    esac; \
    export LC_ALL=C; \
    dpkg-query -W -f='${Package}\n' > /tmp/expected; \
    printf '%s\n' adduser jose libhttp-parser2.9 libjansson4 libjose0 tang-common >> /tmp/expected; \
    sort -o /tmp/expected /tmp/expected; \
    apt-get update -o APT::Update::Error-Mode=any; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      "tang-common=$tang" libhttp-parser2.9=2.9.4-6+b2 adduser=3.152 \
      jose=14-2 libjose0=14-2 libjansson4=2.14-2+b3 libsqlite3-0=3.46.1-7+deb13u2 \
      libc6=2.41-12+deb13u6 libc-bin=2.41-12+deb13u6 libzstd1=1.5.7+dfsg-1+deb13u1 \
      libssl3t64=3.5.10-1~deb13u1 openssl-provider-legacy=3.5.10-1~deb13u1 \
      passwd=1:4.17.5-0+deb13u1 login.defs=1:4.17.5-0+deb13u1; \
    dpkg-query -W -f='${Package}\n' > /tmp/actual; \
    sort -o /tmp/actual /tmp/actual; \
    diff -u /tmp/expected /tmp/actual; \
    rm -rf /var/lib/apt/lists/* /tmp/expected /tmp/actual; \
    install -d /etc/tangguard; \
    install -d -m 0700 -o 10001 -g 10001 /run/tangguard /var/lib/tangguard
COPY --from=production-build /workspace/bin/tangguard /workspace/bin/tangguardctl /usr/local/bin/
COPY --from=production-build /workspace/bin/tangguard-worker /usr/libexec/
COPY --from=production-build /notices/ /usr/share/doc/tangguard/
COPY --chmod=0755 containers/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY --chmod=0644 containers/getting-started.txt /usr/share/tangguard/getting-started.txt
ARG IMAGE_REF=localhost/tangguard:dev
ARG TG_VERSION=dev
ARG TG_REVISION=unknown
LABEL org.opencontainers.image.source="https://github.com/tangguard/tangguard" \
      org.opencontainers.image.version="${TG_VERSION}" \
      org.opencontainers.image.revision="${TG_REVISION}"
# Keep the printed reference a single shell-safe argument, never an option.
RUN case "$IMAGE_REF" in \
      ''|[!a-z0-9]*|*[!a-zA-Z0-9._:/@-]*) echo "Invalid IMAGE_REF" >&2; exit 1 ;; \
    esac && \
    sed -i "s|@IMAGE_REF@|$IMAGE_REF|g" /usr/share/tangguard/getting-started.txt
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD []
