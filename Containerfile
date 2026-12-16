FROM docker.io/library/golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build
ENV GOTOOLCHAIN=local GOWORK=off
WORKDIR /workspace
RUN test "$(go env GOVERSION)" = go1.27.5 && gcc --version && make --version

FROM build AS dev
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
