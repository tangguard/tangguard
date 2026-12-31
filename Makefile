export GOTOOLCHAIN := local
export GOWORK := off
export GOPROXY := $(or $(TANGGUARD_MODULE_PROXY),off)
export CGO_ENABLED := 1
export GOFLAGS := -mod=readonly -tags=libsqlite3,sqlite_omit_load_extension

.PHONY: build cross test test-race fmt fmt-check vet lint modules secrets vulncheck check clean toolchain

define notices
	cp LICENSE $(1)/LICENSE
	cp "$$(go env GOROOT)/LICENSE" $(1)/LICENSE-Go
	cp "$$(go env GOROOT)/PATENTS" $(1)/PATENTS-Go
	install -m 0644 "$$(go list -m -f '{{.Dir}}' github.com/coder/websocket)/LICENSE.txt" $(1)/LICENSE-websocket
	install -m 0644 "$$(go list -m -f '{{.Dir}}' github.com/spf13/cobra)/LICENSE.txt" $(1)/LICENSE-cobra
	install -m 0644 "$$(go list -m -f '{{.Dir}}' github.com/spf13/pflag)/LICENSE" $(1)/LICENSE-pflag
	sqlite_dir=$$(go list -m -f '{{.Dir}}' github.com/mattn/go-sqlite3) && \
		install -m 0644 "$$sqlite_dir/LICENSE" $(1)/LICENSE-go-sqlite3
	mkdir -p $(1)/go-yaml
	yaml_dir=$$(go list -m -f '{{.Dir}}' go.yaml.in/yaml/v4) && \
		install -m 0644 "$$yaml_dir/LICENSE" "$$yaml_dir/NOTICE" third_party/go-yaml/LICENSE-MIT $(1)/go-yaml/
endef

build cross test test-race fmt fmt-check vet lint modules vulncheck: toolchain

toolchain:
	test "$$(go env GOVERSION)" = "go$$(awk '/^go / {print $$2}' go.mod)"

WORKER_FLAGS := -std=c11 -O2 -Wall -Wextra -Werror -fstack-protector-strong \
	-D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now,-z,noexecstack

bin/tangguard-worker: launcher/worker.c Makefile
	mkdir -p bin
	$(CC) $(WORKER_FLAGS) -o $@ $<

.PHONY: worker-fixture session-check
session-check: toolchain
	go test -c -o bin/backend.test ./internal/backend

worker-fixture: toolchain bin/tangguard-worker
	$(CC) $(WORKER_FLAGS) -o bin/sandbox-probe launcher/test/probe.c
	go test -c -o bin/fixture.test ./cmd/tangguardctl
	go test -c -o bin/admission.test ./internal/storage

build: bin/tangguard-worker
	@set -eu; set --; \
	if [ -n "$${TG_VERSION:-}$${TG_REVISION:-}" ]; then \
		test "$${#TG_REVISION}" = 40 && test "$${#TG_VERSION}" -le 64 || exit 1; \
		case "$$TG_REVISION" in *[!0-9a-f]*) exit 1;; esac; \
		case "$$TG_VERSION" in ''|*[!0-9a-z.-]*) exit 1;; esac; \
		pkg=github.com/tangguard/tangguard/internal/version; \
		set -- -ldflags "-X $$pkg.release=$$TG_VERSION -X $$pkg.revision=$$TG_REVISION"; \
	fi; \
	go build -trimpath "$$@" -o bin/ ./cmd/...
	./scripts/check-linkage bin
	./bin/tangguardctl version --json
	./bin/tangguard --version
	$(call notices,bin)

cross:
	@set -e; for arch in amd64 arm64; do \
		dir=bin/linux-$$arch; \
		case $$arch in amd64) cc=x86_64-linux-gnu-gcc ;; arm64) cc=aarch64-linux-gnu-gcc ;; esac; \
		GOOS=linux GOARCH=$$arch CC=$$cc go build -trimpath -o "$$dir/" ./cmd/...; \
		"$$cc" $(WORKER_FLAGS) -o "$$dir/tangguard-worker" launcher/worker.c; \
		./scripts/check-linkage "$$dir"; \
		go version -m "$$dir/tangguard" "$$dir/tangguardctl"; \
	done
	$(call notices,bin/linux-amd64)
	$(call notices,bin/linux-arm64)

test:
	go test ./...

test-race:
	go test -race ./...

fmt:
	gofmt -w cmd internal

fmt-check:
	@files=$$(gofmt -l cmd internal) && { test -z "$$files" || { echo "$$files"; exit 1; }; }

vet:
	go vet ./...

lint:
	staticcheck -tags libsqlite3,sqlite_omit_load_extension ./...

modules:
	test -f experiments/go.mod
	go mod download
	go mod verify
	go mod tidy -diff
	test "$$(go list -m all)" = "$$(printf '%s\n' github.com/tangguard/tangguard \
		'github.com/coder/websocket v1.8.17' \
		'github.com/cpuguy83/go-md2man/v2 v2.0.6' \
		'github.com/inconshreveable/mousetrap v1.1.0' \
		'github.com/mattn/go-sqlite3 v1.14.55' \
		'github.com/russross/blackfriday/v2 v2.1.0' \
		'github.com/spf13/cobra v1.10.2' 'github.com/spf13/pflag v1.1.0' \
		'go.yaml.in/yaml/v3 v3.0.4' 'go.yaml.in/yaml/v4 v4.0.0' \
		'gopkg.in/check.v1 v0.0.0-20161208181325-20d25e280405')"

secrets:
	gitleaks dir --redact --no-banner .

vulncheck:
	govulncheck -tags libsqlite3,sqlite_omit_load_extension ./...

check: modules fmt-check vet lint test test-race build secrets

clean:
	rm -rf bin
