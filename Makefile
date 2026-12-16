export GOTOOLCHAIN := local
export GOWORK := off
export GOPROXY := $(or $(TANGGUARD_MODULE_PROXY),off)
export GOFLAGS := -mod=readonly

.PHONY: build cross test test-race fmt fmt-check vet lint modules secrets vulncheck check clean toolchain

define notices
	cp LICENSE $(1)/LICENSE
	cp "$$(go env GOROOT)/LICENSE" $(1)/LICENSE-Go
	mkdir -p $(1)/go-yaml
	yaml_dir=$$(go list -m -f '{{.Dir}}' go.yaml.in/yaml/v4) && \
		install -m 0644 "$$yaml_dir/LICENSE" "$$yaml_dir/NOTICE" third_party/go-yaml/LICENSE-MIT $(1)/go-yaml/
endef

build cross test test-race fmt fmt-check vet lint modules vulncheck: toolchain

toolchain:
	test "$$(go env GOVERSION)" = "go$$(awk '/^go / {print $$2}' go.mod)"

build:
	CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/...
	$(call notices,bin)

cross:
	@set -e; for arch in amd64 arm64; do \
		dir=bin/linux-$$arch; \
		GOOS=linux GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -o "$$dir/" ./cmd/...; \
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
	staticcheck ./...

modules:
	test -f experiments/go.mod
	go mod download
	go mod verify
	go mod tidy -diff
	test "$$(go list -m all)" = "$$(printf '%s\n' github.com/tangguard/tangguard 'go.yaml.in/yaml/v4 v4.0.0')"

secrets:
	gitleaks dir --redact --no-banner .

vulncheck:
	govulncheck ./...

check: modules fmt-check vet lint test test-race build secrets

clean:
	rm -rf bin
