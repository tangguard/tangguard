export GOTOOLCHAIN := local
export GOWORK := off
export GOPROXY := off
export GOFLAGS := -mod=readonly

.PHONY: build cross test test-race fmt fmt-check vet lint modules secrets vulncheck check clean toolchain

build cross test test-race fmt fmt-check vet lint modules vulncheck: toolchain

toolchain:
	test "$$(go env GOVERSION)" = "go$$(awk '/^go / {print $$2}' go.mod)"

build:
	CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/...
	cp LICENSE bin/LICENSE
	cp "$$(go env GOROOT)/LICENSE" bin/LICENSE-Go

cross:
	@set -e; for arch in amd64 arm64; do \
		dir=bin/linux-$$arch; \
		GOOS=linux GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -o "$$dir/" ./cmd/...; \
		cp LICENSE "$$dir/LICENSE"; \
		cp "$$(go env GOROOT)/LICENSE" "$$dir/LICENSE-Go"; \
		go version -m "$$dir/tangguard" "$$dir/tangguardctl"; \
	done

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
	go mod verify
	go mod tidy -diff
	test "$$(go list -m all)" = github.com/tangguard/tangguard

secrets:
	gitleaks dir --redact --no-banner .

vulncheck:
	govulncheck ./...

check: modules fmt-check vet lint test test-race build secrets

clean:
	rm -rf bin
