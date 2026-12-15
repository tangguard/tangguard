# RFC-003: private mTLS over loopback

From this directory use Go 1.26 with race support, OpenSSL 3, Python 3.14 and `websockets` 16.0. Install dependencies in a disposable environment. Only module/package acquisition needs network access.

```sh
python3 -m venv /tmp/opencode/rfc003-venv
. /tmp/opencode/rfc003-venv/bin/activate
python3 -m pip install websockets==16.0
go mod download
go mod verify
go vet ./...
go test -race -v -count=1 -timeout 45s ./...
```

`TestSigner` skips in the parent and runs in two child processes invoked by `TestPrivatePKI`. Each child has a fresh test directory, generates a disposable root and signs public CSRs. One uses Go, the other delegates leaf issuance to OpenSSL. The test binary generates leaf keys for both roles; the CA key never enters the listener process. Do not set `RFC003_SIGNER` or `RFC003_EXTERNAL` manually. No real enrollment, host trust changes, disks or production credentials are needed.

`session_test.go` opens ephemeral loopback listeners. `client.py` requires the temporary paths supplied by the test. The Python process gets a fixture CA as its default trust via its own environment only. The Go client supplies invalid identities explicitly rather than silently dropping a certificate when the issuer is not advertised.

`TestBoundedGrant` uses synthetic times. No host clock changes. The HTTP responses and `pending`/`approve` markers are probes, not the TangGuard wire protocol or a disk operation. See the [results and limitations](../../docs/research/RFC-003.md).
