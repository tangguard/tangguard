# RFC-001: disposable Tang workers

Linux/amd64, Go 1.25+ and rootless Podman. From this directory:

```sh
podman build -t localhost/tg-rfc001 .
sh run.sh
```

The base digest and Tang, JOSE and Clevis packages are pinned. The build needs Debian package mirrors; transitive packages follow trixie updates. The script compiles a temporary static Go binary on the host. The fixture runs as an unprivileged user in a separate PID and network namespace with no external network, no published ports and tmpfs storage. Run **only** via the isolated container: `tangd -l` binds wildcard addresses. Do not mount real keys. A terminal `PASS` and exit 0 indicate successful checks. `go vet ./...` checks the harness.

`main.go` generates 100 synthetic key sets. Two get real Clevis encrypt/decrypt round trips and cross-key negative tests. The loopback test server accepts one fixed device prefix at a time; it is not the production router. `worker.go` feeds one reconstructed request and EOF to each child or TCP connection. `measure.go` covers storage, cancellation, load, idle scaling and child cleanup. The blocked-key FIFO is an artificial fault inside the private scratch directory.

Benchmark rows: `mode operation concurrency p50_ms p95_ms p99_ms worker_CPU_ms_per_call calls_per_second sampled_max_processes sampled_max_RSS_KiB`. These last two values can substantially undercount fast subprocesses; do not size memory limits from them. Idle PSS is `-1` if kernel permissions prevent reading it. See [method and results](../../docs/research/RFC-001.md).
