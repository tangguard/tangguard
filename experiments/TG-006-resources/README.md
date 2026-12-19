# TG-006 authorization resource lab

Manual Linux AMD64 lab for [#14](https://github.com/tangguard/tangguard/issues/14).
See [measurements and limitations](../../docs/research/TG-006-resources.md).
From the repository root, with rootless Podman:

```sh
CONTAINER_ENGINE=podman ./scripts/dev image
bash experiments/TG-006-resources/run.sh home burst pressure
bash experiments/TG-006-resources/run.sh live
bash experiments/TG-006-resources/run.sh idle fleet active candidates grants migration
bash experiments/TG-006-resources/run.sh denials combined long
bash experiments/TG-006-resources/run.sh varied recent
```

With no arguments the wrapper runs the native matrix. Allow several
minutes, at least a GiB of disposable storage and a free logical CPU
(`CPU=3` selects CPU 3 instead of 0). Run saturation profiles separately
when investigating failures. They can exceed the requested 256 MiB;
an enforced limit may kill the test. Record failures alongside timings.
Check both printed cgroup files: `max` means no limit at that level.
CPU affinity and `GOMAXPROCS=1` alone do not qualify a container.

The two additional stress profiles require explicit selection:

- `varied` repeats `long` with distinct 256-byte backend, binding and
  actor labels on every denial. The synthetic current assignment differs
  from those historical settings. A denied retry must stay restricted
  without refreshing activity.
- `recent` adds six sequential passes over all 65,536 denied addresses
  to the combined workload. First activation makes an immediate durable
  change per address; subsequent matching observations dirty timestamps.
  Read the first checkpoint (8,192 candidates) separately from the next
  five (73,728 targets each). `checkpoint_targets` identifies the expected
  workload, not a count from SQLite.
  The lab checks notice continuity and activity for all addresses,
  flushes alongside the candidate retries, then verifies committed times
  and inactive demand after reopening. `denied_wave_ms` includes verification.
  Clock time advances one second per pass regardless of wall time; these
  are state and storage stress tests, not sustainable request rates.

### Profiling native retries

```sh
PROFILE=1 bash experiments/TG-006-resources/run.sh combined
FULL_VIEW=1 PROFILE=1 bash experiments/TG-006-resources/run.sh combined
```

By default retry waves call `Authorization.Observe`, which records
demand without returning a target list. `FULL_VIEW=1` requests an
independent review for each retry, as in the original baseline. The
decision wave still requests full views. Compare the `total_alloc`
difference from `before_retries` to `steady`, including checkpoints.

`PROFILE=1` prints sampled CPU, incremental `alloc_space` and final
`inuse_space` reports with `go tool pprof`. Choose profiles with retry
rounds; the measured interval excludes provisioning, restore, initial
administration and the final decision wave. Profiling adds overhead and
short runs may produce too few CPU samples. Raw profiles are removed
with the temporary build directory. No profiling listener is started.

### Diskless VM

Build missing [RFC-006](../RFC-006/README.md)
images first (network and several GiB for image builds):

```sh
sh experiments/RFC-006/build.sh runner debian13
bash experiments/TG-006-resources/run.sh vm
```

Use the wrapper only. The lab runs offline. A Go overlay adds the test
and SQLite meter to `internal/storage` at compile time. Each process
creates its own temporary installation and JOSE keys. The VM wrapper
packages the binary, JOSE, libraries and guest init into a temporary
initramfs. QEMU TCG boots a Debian kernel with one virtual CPU, 256 MiB,
no network and no disks. PID 1 starts the test as UID 65534 in a child
cgroup, reports its counters and powers off the guest. Require `TG006 PASS`,
zero OOM kills and the expected guest memory. Guest root controller
limits can be unavailable; the VM boundary supplies the hard cap.

### Authorization across replacement and reboot

With the same images and host `xz`, run:

```sh
bash experiments/TG-006-resources/run.sh lifecycle
```

The wrapper runs the storage test binary in two successive unprivileged
Podman containers sharing a temporary fixture. It then repeats the test
across two offline QEMU boots of the Debian kernel. The only guest disk
is a new 32 MiB ext4 image copied into the runner's temporary filesystem.
Guest init loads matching virtio and ext4 modules, mounts the fixture,
runs the test as UID 65534 and unmounts it before poweroff. No host block
devices, KVM or network access are required.

Require both container tests and both guest tests to pass. A fresh process
uses the original installation pin and checks the deadline against an
independent record. It must see one remaining permit, reject admission
before fresh readiness, allow the final debit, then reject another attempt.
The first and second phases must fit inside the original 120 seconds.
The guest uses its RTC for the wall clock; this checks elapsed-time reset
and persistent state, not clock synchronization or production packaging.

## Reading the output

- Database, Go heap after forced GC, cumulative Go allocation, SQLite
  allocator usage and cgroup peak are bytes. Linux process RSS and
  high-water readings are KiB. These overlap; do not sum them.
  Peaks include fixture setup. `total_alloc` is cumulative, not retained.
- `verify` times `Open`; `restore` times `StartAuthorization`, including
  reconciliation. `list` and `inspect` time storage calls including key
  checks, excluding socket transfer and CLI rendering. `ready_pair_bytes`
  counts both databases at migration readiness, excluding journals.
- `retries` times one sequential pass over all candidates; `flush`
  measures its shared transaction separately. `live` starts 100 callers
  together each second for 121 waves, lists every 30 seconds and runs
  maintenance after each barrier. `contended_decision` times the decision
  call including lock wait; the whole wave includes delivery and a list.
  Percentiles use nearest rank; p95 requires 20 samples, p99 requires 100.
- The injected resolver models an authenticated session and eligible
  targets, including synthetic addresses and alternative keys. The clock
  advances between waves, never during a transaction. This isolates the
  adapter; it cannot measure clock drift, source filtering or end-to-end
  retry timing. `pressure` exercises expiry and overflow after restart.
- Use the same profile, engine, storage, hardware and limits for comparisons.
  Keep only aggregate results. No credentials, installations or live devices
  are inputs.
