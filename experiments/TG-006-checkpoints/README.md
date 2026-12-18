# TG-006A · Activity checkpoint cost

From the repository root run `python3 -IB experiments/TG-006-checkpoints/measure.py`
with Python 3 and SQLite. It creates a fresh temporary directory under the
working directory per case; choose a checkout on the filesystem of interest.
Only integer counters are written. No installation, network, keys or permissions
are needed beyond creation and removal of the temporary files.

Each row changes once per simulated second for 30 seconds. Interval zero
commits each update; other intervals commit the latest value for every
dirty row together. Measure elapsed time from `BEGIN IMMEDIATE` through
commit, including Python overhead, without sleeping or counting setup.
Check the final counters. Use the service's DELETE journal and EXTRA sync.

AMD64 Linux, Btrfs, Python system SQLite 3.51.2, 2026-12-18, one local run:

| Rows | Schedule | Commits | Total ms | Slowest commit ms |
|---:|---|---:|---:|---:|
| 100 | Each update | 3000 | 8659.64 | 29.00 |
| 100 | 1 s | 30 | 85.80 | 3.78 |
| 100 | 5 s | 6 | 16.34 | 3.00 |
| 1024 | 1 s | 30 | 118.50 | 5.43 |

One second cuts commit count by 99% at 100 active rows and loses less
recent activity on abrupt exit than five seconds. Choose it as a target,
not a latency promise. At this cadence a continuously dirty writer still
does 86,400 commits per day; skip empty ticks. This measures a narrow
counter transaction, not the Debian runtime driver, write amplification,
concurrent authorization or crash durability. Repeat with the actual schema,
competing administrative operations and slow storage before release.

## Linux time evidence

Build the read-only probe with native Go. With the local runtime image from
`./scripts/dev runtime`, compare host and restricted container results:

```sh
scratch=$(mktemp -d)
CGO_ENABLED=0 go build -o "$scratch/clock" experiments/TG-006-checkpoints/clock.go
"$scratch/clock"
podman run --rm --pull=never --network=none --cap-drop=ALL \
  --security-opt=no-new-privileges --read-only \
  -v "$scratch/clock:/probe:ro,Z" --entrypoint /probe localhost/tangguard:dev
```

On the same host, Go 1.26.11, rootless Podman 5.8.11: `CLOCK_BOOTTIME`
was available in both. `adjtimex` with zero modes returned state 0,
status `0x2000` and maximum error estimates of 68,734 µs on host and
70,234 µs in the container. The probe also cross-built for Linux ARM64.
No clock changes or elevated capabilities were required. This demonstrates
API access, not UTC accuracy or independent trust. A compromised time
source, misleading kernel estimate or container time namespace remains
possible. Test actual time synchronization, suspend and reboot separately.
