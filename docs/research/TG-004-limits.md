# TG-004: sizing one-shot recovery workers

2026-12-17 · [Issue #12](https://github.com/tangguard/tangguard/issues/12) · [Reproduce](../../experiments/TG-004-limits/README.md) · [Worker requirements](../specifications/devices.md#workers-and-recovery)

**Keep 1 vCPU / 256 MiB as a minimum qualification target.** The worker experiment fits. The full OS, container runtime, daemon, SQLite, listeners, authorization, logs and concurrent administration still need a combined test before making a deployment guarantee.

## Proposed starting limits

These are project choices for TG-004B/C, not upstream limits or a configuration schema.

| Limit | Candidate | Rationale |
|---|---:|---|
| Running workers | 8 global, 2 per device | Near the throughput plateau on one CPU; one device cannot occupy the shared pool |
| Reserved slots | 2 of 8 for recovery, one of those unattended only | TG-004C adjustment below; the original lab reserved both for unattended POSTs |
| Server wait queue | 0 | Reject promptly before spending a grant. Do not retry a forwarded POST |
| Worker deadline | 5 s | Includes exec, pipe I/O and response handling; cancel sooner on disconnect or shutdown and always reap. Separate from approval timers |
| Normalized request and response headers | 8 KiB each | Bound before parsing or buffering; bound incoming public requests separately |
| Recovery body | 16 KiB each direction | Generous headroom over observed P-521 payloads; enforce independently of headers |
| Advertisement body | 256 KiB | Provisional margin, not validated rotation capacity. Requalify as signing inventory changes |
| Diagnostics | 4 KiB per process | Bound during read, discard contents, cancel on overflow |

Stream with hard limits rather than allocating the maximum per connection. Eight 264 KiB advertisement outputs would be 2.06 MiB of raw bytes before copies, parser overhead and diagnostics. Limit front-door connections and request rates separately: worker concurrency alone cannot constrain repeated cheap requests, slow inputs or sustained exec churn. Neither grant debit nor device fairness should depend on HTTP connection count.

## TG-004C admission adjustment

The original two unattended positions were a safety choice, not a measured optimum. Pending approvals do not occupy workers. Allow an approved POST to use the seventh position while retaining one for unattended infrastructure. An unattended request can still fail or retry. This is a concurrency reservation, not a latency or fairness guarantee.

The [admission tests](../../internal/storage/admission_test.go) hold successful reservations while 100 distinct callers race per wave. Six advertisements admit one more approved POST and one more unattended POST. Starting with approved POSTs admits seven; starting with unattended POSTs admits eight. A simultaneous mixed wave fills eight with at most six advertisements and at least one unattended POST. A third request from one device fails across classes. These tests use synthetic reservations, not boot timings. The [Clevis fixture](../development.md#reference-environment) separately exercises real admission and execution. Protected assignments use a simulated grant at the debit boundary until backend enrollment is implemented.

## What ran

Debian Tang 15-2, JOSE 14-2, Clevis 20-1, Go 1.27.5, AMD64, rootless Podman. Generated 100 independent synthetic ES512/ECMR pairs. A local HTTP fixture pinned each signing thumbprint and verified a real Clevis encrypt/decrypt round trip through a confined worker for **each** device. Replayed each captured recovery POST only against its own directory, requiring HTTP 200 and byte-identical recovery output. No live volumes. The [launcher](TG-004-landlock.md) uses Landlock plus the two-call seccomp **sample**, not a production allowlist. It processes one normalized request over pipes and EOF. No benchmark worker opens a listening socket.

Maximum observed bytes: normalized request headers including request line **188**, recovery request **230**, recovery reply **253**, advertisement **1,271**, diagnostic output **92**. These measurements describe this client, algorithm and one active pair. They are not protocol maxima or a test of every malformed input.

The tables below use one complete baseline run. A follow-up run adds burst traffic to the smallest VM and collects per-stage task peaks. Keep its measurements separate because additional traffic can change the high-water marks.

### Native timing

AMD Ryzen 7 7840U with CPU affinity restricted to the first 1, 2 or 4 logical CPUs. These runs have no enforced memory quota: nested Podman accepted limit flags but exposed `max` for both CPU and memory. Each cell below represents 300 closed-loop recovery calls (three per device) with no client retry delay. Time includes launcher, worker, I/O, response parsing, comparison and wait, excluding HTTP routing, inventory verification, network and client shell scripts. Percentiles use nearest ranks. Do not infer VPS throughput from logical CPU counts.

| CPUs | 4 slots: p99 / calls per s | 8 slots: p99 / calls per s | 16 slots: p99 / calls per s |
|---:|---:|---:|---:|
| 1 | 24.40 ms / 239.5 | 47.62 ms / 246.1 | 109.79 ms / 247.0 |
| 2 | 18.88 ms / 356.7 | 32.18 ms / 372.1 | 68.10 ms / 382.4 |
| 4 | 22.92 ms / 447.4 | 19.12 ms / 625.8 | 32.23 ms / 655.1 |

One CPU, one slot: median 4.44 ms direct vs 4.81 ms through the launcher (+0.37 ms). At eight slots the child cost averaged 3.56 ms of CPU per call. Four slots are plausible for small deployments but halve simultaneous admission. Doubling eight to sixteen yielded less than 1% more throughput on one CPU while more than doubling p99. These are representative observations, not statistical guarantees.

### Enforced resource profiles

Booted diskless Debian 13 kernel 6.12.121+deb13-amd64 with QEMU TCG. Each profile tested 100 calls per concurrency level (1, 4, 8, 16). Within each VM a dedicated cgroup v2 limited the unprivileged Go harness and workers to 96 MiB and 64 tasks. These are **test guards**, not recommended container limits. VM memory includes kernel and initramfs; cgroup high-water marks exclude PID 1 and pre-existing initramfs pages. Peaks are cumulative through the indicated trial. TCG timing is a slow-path stress test, not native performance.

| vCPU / RAM | Peak through 8 | Peak through 16 | Peak tasks through 16 | Maximum at 8 |
|---|---:|---:|---:|---:|
| 1 / 256 MiB | 16.7 MiB | 24.6 MiB | 35 | 311 ms |
| 2 / 512 MiB | 17.0 MiB | 24.7 MiB | 36 | 184 ms |
| 4 / 1 GiB | 20.3 MiB | 28.2 MiB | 38 | 120 ms |

No cgroup memory maximum events or OOM kills. An additional eight-slot trial on the smallest VM at 50 ms CPU quota per 100 ms period was throttled in all 76 periods and completed 100 recoveries, p99 779 ms, maximum 785 ms. The 5 s deadline allows substantial margin even there; it does not bound hung kernel I/O or guarantee completion on arbitrary storage.

### Bursts and faults

100 unattended clients start together against eight slots. No queue: each rejected caller independently tries again after either exactly 1 s or a deterministic 1–1.499 s interval. These are **simulated caller schedules**, not behavior guaranteed by Clevis. On one native CPU, eight succeeded on first admission. Fixed retries produced 576 rejections and all finished in 12.09 s; spread retries produced 92 rejections and all finished in 1.51 s. Across all three native profiles the fixed schedule took about 12 s. Retry synchronization, not worker speed, dominated. A single `clevis decrypt` does not itself retry; verify actual boot loops and overload responses separately per [RFC-006](RFC-006.md).

In the follow-up **1 vCPU / 256 MiB VM**, all 100 completed in **13.08 s** with fixed retries (576 rejections) or **5.52 s** with spread retries (230 rejections). Both admitted eight on the first attempt. Through the eight-slot trials including both bursts, the harness cgroup peaked at 17.3 MiB and 19 tasks. No OOM kills occurred. The native one-CPU repeat again showed no benefit from doubling eight workers to sixteen (267.0 vs 264.7 calls/s; p99 42.41 vs 93.80 ms).

For context, RFC-006's delayed-approval trials observed median boot retry gaps of 1.421–1.674 s. If exactly eight new requests succeed per synchronized wave, the 100th needs 12 retry gaps, or about 17–20 s at those intervals before worker time. This is arithmetic, not a measured boot time or a fairness guarantee.

Six real workers stalled waiting for input; the harness rejected a seventh shared request and a third from one device, while a healthy independent POST succeeded. Filled the two reserved positions, rejected a ninth, then killed and reaped all eight in 3.71 ms. A separate stalled invocation expired in 5.002 s. A synthetic excessive-output producer was stopped at each of the 4, 24 and 264 KiB ceilings without retaining more than the bound. Subsequent recovery passed. These are harness checks, not concurrency proofs for future daemon code.

## Remaining qualification

Repeat with the final sandbox and actual admission state machine, including protected retries, starvation under sustained load, malformed responses, cancellation during writes and grant accounting. Measure native ARM64 and the complete deployment on a constrained host, including cold boot, key rotation, proxy and shutdown. Sample real client retry behavior before adopting any queue, rate or backoff policy. Keep hard protocol bounds separate from operator sizing controls.
