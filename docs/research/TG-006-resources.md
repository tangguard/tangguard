# TG-006C.3e.1: authorization resource baseline

2026-12-19 · [Issue #14](https://github.com/tangguard/tangguard/issues/14) ·
[Reproduce](../../experiments/TG-006-resources/README.md) ·
[ADR-0041](../decisions/0041-source-scoped-decisions.md)

**Optimize before qualifying eight candidates and 64 denials per device.**
The 100-device workload fit the diskless 256 MiB guest. Across 1,024
devices, the combined native workload exceeded the entire host memory
target even with short labels. Long labels also pushed the checkpoint
alone past one second. Keep the limits provisional and retain the
1 vCPU / 256 MiB goal.

## What ran

Linux AMD64, Go 1.27.5, Debian SQLite 3.46.1, server `b3608f6`.
Rootless Podman reported `cpu.max=max 100000` and `memory.max=max`.
Native processes were pinned to one logical CPU; host load, GC and
container writable-layer performance affect these samples. No enforced
OCI memory result is claimed. These are individual runs, not capacity
guarantees.

Each process provisioned disposable keys and registrations. A setup
transaction populated schema 7 without synthesizing historical audit
volume. The pinned writer, review engine, checkpoints and administration
then ran with an injected clock and backend. Open and restore exclude
fixture construction and full daemon readiness. After closing, a fresh
connection reconstructed the state without a backend session. The lab
checked persisted activity, denial counts, suspended work and remaining
permits. Process high-water marks include setup and reopening.

## Native results

P/D/G are pending candidates, source denials and grants. All 1,024-device
profiles with denials also had 1,024 terminal summaries. `long` sets
backend, policy binding and decision actor to 256 ASCII bytes each.
Memory and database sizes are MiB. Heap is live Go memory after restore
and forced GC; peak is the highest sampled process VmHWM. Times are ms.

| Profile | Devices | P/D/G | DB | Heap | Peak | Open / restore | List | Flush max (n) |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| home | 10 | 2/5/0 | 0.04 | 0.9 | 13.4 | 1.9 / 0.3 | 12 | 1.3 (10) |
| small | 50 | 10/50/0 | 0.08 | 1.0 | 15.5 | 2.8 / 0.7 | 68 | 3.0 (10) |
| burst | 100 | 100/100/0 | 0.14 | 1.3 | 20.2 | 3.3 / 1.3 | 126 | 13.6 (100) |
| idle | 1,024 | 0/0/0 | 0.39 | 1.4 | 19.5 | 4.6 / 0.4 | 1,289 | — |
| fleet | 1,024 | 100/1024/0 | 0.89 | 3.5 | 26.5 | 14.6 / 9.4 | 1,216 | 10.8 (10) |
| active | 1,024 | 1024/0/0 | 0.72 | 3.3 | 28.7 | 12.1 / 8.2 | 1,347 | 63.1 (10) |
| candidates | 1,024 | 8192/0/0 | 2.71 | 13.1 | 59.3 | 58.5 / 61.4 | 1,262 | 372 (5) |
| grants | 1,024 | 0/0/1024 | 0.75 | 3.3 | 25.3 | 10.6 / 7.5 | 1,267 | — |
| denials | 1,024 | 0/65536/0 | 21.82 | 92.4 | 229.6 | 427 / 513 | 1,281 | — |
| combined | 1,024 | 8192/65536/0 | 24.23 | 101.2 | 329.2 | 502 / 583 | 1,176 | 817 (3) |
| long | 1,024 | 8192/65536/0 | 305.63 | 151.1 | 473.2 | 1,060 / 864 | 1,225 | 1,039 (3) |

SQLite reported 2.2 MiB allocated after combined restore. Go allocated
another 2.20 GB cumulatively between restore and the steady sample
(list, inspection and three retry/flush cycles), while live heap grew
by just 0.3 MiB. Peak and retained memory need separate fixes. Median
combined retry and flush times were 386 and 733 ms respectively. Even
when the flush alone fits, processing demand can consume the rest of
the second. The long-label database also exceeds guest RAM; a tmpfs
copy would confound a constrained saturation test.

Combined inspection, clearing one device's 64 restrictions and disabling
another took 6.2, 14.1 and 16.1 ms respectively. With long labels these
were 6.3, 19.6 and 23.6 ms. Listing includes key checks and is expensive
even when idle. Investigate how long that blocks other users of the store.

The schema 6 migration fixture had one pending target, one denial and
one summary per device across 1,024 registrations. Migration took 64 ms;
the original and provisional files together occupied 3.50 MiB at
readiness. This excludes journals and is not peak free-space guidance.
Test readiness verified the upgraded database; production still rejects
positive work without the required resolver.

## Demand and correctness

The 100-device burst had checkpoint p50/p95/p99 of 7.3/8.4/8.8 ms.
In a separate two-minute run, 100 simultaneous callers created demand
and retried every second, with a concurrent list every 30 seconds.
Across 121 waves, request-wave p50/p95/p99/max were 0.9/1.5/169/203 ms;
maintenance after each barrier took 10.9/14.2/15.0/15.1 ms. Five live
heap samples stayed between 1.30 and 1.40 MiB. This meets the proposed
250 ms normal checkpoint p99 here, not a long-term leak test.

The paced run ended with 100 competing decision callers and a list.
The whole wave took 351 ms; individual decision p99 was 1.4 ms.
A separate burst run saw 82.6 ms p99, still below the exploratory
100 ms target. Scheduling affects where lock waits fall. The harness
rejects another dispatch after acknowledgement and stale decisions,
then verifies 50 suspended grants and 150 denials after reopening.

At capacity, a different key and 100 changing IPv6 sources could not
displace eight live candidates. A matching denied retry stayed silent.
In `pressure`, denial 65 failed without eviction. With seven candidates
refreshed, the ninth source remained blocked at 30, 60 and 90 seconds
and entered at 120 seconds when the eighth expired. Notice identity,
one attempt and acknowledgement survived. Eight continuously active
sources can starve a ninth indefinitely. Capacity alone does not provide
fairness; keep this limitation visible when evaluating admission policy.

## Hard memory boundary

The one-vCPU QEMU TCG guest had 256 MiB configured, 215,556 KiB reported
by Linux, no swap or disks and a minimal initramfs. With 100 devices,
100 candidates and 100 denials, three checkpoints, decision contention,
restart and administration completed with zero OOM kills. Test cgroup
peak was 10,874,880 bytes; sampled process VmHWM reached 17,740 KiB.
Shared pages can be charged outside the child cgroup. Neither number
represents total guest usage. Emulation and RAM-backed SQLite make guest
timings unsuitable for durable storage comparisons.

## C.3e.2a: retry allocations

The original implementation (`05d856b` plus the measurement probes)
attributed 63.7% of sampled allocation bytes to building review snapshots
and 28.1% to copying them for the caller. The store now reuses its
private target array under its lock. It still reconciles every target
and refreshes the cached view. `Observe` records demand without handing
that view to the caller. `Apply` keeps returning isolated snapshots.
Neither observation path grants authority. Protected HTTP integration
remains future work.

Same AMD64 environment, `combined`, three waves of 8,192 observations
plus shared checkpoints. Allocations are Go `TotalAlloc` deltas from
`before_retries` to `steady` in decimal MB. Peak is process VmHWM through
reopen in MiB. All three used `PROFILE=1` on CPU 0. Other lab processes
shared the host during the follow-up. Treat timing as indicative.

| Implementation | Allocated MB | Retry median ms | Flush max ms | Peak MiB |
|---|---:|---:|---:|---:|
| Original, full view | 2,131 | 386 | 699 | 332.8 |
| Reused buffer, full view | 788 | 269 | 683 | 300.2 |
| Reused buffer, observation only | 184 | 168 | 727 | 248.8 |

The reduced result path cut allocations **91.3%** against the original,
exceeding the 80% target. Full-view calls still allocate a caller copy.
The observation-only run peaked at 203.8 MiB through retries, then
248.8 MiB on reopen. Its steady live heap remained about 102 MiB.
The final sampled heap attributed about 67% to adding target engines
and 20% to snapshots. Long metadata still peaked at 328.8 MiB with
196.6 MB allocated during retry rounds. The next priority is retained
denial state, including the case where every denied source becomes active.

The 100-device burst recorded 9.3 ms checkpoint p99 and 91.4 ms decision
p99. Candidate-only flush peaked at 541 ms; long metadata at 996 ms.
A separate full-view combined run without profiling on CPU 3 reached
1,192 ms for a flush. These trials do not establish a checkpoint bound
or an enforced container memory result. The 100-device diskless VM
repeat passed with zero OOM kills.

## C.3e.2b.1: compact source restrictions

The device now keeps a bounded slice of exact-IP restrictions alongside
the positive targets. It shares identical policy, exchange key and actor
metadata within that device and retains the original durable timestamp
while activity is dirty. A matching operation, due reconciliation or
administrative change expands affected records into the existing engine
for the transaction. Only pending and granted targets keep their engines
and cached results between events. This trades more memory for distinct
labels against avoiding a database read on every denied request.

Same native setup as above, one logical CPU per process on a shared host.
`combined` used `PROFILE=1` on CPU 0 as in C.3e.2a. The other trials
ran without profiling. Heap is the steady forced-GC sample; peak includes
reopen. The last column is the largest of three flushes except for two
in `recent`. These are observations, not upper bounds.

| Profile | Live heap MiB | Peak MiB | Retry median ms | Flush max ms |
|---|---:|---:|---:|---:|
| Denials only | 12.9 | 53.6 | — | — |
| Combined | 25.6 | 80.0 | 43 | 636 |
| Combined, full caller views | 24.4 | 102.6 | 157 | 695 |
| Long, repeated labels | 29.0 | 86.1 | 60 | 1,084 |
| Varied, unique long historical labels | 87.5 | 207.1 | 86 | 949 |
| Recent, every denied address active | 25.6 | 87.1 | 62 | 3,856 |

Combined steady heap fell from about 102 MiB to 26 MiB and peak from
249 MiB to 80 MiB. The repeated long-label profile improved from 329 MiB
to 86 MiB peak. The distinct-label control exceeds the proposed 96 MiB
goal: sharing cannot remove unique historical data. Its mismatched
historical policies correctly rejected activity without lifting denials.
The denials-only result includes the whole fixture, not just the index.

With 8,192 candidates still present, first demand from all 65,536 denied
addresses took 62.5 seconds sequentially including checks, with a durable
version transition per address. The repeat took 401 ms and left 25.9 MiB
live before flushing. All restrictions and timestamps survived reopen;
recent demand did not. The second shared checkpoint exceeded the one-second
target by nearly four times. This uses a simulated clock, not a real-time
claim that every address would remain active under slow storage.

Native burst checkpoint p99 was 17.5 ms; paced maintenance p99 was 11.8 ms.
Contended decision p99 was 141 ms after the burst and 83 ms after paced
demand. The first exceeds the exploratory 100 ms goal and warrants a
separate lock-wait measurement under controlled load.
The 100-device VM repeat passed with zero OOM kills. Neither the VM nor
the unrestricted native process measurements qualify a complete host.

## C.3e.2c.1: conditional checkpoint writes

The original path read and decoded a complete target before updating its
timestamps. A temporary control reused both statements in the shared
transaction but kept that read. The final writer instead checks all
schema 7 fields in a single prepared conditional update per target,
requiring one matched row. It validates unchanged headers with a prepared
read under the same immediate transaction. Changed headers, terminal
effects and decisions still use the ordinary durable transition rules.

Native AMD64 trials used the same Go and SQLite versions above. Run
`burst combined` on CPU 0, `recent` on CPU 3 and `long varied` on CPU 5
with the [wrapper](../../experiments/TG-006-resources/README.md).
The original column is the C.3e.2b.1 baseline (including profiling for
`combined`); control and final trials ran without profiling. The host
was shared and cgroup limits were not enforced. Values are milliseconds.

| Workload | Original | Prepared read + update | Conditional update |
|---|---:|---:|---:|
| 100-device burst, p99 of 100 | 17.5 | 6.6 | 3.6 |
| Combined, max of three | 636 | 448 | 380 |
| Long repeated labels, max of three | 1,084 | — | 641 |
| Varied historical labels, max of three | 949 | — | 753 |
| All 73,728 dirty, first trial | 3,856 | 1,548 | 999.837 |

Across three `combined` retry and flush cycles, cumulative Go allocations
fell from 184.5 MB to 149.1 MB with statement reuse and 78.0 MB with
the final path. The full dirty workload still makes 73,728 conditional
updates and checks 1,024 headers in a single transaction. Its first
activation pass is different: immediate versioned changes for each
denied address leave only the candidates to checkpoint.

Because the initial result left less than 1 ms of margin, `recent` now
runs six passes. In a separate run the first candidate-only flush took
338 ms. The next five fully dirty flushes took 904, 900, 926, 911 and
889 ms, with a median of 904 ms. All finished under one second. Matching
denied observations and verification alone took another 362–382 ms per
pass. The injected clock advances between waves; this does not demonstrate
that a complete cycle sustains one wave per second on a constrained host.

Burst decision p99 was 109 ms, above the exploratory 100 ms goal.
The 100-device diskless VM completed with zero OOM kills. Neither result
measures queueing behind a fully dirty checkpoint; measure lock wait
and hold times separately before changing transaction boundaries.

## Remaining C.3e.2 and release gates

1. Measure contention and evaluate on-demand loading of distinct
   historical metadata. Preserve conditional transactions, caller
   isolation, immediate first-demand writes and denial semantics.
2. Repeat this matrix, including the long-label disk footprint, with an
   enforced OCI limit and representative persistent fixture storage. Check
   checkpoint scheduling under concurrent writes and administrative reads.
   Revisit limits only after measuring the improvements.
3. Before advertising minimum hardware, qualify the whole service and host:
   real listeners, workers, backend sessions, OS and container overhead,
   migration headroom, storage faults and native ARM64. The idle adapter
   result does not qualify the proposed ten-second daemon startup target.
