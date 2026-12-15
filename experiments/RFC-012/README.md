# RFC-012: independent Clevis bindings

Use the [RFC-006 prerequisites](../RFC-006/README.md) on Linux/amd64. From `experiments/RFC-006`:

```sh
sh build.sh runner rocky9 rocky10 fedora45 debian13
for os in rocky9 rocky10 fedora45 debian13; do
    sh run.sh "$os" --dual || exit 1
done
```

For a subset, pass case names after `--dual`. The extended `timeout`, `return-a`, `redundant` and `redundant-late` cases are opt-in:

```sh
sh run.sh rocky10 --dual denied approve-b stall
sh run.sh rocky10 --dual timeout
sh run.sh rocky10 --dual return-a
for os in rocky9 rocky10 fedora45 debian13; do
    sh run.sh "$os" --dual redundant redundant-late || exit 1
done
```

The shared launcher builds the target kernel and Dracut image and runs `dual.py` inside the network-disabled runner. The guest-only `prepare` formats the guarded disposable virtual disk and binds A to LUKS2 slot 1 and B to slot 2. Slot 0 retains the synthetic manual passphrase. Never run provisioning scripts directly. Each recovery boot uses a fresh snapshot without the provisioning key or scripts.

Two in-process HTTP listeners have distinct keys and decisions and invoke real one-shot Tang workers. A uses `a.test` via the fixture hosts file on port 19090; B uses an IP literal on 19443. Both use HTTP in this experiment. QEMU forwards to isolated loopback. `SYN offsets` are guest packet times relative to the first observed connection; `POST offsets` are host monotonic times relative to the first recovery POST. Header capture stops at the IPv4 TCP flags. No recovery bodies or keys are recorded.

| Case | Condition |
|---|---|
| `healthy` | Both allow; require one successful forward |
| `denied`, `unhealthy` | A returns 403 or 503; B allows |
| `refused`, `dns` | A listener absent; in `dns` also remove its hosts entry |
| `retired` | A has unrelated keys and returns 404; B still works |
| `rotate` | A retains previous keys as hidden files; B offline |
| `approve-a`, `approve-b` | Both initially return 403; allow only the named side five seconds after its own first POST |
| `cooldown` | A records one simulated denial, suppresses subsequent retries; B grants after five seconds |
| `stall` | A waits 12 seconds before 503 |
| `manual`, `offline-manual` | Enter the fixture passphrase after two service failures or at 35 seconds with both listeners absent |
| `silent` | Verify repeated unanswered A SYNs, no B traffic and a locked root at 45 seconds from power-on |
| `timeout` | Extend the same connection stall to observe eventual B recovery within a 210-second harness limit |
| `return-a` | A grants only from +5 to +35 seconds; B's handshake stalls. Require a late retry at A and use the manual slot after grant expiry |
| `redundant` | Same silent B, 120 s inactivity and grant lifetime. Approve A at +5 s and require exactly one successful forward through A |
| `redundant-late` | Same policy, approve at +60 s without intervening activity at A; require automatic recovery through A |

These three reverse cases require exactly two A POSTs at least 60 seconds apart and repeated unanswered B SYNs. Only a late reset from B is allowed (TCP flags 20 = RST + ACK in the observed traces). The gate evaluates a simulated decision time against inactivity and grant expiry on retry. It does not run a real backend timer, grouped notification or protocol exchange.

The silent fixture fills a private loopback accept queue; the guest trace, not the queue setting alone, establishes the observed behavior. Other runtimes or host TCP settings can yield different results. A failed assertion calls for inspection. `VERBOSE=1` includes serial diagnostics. A successful positive case requires the encrypted root marker and the expected upstream result. `silent` is intentionally negative. See [measurements](../../docs/research/RFC-012.md).
