"""Disposable client transport for check-runtime. Never execute a LUKS command."""

import base64
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

engine, container, directory, phase = sys.argv[1:]
lab = Path(directory)
client = [
    engine,
    "run",
    "--rm",
    "-i",
    "--pull=never",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--tmpfs=/tmp:mode=1777,size=8m",
    "--network=container:" + container,
    "-e",
    "NO_PROXY=*",
]
image = "localhost/tangguard-clevis:fixture"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def device(action, name, *args, missing=False):
    cmd = [engine, "exec", container, "tangguardctl", "device", action, name, *args, "--json"]
    result = subprocess.run(cmd, stdout=subprocess.PIPE, timeout=10)
    record = json.loads(result.stdout)
    if missing:
        require(
            result.returncode == 1 and record["error"] == "invalid_key_inventory",
            "missing key accepted",
        )
    else:
        result.check_returncode()
        require(record["recovery_ready"] is True, "recovery unavailable")
        require(
            record["inventory_verified"] and record["generation"] == "1", "unexpected inventory"
        )
    return record


def encrypt(record, other=None):
    config = record["binding"]["config"]
    require(
        config
        == {
            "url": "http://127.0.0.1:9090/d/" + record["device_id"],
            "thp": record["signing_thumbprint"],
        },
        "wrong binding configuration",
    )
    cmd = client + [image, "encrypt", "tang"]

    def run(cfg):
        return subprocess.run(
            cmd + [json.dumps(cfg)],
            input=record["secret"].encode(),
            capture_output=True,
            timeout=15,
        )

    if other:
        wrong = run(dict(config, thp=other["signing_thumbprint"]))
        require(wrong.returncode == 1 and not wrong.stdout, "wrong signing thumbprint accepted")
    result = run(config)
    require(result.returncode == 0, "HTTP Clevis encryption failed")
    ciphertext = result.stdout.decode().strip()
    protected = ciphertext.split(".")[0]
    header = json.loads(base64.urlsafe_b64decode(protected + "==="))
    require(
        header["kid"] == record["exchange_thumbprint"]
        and header["clevis"]["tang"]["url"] == config["url"],
        "wrong JWE identity",
    )
    return ciphertext


def decrypt(record, denied=False):
    result = subprocess.run(
        client + [image, "decrypt"],
        input=record["ciphertext"].encode(),
        capture_output=True,
        timeout=15,
    )
    if denied:
        require(result.returncode == 1 and not result.stdout, "unexpected plaintext")
    else:
        require(
            result.returncode == 0 and result.stdout == record["secret"].encode(),
            "recovery mismatch",
        )


def recovery_url(record):
    return record["url"] + "/rec/" + record["exchange_thumbprint"]


def post(record, target=None, source=None):
    url = (target or record)["url"] + "/rec/" + record["exchange_thumbprint"]
    return batch(record, [url], source)


def batch(record, urls, source=None):
    # Use a public P-521 point for independent HTTP probes. Clevis itself
    # generates fresh blinded requests for each actual decryption.
    protected = record["ciphertext"].split(".")[0]
    key = json.loads(base64.urlsafe_b64decode(protected + "==="))["epk"]
    body = json.dumps({k: key[k] for k in ("kty", "crv", "x", "y")})
    cmd = client + [
        "--entrypoint",
        "curl",
        image,
        "-sS",
        "--max-time",
        "10",
        "--parallel",
        "--parallel-max",
        "100",
        "-H",
        "Content-Type: application/jwk+json",
        "--data-binary",
        body,
        "-w",
        "%{urlnum} %{http_code} %{time_total}\n",
    ]
    if source:
        cmd += ["-H", "X-Forwarded-For: " + source]
    for url in urls:
        cmd += ["-o", "/dev/null", url]
    results = [line.split() for line in subprocess.check_output(cmd, timeout=20).splitlines()]
    codes = {int(i): int(code) for i, code, _ in results}
    require(len(codes) == len(results) == len(urls), "incomplete HTTP responses")
    if len(urls) > 1:
        print(
            len(urls),
            "parallel POSTs:",
            list(codes.values()).count(200),
            "successful,",
            list(codes.values()).count(503),
            "busy; slowest",
            max(float(t) for _, _, t in results),
            "s",
        )
    return [codes[i] for i in range(len(urls))]


def sustained(alpha, urls):
    started = time.monotonic()
    successes = [0] * len(urls)
    waves = 0
    while time.monotonic() - started < 60:
        codes = batch(alpha, urls)
        require(set(codes) <= {200, 503}, "unexpected sustained response")
        for i, code in enumerate(codes):
            successes[i] += int(code == 200)
        waves += 1
    print("Sustained waves:", waves, "devices:", len(set(urls)),
          "successes:", sum(successes), "busy:", waves * len(urls) - sum(successes),
          "min/max successes per request position:", min(successes), max(successes))
    require(sum(successes) > 0, "no progress during sustained load")
    decrypt(alpha)


def history():
    cmd = [engine, "exec", container, "tangguardctl", "history", "--limit", "1000", "--json"]
    events = json.loads(subprocess.check_output(cmd, timeout=15))["events"]
    require(events and all(a["event_id"] == b["event_id"] + 1
                           for a, b in zip(events, events[1:])), "non-contiguous retained page")
    return events


def fleet():
    alpha = json.loads((lab / "alpha").read_text())
    beta = json.loads((lab / "beta").read_text())
    urls = [recovery_url(alpha), recovery_url(beta)]
    ids = {alpha["device_id"], beta["device_id"]}
    for i in range(98):
        record = device(
            "create", f"burst-{i}", "--volumes", "1", "--policy", "unattended", "--allow-source", "127.0.0.1/32"
        )
        urls.append(recovery_url(record))
        ids.add(record["device_id"])
    require(len(ids) == len(set(urls)) == 100, "duplicate fleet registration")
    if os.environ.get("TANGGUARD_SUSTAINED") == "1":
        sustained(alpha, [urls[0]] * len(urls))
        sustained(alpha, urls)
    # Only retry temporary refusals. Each accepted POST must have exactly
    # one outcome, even while an administrator reads across eviction.
    cursor = history()[0]["event_id"]
    with ThreadPoolExecutor(max_workers=1) as reader:
        for wave in range(3):
            pending = urls
            snapshot = reader.submit(history)
            for attempt in range(20):
                codes = batch(alpha, pending)
                require(set(codes) <= {200, 503}, "unexpected fleet result")
                pending = [url for url, code in zip(pending, codes) if code == 503]
                if not pending:
                    break
            require(not pending, "fleet retries exhausted")
            page = history()
            require(cursor <= snapshot.result()[0]["event_id"] <= cursor + 100, "invalid reader snapshot")
            fresh = [e for e in page if e["event_id"] > cursor]
            require(len(fresh) == 100 and {e["device_id"] for e in fresh} == ids and
                    all(e["event"] == "recovery.succeeded" and e["mode"] == "none" for e in fresh),
                    "missing, duplicate or unexpected fleet outcome")
            cursor += 100
            print("Fleet wave", wave + 1, "batches:", attempt + 1, "verified outcomes:", len(fresh))
    require(page[-1]["event_id"] > 1, "no eviction")
    cmd = [engine, "exec", container, "tangguardctl", "status", "--json"]
    usage = json.loads(subprocess.check_output(cmd, timeout=15))["history"]
    # Only the two query-time annotations are outside the stored envelope.
    total = sum(len(json.dumps({k: v for k, v in e.items() if k not in ("current_name", "device_status")},
                               separators=(",", ":")).encode()) for e in page)
    require(usage["recording"] == "ok" and usage["retained_events"] == len(page) and
            0 < total == usage["retained_bytes"] <= usage["max_bytes"] == 32768, "incorrect history accounting")
    print("Fleet retained:", len(page), "events,", usage["retained_bytes"], "bytes")
    decrypt(alpha)


def manual():
    def requests(action="list", *args):
        cmd = [engine, "exec", container, "tangguardctl", "device", "requests",
               action, "manual", *args, "--json"]
        return json.loads(subprocess.check_output(cmd, timeout=10))["requests"]

    path = lab / "manual"
    if phase == "manual-resume":
        record = json.loads(path.read_text())
        require(requests()[0]["id"] == record["approval"], "grant changed on restart")
        decrypt(record)
        require(not requests(), "consumed grant still outstanding")
        decrypt(record, denied=True)
        require(requests()[0]["status"] == "pending", "grant replayed")
        return

    record = device("create", "manual", "--volumes", "1", "--policy", "manual", "--allow-source", "127.0.0.1/32")
    record["secret"] = secrets.token_hex(32)
    record["ciphertext"] = encrypt(record)
    require(not requests(), "advertisement triggered approval")
    decrypt(record, denied=True)
    pending, = requests()
    require(pending["status"] == "pending", "missing request")
    require(batch(record, [recovery_url(record)] * 100) == [403] * 100, "premature forward")
    require(requests()[0]["id"] == pending["id"], "retry changed request")
    denied, = requests("deny", pending["id"], "--reason", "fixture")
    decrypt(record, denied=True)
    require(denied["status"] == "denied", "missing denial")
    grant, = requests("approve", requests()[0]["id"].lower())
    require(grant["actor"] == "local" and grant["remaining"] == 1, "missing local grant")
    record["approval"] = grant["id"]
    path.write_text(json.dumps(record))


def main():
    names = ("alpha", "beta")
    if phase == "create":
        records = [
            device("create", n, "--volumes", "1", "--policy", "unattended", "--allow-source", "127.0.0.1/32")
            for n in names
        ]
        for field in ("device_id", "signing_thumbprint", "exchange_thumbprint"):
            require(records[0][field] != records[1][field], "shared " + field)
        for name, record, other in zip(names, records, reversed(records)):
            require(record["name"] == name, "unexpected device name")
            require(re.fullmatch(r"[A-Za-z0-9_-]{22}", record["device_id"]), "bad fixture ID")
            record["secret"] = secrets.token_hex(32)
            record["ciphertext"] = encrypt(record, other)
            require(post(record, other) == [404], "cross-device recovery")
            decrypt(record)
            (lab / name).write_text(json.dumps(record))
        codes = batch(records[0], [recovery_url(records[0])] * 100)
        require(200 in codes and set(codes) <= {200, 503}, "unexpected burst result")
        decrypt(records[0])
    elif phase in ("manual", "manual-resume"):
        manual()
    elif phase == "fleet":
        fleet()
    elif phase in ("disabled", "restricted", "enabled", "proxy"):
        old = json.loads((lab / "alpha").read_text())
        if phase == "proxy":
            require(post(old) == [403] and post(old, source="192.0.2.2") == [403], "proxy bypass")
            require(post(old, source="2001:db8::1") == [200], "verified proxy source denied")
        else:
            decrypt(old, denied=phase != "enabled")
            if phase != "enabled":
                require(post(old, source="192.0.2.1") == [403], "source bypass")
    else:
        for name in names:
            old = json.loads((lab / name).read_text())
            if phase in ("missing", "corrupt") and name == "alpha":
                device("binding", name, missing=True)
                require(post(old) == [503], "damaged inventory accepted")
                decrypt(old, denied=True)
                continue
            current = device("binding", name)
            for field in ("device_id", "binding", "exchange_thumbprint"):
                require(old[field] == current[field], "changed " + field)
            encrypt(old)
            decrypt(old)
    print("Clevis production worker:", phase, "passed")


main()
