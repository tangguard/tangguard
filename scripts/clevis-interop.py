"""Disposable client transport for check-runtime. Never execute a LUKS command."""

import json
from pathlib import Path
import re
import secrets
import subprocess
import sys

engine, container, directory, phase = sys.argv[1:]
lab = Path(directory)
client = [
    engine,
    "run",
    "--rm",
    "-i",
    "--network=none",
    "--pull=never",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--tmpfs=/tmp:mode=1777,size=8m",
    "localhost/tangguard-clevis:fixture",
]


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
        require(
            record["inventory_verified"] and record["generation"] == "1", "unexpected inventory"
        )
    return record


def worker(record, path, body, expected):
    method = "POST" if body else "GET"
    headers = f"{method} {path} HTTP/1.1\r\nHost: worker\r\nConnection: close\r\n"
    if body:
        headers += f"Content-Type: application/jwk+json\r\nContent-Length: {len(body)}\r\n"
    cmd = [
        engine,
        "exec",
        "-i",
        container,
        "sh",
        "-ec",
        'exec /usr/libexec/tangguard-worker 3<"/var/lib/tangguard/devices/$1/generations/1"',
        "worker",
        record["device_id"],
    ]
    reply = subprocess.check_output(
        cmd, input=(headers + "\r\n").encode() + body, stderr=subprocess.DEVNULL, timeout=7
    )
    head, payload = reply.split(b"\r\n\r\n", 1)
    status = int(head.split()[1])
    require(status == expected, f"{method}: expected {expected}, got {status}")
    if status != 200:
        require(not payload, "worker returned data on rejection")
    return payload


def exchange(record, encrypt, other=None):
    config = record["binding"]["config"]
    if encrypt:
        args = ["encrypt", "tang", json.dumps(config)]
        path = "/adv/" + record["signing_thumbprint"]
        data = record["secret"]
    else:
        args = ["decrypt"]
        path = "/rec/" + record["exchange_thumbprint"]
        data = record["ciphertext"]
    with subprocess.Popen(client + args, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        proc.stdin.write(data.encode() + b"\n")
        proc.stdin.flush()
        url, body = proc.stdout.readline(16384).rstrip(b"\n").split(b"\t", 1)
        require(
            url.decode() == record["url"] + path and bool(body) != encrypt,
            "unexpected Clevis request",
        )
        if other:
            worker(other, path, body, 404)
            if not encrypt:
                worker(record, path, b"{}", 400)
        payload = worker(record, path, body, 200)
        result, _ = proc.communicate(payload + b"\n", timeout=10)
        require(proc.returncode == 0, "Clevis failed")
    if encrypt:
        record["ciphertext"] = result.decode().strip()
    else:
        require(result == record["secret"].encode(), "recovery mismatch")


def main():
    names = ("alpha", "beta")
    if phase == "create":
        records = [
            device("create", n, "--policy", "unattended", "--allow-source", "192.0.2.1/32")
            for n in names
        ]
        for field in ("device_id", "signing_thumbprint", "exchange_thumbprint"):
            require(records[0][field] != records[1][field], "shared " + field)
        for name, record, other in zip(names, records, reversed(records)):
            require(record["name"] == name, "unexpected device name")
            require(re.fullmatch(r"[A-Za-z0-9_-]{22}", record["device_id"]), "bad fixture ID")
            record["secret"] = secrets.token_hex(32)
            exchange(record, True, other)
            exchange(record, False, other)
            (lab / name).write_text(json.dumps(record))
    else:
        for name in names:
            old = json.loads((lab / name).read_text())
            if phase in ("missing", "corrupt") and name == "alpha":
                device("binding", name, missing=True)
                continue
            current = device("binding", name)
            for field in ("device_id", "binding", "exchange_thumbprint"):
                require(old[field] == current[field], "changed " + field)
            exchange(old, False)
    print("Clevis production worker:", phase, "passed")


main()
