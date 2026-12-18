"""Disposable client transport for check-runtime. Never execute a LUKS command."""

import base64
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
    "--pull=never",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--tmpfs=/tmp:mode=1777,size=8m",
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
        require(record["recovery_ready"] is False, "premature recovery readiness")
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
    cmd = client + [
        "--network=container:" + container,
        "-e",
        "NO_PROXY=*",
        "--entrypoint",
        "/usr/bin/clevis",
        image,
        "encrypt",
        "tang",
    ]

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


def worker(record, path, body, expected):
    headers = f"POST {path} HTTP/1.1\r\nHost: worker\r\nConnection: close\r\n"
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
    require(status == expected, f"POST: expected {expected}, got {status}")
    if status != 200:
        require(not payload, "worker returned data on rejection")
    return payload


def decrypt(record, other=None):
    # Only POST still uses the test transport until TG-005C.
    path = "/rec/" + record["exchange_thumbprint"]
    cmd = client + ["--network=none", image, "decrypt"]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        proc.stdin.write(record["ciphertext"].encode() + b"\n")
        proc.stdin.flush()
        url, body = proc.stdout.readline(16384).rstrip(b"\n").split(b"\t", 1)
        require(
            url.decode() == record["url"] + path and body,
            "unexpected Clevis request",
        )
        if other:
            worker(other, path, body, 404)
            worker(record, path, b"{}", 400)
        payload = worker(record, path, body, 200)
        result, _ = proc.communicate(payload + b"\n", timeout=10)
        require(proc.returncode == 0, "Clevis failed")
    require(result == record["secret"].encode(), "recovery mismatch")


def main():
    names = ("alpha", "beta")
    if phase == "create":
        records = [
            device("create", n, "--policy", "unattended", "--allow-source", "127.0.0.1/32")
            for n in names
        ]
        for field in ("device_id", "signing_thumbprint", "exchange_thumbprint"):
            require(records[0][field] != records[1][field], "shared " + field)
        for name, record, other in zip(names, records, reversed(records)):
            require(record["name"] == name, "unexpected device name")
            require(re.fullmatch(r"[A-Za-z0-9_-]{22}", record["device_id"]), "bad fixture ID")
            record["secret"] = secrets.token_hex(32)
            record["ciphertext"] = encrypt(record, other)
            decrypt(record, other)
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
            encrypt(old)
            decrypt(old)
    print("Clevis production worker:", phase, "passed")


main()
