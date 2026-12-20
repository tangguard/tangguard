"""Use RFC-006's disposable guest and serial console against the real service."""

import json
import os
from pathlib import Path
import socket
import sys
import time
import uuid

import run


os.chdir("/tmp")
mode = sys.argv[1]
run.ipv6 = run.tls = False
if mode == "prepare":
    binding = json.load(sys.stdin)["binding"]["config"]
    if not binding["url"].startswith("http://10.0.2.2:19090/d/"):
        raise RuntimeError("unexpected lab origin")
    run.vol = str(uuid.uuid4())
    Path("uuid").write_text(run.vol)
    with Path("disk.raw").open("xb") as disk:
        disk.truncate(96 * 1024 * 1024)
    run.archive({
        "prepare": Path("/lab/prepare").read_bytes(),
        "standalone": b"1",
        "uuid": run.vol.encode(),
        "binding": json.dumps(binding).encode(),
        "wrong": json.dumps(dict(binding, thp="A" * len(binding["thp"]))).encode(),
        "success": Path("/lab/server").read_bytes(),
        "fixture-key": b"lab-only",
    })
    if not run.boot(True, 120, "utc"):
        raise RuntimeError("provisioning failed")
    sys.exit(0)

run.vol = Path("uuid").read_text()
run.archive({})
marker = Path("manual")
marker.unlink(missing_ok=True)
start = time.monotonic()
sent = False
if mode == "silent":
    # Complete the TCP handshake but never answer HTTP.
    listener = socket.create_server(("127.0.0.1", 19090))
    listener.setblocking(False)
    accepted = []


def manual():
    global sent
    if mode == "silent":
        try:
            accepted.append(listener.accept()[0])
        except BlockingIOError:
            pass
    if mode == "denied":
        sent = marker.exists()
    else:
        sent = time.monotonic() - start > 45
    return sent


fallback = mode in ("silent", "refused", "denied")
if not run.boot(False, 100, "utc", manual if fallback else False):
    raise RuntimeError("root not mounted")
if sent != fallback or (mode == "silent" and not accepted):
    raise RuntimeError("fallback evidence missing")
