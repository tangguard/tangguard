"""Independent disposable Tang gates for the RFC-006 encrypted-root guest."""

from contextlib import ExitStack
from http.client import HTTPResponse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid

import run

PORTS = {"A": 19090, "B": 19443}
HOSTS = {"etc/hosts": b"127.0.0.1 localhost\n10.0.2.2 a.test\n"}
# Per-authority behavior and expected source of the unlock.
CASES = {
    "healthy": ("allow", "allow", "either"),
    "denied": ("403", "allow", "B"),
    "unhealthy": ("503", "allow", "B"),
    "refused": ("offline", "allow", "B"),
    "dns": ("offline", "allow", "B"),
    "retired": ("wrong", "allow", "B"),
    "rotate": ("rotate", "offline", "A"),
    "approve-a": ("delay", "403", "A"),
    "approve-b": ("403", "delay", "B"),
    "stall": ("stall", "allow", "B"),
    "manual": ("503", "503", None),
    "offline-manual": ("offline", "offline", None),
    "cooldown": ("deny", "delay", "B"),
    "silent": ("silent", "allow", None),
    "timeout": ("silent", "allow", "B"),
    "return-a": ("expire", "silent", None),
    "redundant": ("early", "silent", "A"),
    "redundant-late": ("late", "silent", "A"),
}

# Simulated decision offset, pending inactivity limit and grant TTL (seconds).
# There is no intervening A activity during the silent B connection.
WINDOWS = {"expire": (5, 30, 30), "early": (5, 120, 120), "late": (60, 120, 120)}


def keys(name):
    directory = Path(name)
    directory.mkdir()
    for alg in ("ES512", "ECMR"):
        run.command(
            "jose",
            "jwk",
            "gen",
            "-i",
            json.dumps({"alg": alg}),
            "-o",
            directory / (alg + ".jwk"),
        )
    return (
        run.command("jose", "jwk", "thp", "-i", directory / "ES512.jwk", "-a", "S256")
        .decode()
        .strip()
    )


class Wire:
    def __init__(self, data):
        self.data = data

    def makefile(self, *args):
        return io.BytesIO(self.data)


class Gate(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def respond(self, code, body=b"", content_type="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.forward("adv")

    def do_POST(self):
        self.forward("rec")

    def forward(self, kind):
        server = self.server
        name, mode = server.name, server.mode
        match = re.fullmatch(rf"/d/{name}/({kind}/[A-Za-z0-9_-]+)", self.path)
        if not match:
            return self.respond(404)
        size = int(self.headers.get("Content-Length", 0))
        if not 0 <= size <= 4096:
            return self.respond(413)
        body = self.rfile.read(size)
        if kind == "rec":
            now = time.monotonic()
            with server.lock:
                server.events.append((now, name))
                if server.first is None:
                    server.first = now
                if mode == "deny":
                    if server.denied_until is None:
                        server.denied_until = now + 12 * 3600
                        server.results.append((name, "denied", 403))
                    if now < server.denied_until:
                        return self.respond(403)
                if mode in ("403", "503"):
                    return self.respond(int(mode))
                if mode == "delay" and now - server.first < 5:
                    return self.respond(403)
                if mode in WINDOWS:
                    decision, inactivity, ttl = WINDOWS[mode]
                    elapsed = now - server.first
                    if elapsed < decision:
                        return self.respond(403)
                    if decision >= inactivity or elapsed >= decision + ttl:
                        server.results.append((name, "expired", 403))
                        return self.respond(403)
                if server.spent:
                    return self.respond(403)
                server.spent = True
            if mode == "stall":
                time.sleep(12)
                return self.respond(503)
        directory = {"wrong": "replacement", "rotate": "rotated"}.get(mode, name)
        ct = self.headers.get("Content-Type", "application/json")
        wire = (
            f"{self.command} /{match[1]} HTTP/1.1\r\nHost: lab\r\n"
            f"Content-Type: {ct}\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n"
        ).encode() + body
        p = subprocess.run(
            ["/usr/libexec/tangd", directory],
            input=wire,
            capture_output=True,
            timeout=5,
        )
        response = HTTPResponse(Wire(p.stdout))
        response.begin()
        data = response.read()
        with server.lock:
            server.results.append((name, kind, response.status))
        self.respond(
            response.status,
            data,
            response.getheader("Content-Type", "application/json"),
        )


def trial(case):
    prep = case == "prepare"
    a, b, winner = ("allow", "allow", None) if prep else CASES[case]
    print("CASE", case)
    if not prep:
        run.archive({} if case == "dns" else HOSTS)
    events, results = [], []
    lock = threading.Lock()
    with ExitStack() as stack:
        for name, mode in zip(PORTS, (a, b)):
            if mode == "offline":
                continue
            if mode == "silent":
                # Saturate a disposable loopback accept queue; verify that the
                # guest actually saw unanswered SYNs before interpreting a stall.
                listener = stack.enter_context(socket.socket())
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(("127.0.0.1", PORTS[name]))
                listener.listen(0)
                stack.enter_context(
                    socket.create_connection(listener.getsockname(), timeout=2)
                )
                continue
            server = stack.enter_context(
                ThreadingHTTPServer(("127.0.0.1", PORTS[name]), Gate)
            )
            server.name, server.mode = name, mode
            server.first, server.spent = None, False
            server.events, server.results, server.lock = events, results, lock
            server.denied_until = None
            threading.Thread(
                target=server.serve_forever, args=(0.05,), daemon=True
            ).start()
            stack.callback(server.shutdown)
        started = time.monotonic()

        def manual():
            if case == "offline-manual":
                return time.monotonic() - started > 35
            with lock:
                if case == "return-a":
                    return ("A", "expired", 403) in results
                return case == "manual" and {n for _, n in events} == set(PORTS)

        success, trace = run.boot(
            prep,
            300 if a in WINDOWS else {"silent": 45, "timeout": 210}.get(case, 75),
            "utc",
            manual=manual,
            dual=True,
        )
    ports = {dst for _, _, dst, _ in trace}
    syns = [
        (dst, round(t - trace[0][0], 3))
        for t, _, dst, flags in trace
        if flags & 0x12 == 2
    ]
    print("SYN offsets", syns[:12])
    order = [(n, round(t - events[0][0], 3)) for t, n in events]
    print("POST offsets", order[:12], "count", len(order), "upstream", results)
    if case == "timeout":
        if sum(port == PORTS["A"] for port, _ in syns) < 2 or any(
            n == "A" for _, n in events
        ):
            raise RuntimeError("expected repeated A connection attempts")
    if a in WINDOWS:
        # QEMU can finish the stalled connect with a reset. Require silence
        # during the first minute and never accept a successful handshake.
        replies = [
            (round(t - trace[0][0], 3), flags)
            for t, src, _, flags in trace
            if src == PORTS["B"]
        ]
        print("B reply offsets and TCP flags", replies[:4])
        if (
            [n for _, n in events] != ["A", "A"]
            or events[1][0] - events[0][0] < 60
            or sum(p == PORTS["B"] for p, _ in syns) < 2
            or any(t < 60 or not flags & 0x04 for t, flags in replies)
        ):
            raise RuntimeError("expected a long unanswered B handshake between A POSTs")
        if case == "return-a" and ("A", "expired", 403) not in results:
            raise RuntimeError("expected expired permit after B stalled")
    if case == "silent":
        if (
            success
            or time.monotonic() - started < 45
            or events
            or len(syns) < 2
            or any(port != PORTS["A"] for port, _ in syns)
            or any(src == PORTS["A"] for _, src, _, _ in trace)
        ):
            raise RuntimeError("expected unanswered A SYNs without B failover")
        return
    if not success:
        raise RuntimeError("boot failed")
    if prep:
        if results != [("A", "adv", 200), ("B", "adv", 200)]:
            raise RuntimeError("bad provisioning")
        return
    ok = [n for n, k, s in results if k == "rec" and s == 200]
    if winner == "either":
        if len(ok) != 1:
            raise RuntimeError("expected one successful authority")
    elif ok != ([winner] if winner else []):
        raise RuntimeError("unexpected unlock path")
    if case in ("approve-a", "approve-b", "manual") and {n for _, n in events} != set(
        PORTS
    ):
        raise RuntimeError("expected both requests")
    if case == "retired" and ("A", "rec", 404) not in results:
        raise RuntimeError("missing retired-key rejection")
    if case == "refused" and PORTS["A"] not in ports:
        raise RuntimeError("missing connection attempt")
    if case == "offline-manual" and not set(PORTS.values()) <= ports:
        raise RuntimeError("expected connections to both offline servers")
    if case == "cooldown" and (
        results.count(("A", "denied", 403)) != 1 or sum(n == "A" for _, n in events) < 2
    ):
        raise RuntimeError("missing denial or suppressed retry")
    if case in ("denied", "unhealthy", "stall") and not any(
        n == "A" for _, n in events
    ):
        raise RuntimeError("missing A request")
    if case == "dns" and PORTS["A"] in ports:
        raise RuntimeError("name unexpectedly resolved")


def main():
    run.ipv6 = run.tls = False
    run.vol = str(uuid.uuid4())
    with open("disk.raw", "xb") as f:
        f.truncate(96 * 1024 * 1024)
    files = {
        "prepare": Path("/lab/prepare").read_bytes(),
        "uuid": run.vol.encode(),
        "success": Path("/lab/server").read_bytes(),
        "fixture-key": b"lab-only",
        **HOSTS,
    }
    for name, host, file in (
        ("A", "a.test", "binding"),
        ("B", "10.0.2.2", "binding-b"),
    ):
        url = f"http://{host}:{PORTS[name]}/d/{name}"
        files[file] = json.dumps(dict(url=url, thp=keys(name))).encode()
    keys("replacement")
    keys("rotated")
    for key in Path("A").glob("*.jwk"):
        (Path("rotated") / ("." + key.name)).write_bytes(key.read_bytes())
    run.archive(files)
    trial("prepare")
    for case in sys.argv[1:] or [
        c for c in CASES if CASES[c][1] != "silent" and c != "timeout"
    ]:
        trial(case)


with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    main()
