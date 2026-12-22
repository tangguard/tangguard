"""Run inside the isolated QEMU runner only."""

import http.client
import http.server
import json
import os
from pathlib import Path
import selectors
import socket
import ssl
import subprocess as sp
import sys
import threading
import time
import uuid

import transport

sys.path.insert(0, "/rfc")
from peers import sources

BUNDLE = "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
NEGATIVE_TLS = ("missing", "expired", "mismatch")
FALLBACK = ("denied", "offline", "no-network", "insufficient", "short")


class Server(http.server.ThreadingHTTPServer):
    context = None
    failures = 0
    empty = 0

    def get_request(self):
        sock, peer = super().get_request()
        if self.context:
            sock.settimeout(4)
            try:
                sock = self.context.wrap_socket(sock, server_side=True)
            except ssl.SSLError:
                self.failures += 1
                raise
        return sock, peer


class IPv6Server(Server):
    address_family = socket.AF_INET6


class Proxy(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def handle(self):
        super().handle()
        # libcurl can complete TLS before rejecting the peer. Count a
        # client close without an HTTP request separately from a TLS alert.
        if self.server.context and getattr(self, "raw_requestline", None) == b"":
            self.server.empty += 1

    def do_GET(self):
        conn = http.client.HTTPConnection("127.0.0.1", 19091, timeout=10)
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.command == "POST":
            conn.request("POST", self.path, body, {"Content-Type": self.headers["Content-Type"]})
        else:
            conn.request("GET", self.path)
        res = conn.getresponse()
        data = res.read()
        conn.close()
        # Match the worker contract and emit only local constants. Pending
        # decisions and other errors have no representation or media type.
        media = "application/jwk+json" if self.command == "POST" else "application/jose+json"
        expected = [media] if res.status == 200 else []
        if res.headers.get_all("Content-Type", []) != expected or (res.status != 200 and data):
            self.send_error(502)
            return
        if mode == "short" and self.command == "POST" and res.status == 200:
            time.sleep(16)
        self.send_response(res.status)
        if res.status == 200:
            self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        if self.command == "GET":
            print("GET", res.status)
        if self.command == "POST":
            posts.append(res.status)
            print("POST", res.status)
            if res.status == 403:
                for index, config in enumerate(bindings):
                    if config["url"].endswith(self.path.split("/rec/")[0]) and index not in announced:
                        announced.add(index)
                        print("PENDING", index)

    do_POST = do_GET


def archive(prep, files):
    with open("boot.img", "wb") as archive:
        archive.write(Path("/lab/initrd").read_bytes())
        archive.write(bytes(-archive.tell() % 4))
    if files:
        tree = Path("prepare" if prep else "measure")
        tree.mkdir()
        for name, content in files.items():
            path = tree / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            path.chmod(0o755)
        names = sorted(str(p.relative_to(tree)) for p in tree.rglob("*"))
        with open("boot.img", "ab") as archive:
            sp.run(["cpio", "-o", "-H", "newc", "--quiet"], cwd=tree, stdout=archive,
                   input=("\n".join(names) + "\n").encode(), check=True)


def boot(prep, files, cmd):
    archive(prep, files)
    args = ["qemu-system-x86_64", "-accel", "tcg", "-cpu", "max", "-smp", "2", "-m", "1536",
            "-nodefaults", "-display", "none", "-serial", "stdio", "-no-reboot",
            "-kernel", "/lab/kernel", "-initrd", "boot.img", "-append",
            "console=ttyS0 net.ifnames=0 panic=-1 random.trust_cpu=on systemd.firstboot=off " + cmd,
            "-netdev", "user,id=n", "-device", "virtio-net-pci,netdev=n"]
    for disk in ("vda", "vdb", "vdc") if prep else ("vda", "vdb"):
        path = "/lab/root.tar,readonly=on" if disk == "vdc" else disk + ".raw"
        args += ["-drive", f"if=none,id={disk},format=raw,file={path}",
                 "-device", f"virtio-blk-pci,drive={disk},serial=LAB-{disk}-DISPOSABLE"]
    if not prep:
        args.append("-snapshot")
        if mode.startswith("ipv6"):
            args += ["-object", "filter-dump,id=trace,netdev=n,file=headers.pcap,maxlen=58"]
        if mode == "expired":
            args += ["-rtc", "base=2037-01-01"]
    marker = b"LAB PREPARED" if prep else b"LAB MULTIUSER VERIFIED"
    buf = bytearray()
    start = time.monotonic()
    sent = False
    with sp.Popen(args, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.STDOUT) as proc:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ)
                while time.monotonic() - start < 160:
                    elapsed = time.monotonic() - start
                    if not prep and not sent and (
                        (mode == "denied" and Path("denied").exists())
                        or (mode in ("offline", "no-network") and elapsed > 38)
                        or (mode in ("insufficient", "short") and 200 in posts and posts[-1] == 403)
                    ):
                        proc.stdin.write(b"lab-only\n")
                        proc.stdin.flush()
                        sent = True
                        print("Manual fallback")
                    if not prep and mode in NEGATIVE_TLS and rejected():
                        if posts:
                            raise RuntimeError("unexpected recovery POST")
                        print("TLS alerts:", server.failures, "empty connections:", server.empty, "no POST")
                        return
                    if not sel.select(.25):
                        continue
                    chunk = os.read(proc.stdout.fileno(), 8192)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if marker in buf:
                        if not prep and mode == "hostonly" and b"LAB HOSTONLY NEEDNET" not in buf:
                            raise RuntimeError("missing Clevis cmdline")
                        if not prep and mode == "default-image" and b"LAB DEFAULT NO NEEDNET" not in buf:
                            raise RuntimeError("unexpected default initramfs")
                        if not prep and mode in FALLBACK and not sent:
                            raise RuntimeError("unexpected automatic unlock")
                        print(marker.decode(), round(time.monotonic() - start, 1))
                        return
                    if b"Kernel panic" in buf or b"Entering emergency mode" in buf or b"LAB PROBE FAILED" in buf:
                        break
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            if not prep and mode.startswith("ipv6"):
                peers = sources(True)
                print("IPv6 lab peers", peers)
                if peers != [("fec0::15", 19090)]:
                    raise RuntimeError("unexpected IPv6 guest source")
    if not prep:
        for line in buf.splitlines():
            if b"FAILED" in line or b"Dependency failed" in line or b"LAB " in line or b"dracut[" in line:
                print(line.decode(errors="replace")[:160])
    raise RuntimeError("boot marker missing")


def rejected():
    return server.failures or (mode in ("expired", "mismatch") and server.empty >= 2)


os.chdir("/tmp")
mode = sys.argv[1]
bindings = json.loads(input())
binding = bindings[0]
announced = set()
posts = []
tls = mode in NEGATIVE_TLS or mode in ("tls", "renew")
server = IPv6Server(("::1", 19090), Proxy) if mode.startswith("ipv6") else Server(("127.0.0.1", 19090), Proxy)
if tls:
    transport.dns()
    transport.authority()
    server.context = transport.certificate("tang.test")
    binding["url"] = binding["url"].replace("http://10.0.2.2", "https://tang.test")
if mode.startswith("ipv6"):
    binding["url"] = binding["url"].replace("10.0.2.2", "[fec0::2]")
threading.Thread(target=server.serve_forever, daemon=True).start()
root, data = str(uuid.uuid4()), str(uuid.uuid4())
for disk, size in (("vda", 768), ("vdb", 96)):
    with open(disk + ".raw", "xb") as f:
        f.truncate(size * 1024**2)
files = {name: Path("/src", name).read_bytes() for name in ("prepare", "verify", "verify.service")}
files.update({"vda": root.encode(), "vdb": data.encode(), "fixture-key": b"lab-only",
              "binding-vda": json.dumps(binding).encode(), "binding-vdb": json.dumps(bindings[-1]).encode(),
              "success": Path("/lab/server").read_bytes()})
crypttab = f"luks-{root} UUID={root} none x-initrd.attach\n"
cmd = f"root=/dev/mapper/luks-{root} rd.luks.uuid=luks-{root} rd.neednet=1"
if tls:
    files[BUNDLE] = Path("/lab/bundle").read_bytes() + Path("ca.pem").read_bytes()
    cmd += " ip=dhcp nameserver=10.0.2.2"
if mode.startswith("ipv6"):
    cmd += " ip=[fec0::15]::[fec0::2]:64::eth0:none"
if mode in ("no-network", "auto-network"):
    cmd = cmd.removesuffix(" rd.neednet=1")
if mode in ("hostonly", "default-image"):
    files["probe"] = mode.encode()
fstab = ""
if mode == "late":
    files["plain"] = b"1"
    cmd = "root=/dev/vda"
    crypttab = ""
if mode in ("early", "mixed", "late", "insufficient", "short", "separate", "crypttab-only"):
    early = mode == "early"
    crypttab += f"luks-{data} UUID={data} none " + ("x-initrd.attach" if early else "_netdev") + "\n"
    options = "defaults" if early or mode == "crypttab-only" else "_netdev"
    fstab = f"/dev/mapper/luks-{data} /data ext4 {options} 0 0\n"
    if early:
        cmd += f" rd.luks.uuid=luks-{data}"
files.update(crypttab=crypttab.encode(), fstab=fstab.encode())
boot(True, files, "rdinit=/prepare fedoralab.provision=1")
posts.clear()
server.failures = server.empty = 0
if mode in ("offline", "delayed"):
    server.shutdown()
    server.server_close()
    if mode == "delayed":
        def resume():
            Server(("127.0.0.1", 19090), Proxy).serve_forever()
        timer = threading.Timer(35, resume)
        timer.daemon = True
        timer.start()
print("READY")
if input() != "start":
    raise RuntimeError("missing controller")
if mode in ("mismatch", "renew"):
    server.context = transport.certificate("wrong.test" if mode == "mismatch" else "tang.test")
measured = {BUNDLE: files[BUNDLE]} if tls and mode != "missing" else {}
if mode in ("auto-network", "ipv6"):
    # Reproduce the two outputs of Clevis 25's hostonly_cmdline branch.
    measured["etc/cmdline.d/99clevis-pin-tang.conf"] = b"rd.neednet=1\n"
    measured["usr/lib/systemd/system/clevis-luks-askpass.path.d/network-online.conf"] = (
        b"[Unit]\nAfter=network-online.target\nWants=network-online.target\n")
if mode == "ipv6-ready":
    measured["etc/systemd/system/clevis-luks-askpass.service.d/lab.conf"] = (
        b"[Service]\nExecStartPre=/wait-address\n")
    measured["wait-address"] = b"""#!/bin/bash
for _ in {1..100}; do
    if ip -6 addr show dev eth0 | grep 'inet6 fec0::15/64' | grep -qv tentative; then
        exit 0
    fi
    sleep .2
done
exit 1
"""
boot(False, measured, cmd + " rootfstype=ext4 rw")
if mode in NEGATIVE_TLS:
    if not rejected() or posts:
        raise RuntimeError("expected TLS refusal")
    sys.exit(0)
expected = 2 if mode in ("mixed", "early", "separate", "crypttab-only") else 1
if mode in ("offline", "no-network", "denied"):
    expected = 0
if posts.count(200) != expected:
    raise RuntimeError("unexpected successful forward count")
