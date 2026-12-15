"""Diskless host-side controller. All disks, keys and certificates are ephemeral."""

import contextlib
import json
import os
from pathlib import Path
import re
import selectors
import math
import statistics
import subprocess as sp
import sys
import tempfile
import time
import uuid
from peers import sources


def command(*args, **kw):
    return sp.check_output(args, **kw)


@contextlib.contextmanager
def gate(mode, seconds):
    with open("requests", "w") as log:
        p = sp.Popen(["/lab/server", mode, f"{seconds}s"], stdout=log, stderr=log)
        try:
            for _ in range(100):
                if "LAB ready" in Path("requests").read_text():
                    break
                time.sleep(0.02)
            else:
                raise RuntimeError("gate startup failed")
            yield
            if p.poll() is not None:
                raise RuntimeError("gate crashed")
        finally:
            p.terminate()
            p.wait()


def archive(files):
    with tempfile.TemporaryDirectory() as tmp:
        for name, data in files.items():
            path = Path(tmp, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o755)
        with open("boot.img", "wb") as out:
            out.write(Path("/lab/initrd").read_bytes())
            out.write(bytes(-out.tell() % 4))
            if files:
                out.write(
                    command(
                        "cpio",
                        "-o",
                        "-H",
                        "newc",
                        "--quiet",
                        cwd=tmp,
                        input=("\n".join(files) + "\n").encode(),
                    )
                )


def boot(prep, seconds, clock, manual=False, *, dual=False):
    root = f"root=/dev/mapper/luks-{vol} rd.luks.uuid=luks-{vol} rootfstype=ext4 rw"
    net = "rd.neednet=1 ip=10.0.2.15::10.0.2.2:255.255.255.0::eth0:none"
    if ipv6:
        net = "rd.neednet=1 ip=[fec0::15]::[fec0::2]:64::eth0:none"
    cmd = "rdinit=/prepare rfc006.provision=1" if prep else f"{root} {net}"
    args = [
        "qemu-system-x86_64",
        "-accel",
        "tcg",
        "-cpu",
        "max",
        "-smp",
        "2",
        "-m",
        "1536",
        "-nodefaults",
        "-display",
        "none",
        "-serial",
        "stdio",
        "-no-reboot",
        "-kernel",
        "/lab/kernel",
        "-initrd",
        "boot.img",
        "-append",
        "console=ttyS0 net.ifnames=0 panic=-1 random.trust_cpu=on " + cmd,
        "-drive",
        "if=none,id=lab,file=disk.raw,format=raw",
        "-device",
        "virtio-blk-pci,drive=lab,serial=RFC006-DISPOSABLE",
        "-netdev",
        "user,id=n",
        "-device",
        "virtio-net-pci,netdev=n",
        "-object",
        f"filter-dump,id=trace,netdev=n,file=headers.pcap,maxlen={58 if ipv6 else 48 if dual else 38}",
        "-rtc",
        f"base={clock}",
    ]
    if not prep:
        args.append("-snapshot")
    start = time.monotonic()
    buf = bytearray()
    sent = False
    with sp.Popen(args, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.STDOUT) as p:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout, selectors.EVENT_READ)
                while time.monotonic() - start < seconds:
                    if sel.select(0.25):
                        data = os.read(p.stdout.fileno(), 8192)
                        if not data:
                            break
                        buf.extend(data)
                    if (
                        manual
                        and not sent
                        and (
                            manual()
                            if callable(manual)
                            else b"LAB request rec" in Path("requests").read_bytes()
                        )
                    ):
                        p.stdin.write(b"lab-only\n")
                        p.stdin.flush()
                        sent = True
        finally:
            if p.poll() is None:
                p.kill()
    success = (b"LAB PREPARED" if prep else b"LAB ROOT MOUNTED") in buf
    if os.getenv("VERBOSE"):
        for line in buf.splitlines():
            if b"unpack" in line or b"initramfs" in line or b"LAB " in line:
                print(line.decode(errors="replace")[:200])
        print(buf.split(b"Kernel panic")[0][-1500:].decode(errors="replace"))
    print(
        "prepared" if prep else "root mounted",
        success,
        "elapsed",
        round(time.monotonic() - start, 1),
    )
    trace = [] if dual else None
    seen = sources(ipv6, trace)
    print("guest source and destination port", seen)
    if dual:
        if not seen or any(ip != "10.0.2.15" for ip, _ in seen):
            raise RuntimeError("unexpected guest source")
        return success, trace
    if seen != [("fec0::15" if ipv6 else "10.0.2.15", 19443 if tls else 19090)]:
        raise RuntimeError("unexpected source or transport")
    return success


def scenario(name):
    global ipv6, tls
    print("SCENARIO", name)
    profile, mode, delay = name.split(":")
    if profile not in (
        "http",
        "http-early",
        "http-late",
        "ipv6",
        "ipv6-native",
        "tls",
        "tls-missing",
        "tls-stale",
        "tls-early",
        "tls-late",
    ) or mode not in (
        "401",
        "403",
        "404",
        "429",
        "500",
        "503",
        "drop",
        "hold",
        "manual",
        "deny",
    ):
        raise ValueError(name)
    delay = int(delay)
    if delay < 0:
        raise ValueError(name)
    ipv6 = profile.startswith("ipv6")
    tls = profile.startswith("tls")
    address = "[fec0::2]" if ipv6 else "10.0.2.2"
    origin = f"https://{address}:19443" if tls else f"http://{address}:19090"
    binding = json.dumps(dict(url=origin + "/d/fixture", thp=thumb)).encode()
    trust = (
        {
            path: Path("cert.pem").read_bytes()
            for path in (
                "etc/ssl/certs/ca-certificates.crt",
                "etc/pki/tls/certs/ca-bundle.crt",
                "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
            )
        }
        if tls
        else {}
    )
    disk = Path("disk.raw")
    if not disk.exists() or Path("last").read_text() != origin:
        with disk.open("wb") as f:
            f.truncate(96 * 1024 * 1024)
        archive(
            {
                "prepare": Path("/lab/prepare").read_bytes(),
                "uuid": vol.encode(),
                "binding": binding,
                "wrong": binding.replace(thumb.encode(), b"A" * len(thumb)),
                "success": Path("/lab/server").read_bytes(),
                "fixture-key": b"lab-only",
                **trust,
            }
        )
        with gate("prepare", 0):
            prepared = boot(True, 70, "utc")
        print(Path("requests").read_text())
        if not prepared or Path("requests").read_text().count("LAB request rec") != 4:
            raise RuntimeError("provisioning failed")
        Path("last").write_text(origin)
    if profile == "tls-stale":
        trust = {path: Path("stale.pem").read_bytes() for path in trust}
    if profile == "ipv6":
        trust = {
            "etc/systemd/system/clevis-luks-askpass.service.d/lab.conf": b"[Service]\nExecStartPre=/wait-address\n",
            "wait-address": b"""#!/bin/bash
for _ in {1..100}; do
    if ip -6 addr show dev eth0 | grep 'inet6 fec0::15/64' | grep -qv tentative; then
        exit 0
    fi
    sleep .2
done
exit 1
""",
        }
    archive({} if profile == "tls-missing" else trust)
    clock = (
        "2021-01-01"
        if profile.endswith("early")
        else "2037-01-01" if profile.endswith("late") else "utc"
    )
    negative = profile in ("tls-missing", "tls-stale", "tls-early", "tls-late")
    manual = mode == "manual"
    deny = mode == "deny"
    with gate(
        "403" if manual or deny else mode, delay + 120 if manual or deny else delay
    ):
        success = boot(
            False, 35 if negative else delay if deny else delay + 65, clock, manual
        )
    log = Path("requests").read_text()
    times = [float(t) for t in re.findall(r"LAB request rec ([0-9.]+)", log)]
    gaps = sorted(b - a for a, b in zip(times, times[1:]))
    print(
        "attempts",
        len(times),
        "last",
        times[-1:] or None,
        "min/median/p95/max",
        (
            [
                round(x, 3)
                for x in (
                    gaps[0],
                    statistics.median(gaps),
                    gaps[math.ceil(0.95 * len(gaps)) - 1],
                    gaps[-1],
                )
            ]
            if gaps
            else []
        ),
    )
    print("requests", [s for s in log.splitlines() if s.startswith("LAB upstream")])
    if negative:
        print("TLS failures", log.count("TLS handshake error"))
        if (
            "TLS handshake error" not in log
            or "HTTP request to an HTTPS server" in log
            or times
        ):
            raise RuntimeError("missing evidence of TLS refusal")
    elif not times or (
        not manual and not deny and mode != "hold" and times[-1] < delay
    ):
        raise RuntimeError("missing timed request")
    if success == (negative or deny) or log.count("upstream rec 200") != int(
        not negative and not manual and not deny
    ):
        raise RuntimeError(f"unexpected result for {name}")


def main(tmp):
    global vol, thumb
    os.chdir(tmp)
    vol = str(uuid.uuid4())
    Path("keys").mkdir()
    for alg in ("ES512", "ECMR"):
        command(
            "jose",
            "jwk",
            "gen",
            "-i",
            json.dumps({"alg": alg}),
            "-o",
            f"keys/{alg}.jwk",
        )
    thumb = (
        command("jose", "jwk", "thp", "-i", "keys/ES512.jwk", "-a", "S256")
        .decode()
        .strip()
    )
    for label in ("cert", "stale"):
        command(
            "openssl",
            "req",
            "-new",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "10",
            "-subj",
            "/CN=lab",
            "-addext",
            "subjectAltName=IP:10.0.2.2",
            "-keyout",
            label + ".key",
            "-out",
            label + ".pem",
        )
    Path("cert.key").rename("key.pem")
    for name in sys.argv[1:] or ["http:403:5"]:
        scenario(name)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        main(tmp)
