"""Rootless controller for disposable Fedora boots. Run from the repository root."""

import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
RFC = HERE.parent / "RFC-006"
BASE = ["--pull=never", "--cap-drop=ALL", "--security-opt=no-new-privileges"]
USER = ["--userns=keep-id:uid=10001,gid=10001"]
MODES = ("root", "early", "mixed", "late", "ipv6", "tls", "missing", "expired", "mismatch",
         "renew", "denied", "offline", "short", "insufficient", "no-network", "hostonly",
         "separate", "delayed", "crypttab-only", "ipv6-native", "ipv6-ready", "auto-network", "default-image")


def pod(*args, **kwargs):
    return sp.check_output(["podman", *args], **kwargs)


def build(lab, edition):
    source = "localhost/rfc006-fedora45" if edition == "base" else "localhost/tg141-" + edition
    sp.run(["go", "build", "-o", lab / "server", "server.go"], cwd=RFC,
           env=dict(os.environ, CGO_ENABLED="0"), check=True)
    sp.run(["podman", "run", "--rm", "--pull=never", "--network=none",
            "--tmpfs", "/var/tmp:exec,size=1g", "-v", f"{lab}:/out:Z",
            "-v", f"{HERE}/build:/build:ro,z", source,
            "bash", "/build"], check=True)


def trial(lab, root, image, mode):
    name = "fedora-" + root.name
    runner = name + "-runner"
    install = root / "install"
    install.mkdir()
    pin = json.loads(pod("run", "--rm", *BASE, *USER, "--network=none", "-v",
                         f"{install}:/install:Z", "-w", "/install", image, "init", "--json"))["instance_id"]
    config = install / "config.yaml"
    lifetime = ", grant_lifetime: 15s" if mode == "short" else ""
    config.write_text("""version: 1
recovery:
  listen: ":19091"
policies:
  automatic: {approval: {mode: none}}
  manual: {approval: {mode: required%s}}
""" % lifetime)

    def ctl(*args):
        return json.loads(pod("exec", name, "tangguardctl", "device", *args, "--json"))

    print("Trial:", mode, flush=True)
    pod("run", "-d", "--name", runner, *BASE, "--network=none",
        "--sysctl", "net.ipv4.ip_unprivileged_port_start=0",
        "--tmpfs", "/tmp:size=2g", "-v", f"{lab}:/lab:ro,z", "-v", f"{HERE}:/src:ro,z",
        "-v", f"{RFC}/peers.py:/rfc/peers.py:ro,z",
        "--entrypoint", "sleep", "localhost/rfc006-runner", "infinity")
    try:
        pod("run", "-d", "--name", name, *BASE, *USER, "--network=container:" + runner,
            "--read-only", "--read-only-tmpfs=false", "--tmpfs", "/run:rw,noexec,nosuid,nodev,size=1m,tmpcopyup",
            "-v", f"{install}/data:/var/lib/tangguard:Z", "-v", f"{config}:/etc/tangguard/config.yaml:ro,Z",
            "-e", "TANGGUARD_INSTANCE_ID=" + pin, "-e", "TANGGUARD_PUBLIC_URL=http://10.0.2.2:19090", image)
        for _ in range(25):
            try:
                if json.loads(pod("exec", name, "tangguardctl", "status", "--json",
                                  stderr=sp.DEVNULL))["recovery_ready"]:
                    break
            except sp.CalledProcessError:
                pass
            time.sleep(.2)
        else:
            raise RuntimeError("service not ready")
        count = 2 if mode in ("mixed", "early", "short", "crypttab-only") else 1
        devices = ["client", "data"] if mode == "separate" else ["client"]
        bindings = [ctl("create", device, "--volumes", str(count), "--policy", "automatic",
                        "--allow-source", "127.0.0.1/32")["binding"]["config"] for device in devices]
        guest = ["podman", "exec", "-i", runner, "python3", "-Bu", "/src/guest.py", mode]
        with sp.Popen(guest, stdin=sp.PIPE, stdout=sp.PIPE, text=True) as proc:
            try:
                print(json.dumps(bindings), file=proc.stdin, flush=True)
                for line in proc.stdout:
                    print(line.rstrip(), flush=True)
                    if line.strip() == "READY":
                        for device in devices:
                            ctl("set", device, "--policy", "manual")
                        print("start", file=proc.stdin, flush=True)
                    if line.startswith("PENDING "):
                        device = devices[int(line.split()[1])]
                        row, = ctl("requests", "list", device)["requests"]
                        if row["source"] != "127.0.0.1" or row["status"] != "pending" or row["volumes"] != count:
                            raise RuntimeError("unexpected request")
                        action = "deny" if mode == "denied" else "approve"
                        result, = ctl("requests", action, device, row["id"])["requests"]
                        if action == "deny":
                            if result["status"] != "denied":
                                raise RuntimeError("expected denial")
                        elif result["remaining"] != count:
                            raise RuntimeError("unexpected budget")
                        if mode == "denied":
                            pod("exec", runner, "touch", "/tmp/denied")
                if proc.wait():
                    raise RuntimeError("trial failed")
                remaining = ctl("requests", "list")["requests"]
                expected = {"denied": ["denied"], "insufficient": ["pending"], "short": ["pending"]}
                if [r["status"] for r in remaining] != expected.get(mode, []):
                    raise RuntimeError("boot failed or unused permits")
            finally:
                if proc.poll() is None:
                    proc.kill()
    finally:
        for container, timeout in ((name, "10"), (runner, "0")):
            sp.run(["podman", "rm", "-f", "-t", timeout, "--ignore", container], check=True, stdout=sp.DEVNULL)


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) < 4 or sys.argv[1] not in ("base", "server", "workstation") or not set(sys.argv[3:]) <= set(MODES):
        sys.exit("lab.py base|server|workstation IMAGE CASE...; choose from: " + " ".join(MODES))
    edition, image, *modes = sys.argv[1:]
    with tempfile.TemporaryDirectory() as work:
        lab = Path(work)
        build(lab, edition)
        for mode in modes:
            with tempfile.TemporaryDirectory() as tmp:
                trial(lab, Path(tmp), image, mode)
