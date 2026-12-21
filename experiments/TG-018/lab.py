"""Run from the host with rootless Podman. No host ports or block devices."""

import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
RFC = HERE.parent / "RFC-006"
BASE = ["--pull=never", "--cap-drop=ALL", "--security-opt=no-new-privileges"]
USER = ["--userns=keep-id:uid=10001,gid=10001"]


def pod(*args, **kwargs):
    return sp.check_output(["podman", *args], **kwargs)


def trial(root, distro, image, previous):
    name = "tg018-" + root.name
    runner = name + "-runner"
    lab = root / "lab"
    lab.mkdir()
    for path in [RFC / f for f in ("run.py", "prepare", "peers.py", "guest.sh")] + [HERE / "guest.py"]:
        shutil.copy(path, lab)
    sp.run(["go", "build", "-o", lab / "server", "server.go"], cwd=RFC,
           env=dict(os.environ, CGO_ENABLED="0"), check=True)
    sp.run(["podman", "run", "--rm", "--pull=never", "--network=none",
            "--tmpfs", "/var/tmp:exec,size=1g", "-v", f"{lab}:/out:Z",
            "localhost/rfc006-" + distro, "bash", "/out/guest.sh"], check=True)
    install = root / "install"
    install.mkdir()
    pin = json.loads(pod("run", "--rm", *BASE, *USER, "--network=none", "-v",
                         f"{install}:/install:Z", "-w", "/install", image, "init", "--json"))["instance_id"]
    config = install / "config.yaml"
    config.write_text("""version: 1
recovery:
  listen: ":19090"
policies:
  automatic: {approval: {mode: none}}
  manual: {approval: {mode: required}}
""")
    guest = ["podman", "exec", "-i", runner, "python3", "-u", "/lab/guest.py"]

    def ctl(*args):
        return pod("exec", name, "tangguardctl", "device", *args, "--json")

    def start(tag):
        pod("run", "-d", "--name", name, *BASE, *USER, "--network=container:" + runner,
            "--read-only", "--read-only-tmpfs=false", "--tmpfs", "/run:rw,noexec,nosuid,nodev,size=1m,tmpcopyup",
            "-v", f"{install}/data:/var/lib/tangguard:Z", "-v", f"{config}:/etc/tangguard/config.yaml:ro,Z",
            "-e", "TANGGUARD_INSTANCE_ID=" + pin, "-e", "TANGGUARD_PUBLIC_URL=http://10.0.2.2:19090", tag)
        for _ in range(25):
            try:
                if json.loads(pod("exec", name, "tangguardctl", "status", "--json",
                                  stderr=sp.DEVNULL))["recovery_ready"]:
                    return
            except sp.CalledProcessError:
                pass
            time.sleep(.2)
        raise RuntimeError("service not ready")

    def stop():
        pod("stop", name)
        if pod("inspect", "--format", "{{.State.ExitCode}}", name).strip() != b"0":
            raise RuntimeError("unclean service shutdown")
        pod("rm", name)

    def decision(action):
        print(action, flush=True)
        with sp.Popen([*guest, "denied" if action == "deny" else "approved"]) as boot:
            try:
                deadline = time.monotonic() + 85
                while boot.poll() is None and time.monotonic() < deadline:
                    rows = json.loads(ctl("requests", "list", "client"))["requests"]
                    if rows:
                        row, = rows
                        if row["status"] != "pending":
                            raise RuntimeError("unexpected request")
                        result, = json.loads(ctl("requests", action, "client", row["id"]))["requests"]
                        if action == "deny":
                            if result["status"] != "denied":
                                raise RuntimeError("missing denial")
                            time.sleep(3)
                            pod("exec", runner, "touch", "/tmp/manual")
                        elif result["actor"] != "local" or result["remaining"] != 1:
                            raise RuntimeError("missing local grant")
                        break
                    time.sleep(1)
                else:
                    raise RuntimeError("no pending request")
                if boot.wait(timeout=100):
                    raise RuntimeError("decision boot failed")
            finally:
                if boot.poll() is None:
                    boot.kill()

    def boot(mode):
        print(mode, flush=True)
        sp.run([*guest, mode], check=True, timeout=130)

    pod("run", "-d", "--name", runner, *BASE, "--network=none",
        "--tmpfs", "/tmp:size=1g", "-v", f"{lab}:/lab:ro,Z",
        "--entrypoint", "sleep", "localhost/rfc006-runner", "infinity")
    try:
        start(image)
        registration = ctl("create", "client", "--policy", "automatic", "--allow-source", "127.0.0.1/32")
        sp.run([*guest, "prepare"], input=registration, check=True, timeout=150)
        boot("automatic")
        ctl("policy", "set", "client", "--policy", "manual")
        decision("approve")
        if json.loads(ctl("requests", "list", "client"))["requests"]:
            raise RuntimeError("approval not consumed")
        decision("deny")
        stop()
        boot("refused")
        boot("silent")
        start(image)
        ctl("denials", "clear", "client", "--all")
        ctl("policy", "set", "client", "--policy", "automatic")
        stop()
        shutil.copytree(install, root / "backup")
        install.rename(root / "fenced")
        shutil.copytree(root / "backup", install)
        for tag in (image, previous, image):
            start(tag)
            boot("restored-" + tag)
            stop()
    finally:
        for container in (name, runner):
            sp.run(["podman", "rm", "-f", "--ignore", container], check=True)


if __name__ == "__main__":
    distro, image, previous = sys.argv[1:]
    if distro not in ("rocky9", "rocky10", "fedora45", "debian13"):
        sys.exit("unknown guest")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        trial(Path(tmp), distro, image, previous)
