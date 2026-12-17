"""Compare public dependency metadata with reviewed observations, never install packages."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import urllib.request

BASE = "docker.io/library/debian:trixie-slim@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d"
BASELINE = Path(__file__).resolve().parents[1] / ".github/native-watch.json"
PACKAGES = {
    "tang-common": "tang", "jose": "jose", "libjose0": "jose",
    "libhttp-parser2.9": "http-parser", "libjansson4": "jansson",
    "libsqlite3-0": "sqlite3", "libssl3t64": "openssl", "libc6": "glibc",
    "adduser": "adduser", "passwd": "shadow", "libzstd1": "libzstd", "zlib1g": "zlib",
}


def candidates():
    # The pinned parent is AMD64. Fetch both signed indexes without emulation.
    engine = shutil.which("docker") or shutil.which("podman")
    if not engine:
        raise RuntimeError("Docker or Podman required")
    script = """
        dpkg --add-architecture arm64
        apt-get -o Acquire::Retries=2 -o APT::Update::Error-Mode=any update -qq >&2
        for package do
            apt-cache policy "$package" | awk '/Candidate:/ {print $2}'
        done
    """
    names = [f"{p}:{arch}" for p in PACKAGES
             for arch in (["all"] if p == "adduser" else ["amd64", "arm64"])]
    versions = subprocess.check_output(
        [engine, "run", "--rm", "--platform=linux/amd64", BASE, "sh", "-ec",
         script, "watch", *names], text=True, timeout=300
    ).splitlines()
    if len(versions) != len(names) or any(not v or v == "(none)" for v in versions):
        raise RuntimeError("Incomplete Debian candidate data")
    return dict(zip(names, versions, strict=True))


def advisories(data, private):
    observed = {}
    for source in sorted(set(PACKAGES.values())):
        active = {}
        found = False
        for key, entry in data[source].items():
            release = entry["releases"].get("trixie")
            if not release:
                continue
            found = True
            if release["status"] != "resolved":
                active[key] = {k: release.get(k) for k in
                               ("status", "urgency", "fixed_version", "nodsa", "nodsa_reason")}
        if not found:
            raise RuntimeError("Incomplete Debian security data")
        if private and active:
            print(source, json.dumps(active, sort_keys=True), file=sys.stderr)
        digest = hashlib.sha256(json.dumps(active, sort_keys=True).encode()).hexdigest()
        observed[source] = {"count": len(active), "sha256": digest}
    return observed


def observe(private):
    versions = candidates()
    with urllib.request.urlopen("https://security-tracker.debian.org/tracker/data/json",
                                timeout=90) as response:
        security = advisories(json.load(response), private)
    releases = {}
    for repo in ("tang", "jose"):
        url = f"https://api.github.com/repos/latchset/{repo}/releases/latest"
        headers = {}
        if os.getenv("GH_TOKEN"):
            headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers),
                                    timeout=30) as response:
            tag = json.load(response)["tag_name"]
        if not isinstance(tag, str) or not tag:
            raise RuntimeError("Missing upstream release")
        releases[repo] = tag
    return {"debian": versions, "tracker": security, "upstream": releases}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", action="store_true", help="local review only")
    args = parser.parse_args()
    if args.report and os.getenv("GITHUB_ACTIONS"):
        parser.error("Private reports must run locally")
    current = observe(args.report)
    if args.report:
        print(json.dumps(current, indent=2, sort_keys=True))
    elif current != json.loads(BASELINE.read_text()):
        sys.exit("Dependency observations changed. Review privately per docs/native-monitoring.md.")
    else:
        print("No changes to monitored observations. This is not a vulnerability assessment.")
