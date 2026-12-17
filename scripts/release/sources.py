"""Download exact Debian sources with APT; verify the delivered archive offline."""

from datetime import datetime, timezone
from email.parser import BytesParser
import hashlib
import io
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from inventory import check, verified_inventory

# A fresh writable container, no mounts. Only the tar stream goes to stdout.
FETCH = r"""
set -eu
export LC_ALL=C
sed -i 's/^Types: deb$/Types: deb-src/' /etc/apt/sources.list.d/debian.sources
if [ -n "$1" ]; then
    options='[signed-by=/usr/share/keyrings/debian-archive-keyring.pgp check-valid-until=no]'
    echo "deb-src $options http://snapshot.debian.org/archive/debian/$1/ trixie main" > /etc/apt/sources.list
    echo "deb-src $options http://snapshot.debian.org/archive/debian-security/$1/ trixie-security main" >> /etc/apt/sources.list
fi
shift
apt-get update -o APT::Update::Error-Mode=any >&2
mkdir /tmp/sources
cd /tmp/sources
chown _apt .
apt-get source --download-only --only-source -o Acquire::Retries=3 "$@" >&2
tar --format=gnu --owner=0 --group=0 --mtime=@0 -cf - -- *
"""


def requests(report):
    pairs = {(p["source"]["name"], p["source"]["version"]) for p in report["packages"]}
    check(pairs, "no source revisions")
    for name, version in pairs:
        check(
            re.fullmatch(r"[a-z0-9][a-z0-9+.-]+", name)
            and re.fullmatch(r"[0-9][a-zA-Z0-9.+:~-]*", version),
            "invalid APT request",
        )
    return pairs


def fetch(engine, pairs, snapshot, output):
    if snapshot:
        when = datetime.strptime(snapshot, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        check(when <= datetime.now(timezone.utc), "snapshot must be in the past")
    (base,) = re.findall(
        r"^FROM (docker.io/library/debian:trixie-slim@sha256:[0-9a-f]{64}) AS runtime$",
        Path("Containerfile").read_text(),
        re.MULTILINE,
    )
    args = [f"{name}={version}" for name, version in sorted(pairs)]
    with output.open("wb") as stream:
        subprocess.run(
            [
                engine,
                "run",
                "--rm",
                "--security-opt=no-new-privileges",
                base,
                "sh",
                "-ec",
                FETCH,
                "sources",
                snapshot,
                *args,
            ],
            stdout=stream,
            check=True,
        )


def verify(archive, pairs):
    """APT authenticated the descriptors. Cross-check all their payloads, including shared originals."""
    actual, required, found = {}, {}, set()
    for member in archive:
        name = member.name
        check(
            member.isfile()
            and re.fullmatch(r"[a-z0-9][a-zA-Z0-9_.+~-]*", name)
            and name not in actual,
            f"unsafe or duplicate source file: {name}",
        )
        sha = hashlib.file_digest(archive.extractfile(member), "sha256").hexdigest()
        actual[name] = (sha, member.size)
        if not name.endswith(".dsc"):
            continue
        data = archive.extractfile(member).read()
        if data.startswith(b"-----BEGIN PGP SIGNED MESSAGE-----"):
            data = data.split(b"\n\n", 1)[1]
        fields = BytesParser().parsebytes(data, headersonly=True)
        pair = (fields["Source"], fields["Version"])
        check(pair in pairs and pair not in found, f"unexpected descriptor: {name}")
        found.add(pair)
        required[name] = actual[name]
        rows = (fields["Checksums-Sha256"] or "").strip().splitlines()
        check(rows, f"missing SHA-256 list: {name}")
        for row in rows:
            sha, size, payload = row.split()
            entry = (sha, int(size))
            check(
                not payload.endswith(".dsc") and required.setdefault(payload, entry) == entry,
                f"conflicting source file: {payload}",
            )
    check(pairs == found, f"missing source revisions: {sorted(pairs - found)}")
    check(actual == required, "missing, unexpected or corrupt source payload")
    return {name: sha for name, (sha, _) in actual.items()}


def collect(dest, engine, snapshot):
    output = dest / "debian-sources.tar"
    output.unlink(missing_ok=True)
    report = verified_inventory(dest)
    pairs = requests(report)
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        path = Path(tmp) / output.name
        fetch(engine, pairs, snapshot, path)
        with tarfile.open(path, "r:") as archive:
            hashes = verify(archive, pairs)
        with tarfile.open(path, "a") as archive:
            image = (report["image"]["digest"] + "\n").encode()
            hashes["IMAGE"] = hashlib.sha256(image).hexdigest()
            sums = "".join(f"{sha}  {name}\n" for name, sha in sorted(hashes.items()))
            for name, data in [("IMAGE", image), ("SHA256SUMS", sums.encode())]:
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        os.replace(path, output)
    print(output, len(pairs), "source revisions", report["image"]["digest"])


if __name__ == "__main__":
    os.umask(0o077)
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    try:
        collect(
            Path("dist") / ("linux-" + arch),
            sys.argv[1],
            os.getenv("TANGGUARD_DEBIAN_SNAPSHOT", ""),
        )
    except subprocess.CalledProcessError:
        sys.exit(
            "Debian collection failed. Check APT diagnostics. For unavailable revisions see docs/release.md."
        )
