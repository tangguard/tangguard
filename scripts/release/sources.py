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


def embedded(report):
    return {
        (source["name"], source["version"])
        for p in report["packages"]
        for source in (*p["built_using"], *p["static_built_using"])
    }


def requests(report):
    pairs = {(p["source"]["name"], p["source"]["version"]) for p in report["packages"]}
    pairs.update(embedded(report))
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


def checksums(hashes):
    return "".join(f"{sha}  {name}\n" for name, sha in sorted(hashes.items())).encode()


def embedded_notices(archive, report):
    """Read only regular copyright files from the verified Debian packaging archives."""
    texts = [f"Embedded Debian sources for {report['image']['digest']}\n".encode()]
    for name, version in sorted(embedded(report)):
        # Debian filenames omit the epoch. Require the reviewed non-native layout.
        path = f"{name}_{version.split(':')[-1]}.debian.tar.xz"
        with tarfile.open(fileobj=archive.extractfile(path), mode="r:xz") as packaging:
            matches = [m for m in packaging if m.name == "debian/copyright"]
            check(len(matches) == 1, f"missing or duplicate copyright: {path}")
            member = matches[0]
            check(member.isfile() and 0 < member.size <= 8 * 1024**2, f"invalid copyright: {path}")
            data = packaging.extractfile(member).read()
            check(data.strip(), f"empty copyright: {path}")
            texts.extend([f"\n=== {name} (= {version}) ===\n\n".encode(), data, b"\n"])
    return b"".join(texts)


def verify(archive, pairs, *, image=None):
    """APT authenticated the descriptors. Cross-check all their payloads, including shared originals."""
    actual, required, found = {}, {}, set()
    metadata = {}
    for member in archive:
        name = member.name
        if image is not None and name in ("IMAGE", "SHA256SUMS"):
            check(member.isfile() and name not in metadata, "invalid source metadata")
            metadata[name] = member
            continue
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
    hashes = {name: sha for name, (sha, _) in actual.items()}
    if image is not None:
        identity = (image + "\n").encode()
        hashes["IMAGE"] = hashlib.sha256(identity).hexdigest()
        for key, expected in (("IMAGE", identity), ("SHA256SUMS", checksums(hashes))):
            check(
                key in metadata and metadata[key].size == len(expected)
                and archive.extractfile(metadata[key]).read() == expected,
                f"incorrect source archive {key}",
            )
    return hashes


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
            for name, data in [("IMAGE", image), ("SHA256SUMS", checksums(hashes))]:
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
