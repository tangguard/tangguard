"""Frozen Debian 13 historical retrieval experiment. No production trust decisions."""

import argparse
from datetime import datetime, timezone
from email.parser import Parser
from email.utils import parsedate_to_datetime
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import subprocess
import tempfile

BASE = "docker.io/library/debian@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d"
HOST = "https://snapshot.debian.org"
# Candidate timestamps from descriptor first_seen, then +7 days for base-files.
# Pins keep a replay tied to the same historical evidence even without Valid-Until.
CASES = [
    (
        "base-files",
        "13.8+deb13u5",
        "debian",
        [
            (
                "20260511T024057Z",
                "7592e4ccb4658a58bfe485d3356b3c983bf8ccff7fca1f6091e4d4296284ed18",
            ),
            (
                "20260518T024057Z",
                "71f2c66148e9e10b4a0c100985b28734704f61efca350519b09bb3a0aad4c771",
            ),
        ],
    ),
    (
        "openssl",
        "3.5.5-1~deb13u2",
        "debian-security",
        [
            (
                "20260407T211519Z",
                "7cbebfea8613abe6acb52275d43ec58c4ae7624d3fc0f19aaece29ff354ecb85",
            ),
        ],
    ),
]


def require(ok, label):
    if not ok:
        raise ValueError(label)


def download(url, output):
    subprocess.run(
        [
            "curl",
            "--proto",
            "=https",
            "-fsSL",
            "--retry",
            "2",
            "--max-time",
            "180",
            "-o",
            str(output),
            url,
        ],
        check=True,
    )


def discover(name, version, archive):
    # Discovery hints only. Never use API hashes as an authenticity check.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "response.json"
        download(f"{HOST}/mr/package/{name}/{version}/srcfiles?fileinfo=1", path)
        info = json.loads(path.read_bytes())["fileinfo"]
    return {
        f["first_seen"]
        for group in info.values()
        for f in group
        if f["archive_name"] == archive and f["name"].endswith(".dsc")
    }


def cached(root, offline, url, sha, size=None):
    require(re.fullmatch("[0-9a-f]{64}", sha), "invalid SHA-256")
    target = root / sha
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        path = target
        if not target.exists():
            require(not offline, f"offline cache miss: {sha}")
            path = Path(tmp) / "download"
            download(url, path)
        require(not path.is_symlink() and path.is_file(), "unsafe cache entry")
        require(size is None or path.stat().st_size == size, f"size mismatch: {sha}")
        with path.open("rb") as stream:
            require(
                hashlib.file_digest(stream, "sha256").hexdigest() == sha, f"hash mismatch: {sha}"
            )
        if path != target:
            path.replace(target)
    return target


def authenticate(data, security):
    key = "trixie-security-automatic" if security else "trixie-automatic"
    # Read sqv's authenticated output only on successful exit. No host mounts.
    return subprocess.check_output(
        [
            "podman",
            "run",
            "--rm",
            "-i",
            "--pull=never",
            "--network=none",
            "--userns=keep-id",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            BASE,
            "sh",
            "-ec",
            'cat > /tmp/in; sqv --keyring="$1" --output=/tmp/out --cleartext /tmp/in >&2; cat /tmp/out',
            "verify",
            f"/usr/share/keyrings/debian-archive-{key}.pgp",
        ],
        input=data,
    ).decode()


def checksums(field):
    result = {}
    for row in field.strip().splitlines():
        sha, size, name = row.split()
        require(name not in result, "duplicate checksum")
        result[name] = (sha, int(size))
    return result


def candidate(root, offline, archive, stamp, pin, name, version):
    security = archive == "debian-security"
    suite = "trixie-security" if security else "trixie"
    url = f"{HOST}/archive/{archive}/{stamp}"
    dist = f"{url}/dists/{suite}"
    signed = cached(root, offline, f"{dist}/InRelease", pin)
    release = Parser().parsestr(authenticate(signed.read_bytes(), security))
    require(release["Origin"] == "Debian" and release["Codename"] == suite, "wrong origin")
    when = datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    require(parsedate_to_datetime(release["Date"]) <= when, "future release")
    if security or release["Valid-Until"]:
        require(
            release["Valid-Until"] and when <= parsedate_to_datetime(release["Valid-Until"]),
            "expired at snapshot time",
        )
    index = "main/source/Sources.xz"
    sha, size = checksums(release["SHA256"])[index]
    path = cached(root, offline, f"{dist}/{index}", sha, size)
    with lzma.open(path, "rt") as stream:
        for stanza in stream.read().split("\n\n"):
            if stanza.startswith(f"Package: {name}\n"):
                package = Parser().parsestr(stanza)
                if package["Version"] == version:
                    return url, package
    return None


def run(root, offline):
    for name, version, archive, attempts in CASES:
        if not offline:
            require(attempts[0][0] in discover(name, version, archive), "discovery changed")
        for stamp, pin in attempts:
            result = candidate(root, offline, archive, stamp, pin, name, version)
            if result:
                break
            print(name, stamp, "exact revision absent")
        else:
            raise ValueError("no authenticated revision")
        url, package = result
        directory = package["Directory"]
        require(
            re.fullmatch(r"pool/(updates/)?main/[a-z0-9]+/[a-z0-9+-]+", directory),
            "unexpected pool",
        )
        files = checksums(package["Checksums-Sha256"])
        paths = {}
        for filename, (sha, size) in files.items():
            require(re.fullmatch(r"[a-z0-9][a-zA-Z0-9_.+~-]*", filename), "unsafe filename")
            paths[filename] = cached(root, offline, f"{url}/{directory}/{filename}", sha, size)
        (dsc,) = [f for f in files if f.endswith(".dsc")]
        text = paths[dsc].read_text()
        if text.startswith("-----BEGIN PGP SIGNED MESSAGE-----"):
            text = text.split("\n\n", 1)[1]
        descriptor = Parser().parsestr(text)
        require(
            (descriptor["Source"], descriptor["Version"]) == (name, version), "wrong descriptor"
        )
        require(
            checksums(descriptor["Checksums-Sha256"])
            == {k: v for k, v in files.items() if k != dsc},
            "descriptor payload mismatch",
        )
        print(
            name,
            version,
            stamp,
            len(files),
            "files",
            sum(size for _, size in files.values()),
            "bytes",
        )


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    args.add_argument("cache", type=Path)
    args.add_argument("--offline", action="store_true")
    options = args.parse_args()
    os.umask(0o077)
    options.cache.mkdir(exist_ok=True)
    require(
        os.getuid() and not options.cache.stat().st_mode & 0o077, "use a private cache as non-root"
    )
    run(options.cache, options.offline)
