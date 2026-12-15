"""Audit only the disposable RFC-010 image. Write evidence outside the checkout."""

import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


out = Path(sys.argv[1]).resolve()
out.mkdir(mode=0o700)
image = subprocess.check_output(
    ["podman", "image", "inspect", "localhost/tg-rfc010", "--format", "{{.Id}}"],
    text=True,
).strip()
(out / "image-id").write_text(image + "\n")
offline = ["podman", "run", "--rm", "--network=none", "--read-only", image]
fmt = "${Package}\\t${Version}\\t${Architecture}\\t${source:Package}\\t${source:Version}\\n"
rows = sorted(
    line.split("\t")
    for line in subprocess.check_output(
        [*offline, "dpkg-query", "-W", "-f=" + fmt], text=True
    ).splitlines()
)
with (out / "notices.tar").open("wb") as stream:
    run(
        *offline,
        "tar",
        "-chf",
        "-",
        "-C",
        "/usr/share",
        "common-licenses",
        *(f"doc/{row[0]}/copyright" for row in rows),
        stdout=stream,
    )
archive = out / "image.tar"
run("podman", "save", "-o", archive, image)
sbom = out / "image.spdx.json"
run(
    "syft",
    "scan",
    f"docker-archive:{archive}",
    "-o",
    f"spdx-json={sbom}",
    env={**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"},
)
packages = json.loads(sbom.read_text())["packages"]
licenses = {
    (p["name"], p["versionInfo"]): p["licenseDeclared"]
    for p in packages
    if any(
        r["referenceLocator"].startswith("pkg:deb/") for r in p.get("externalRefs", [])
    )
}
if len(rows) != len(licenses):
    raise SystemExit("Check dpkg/SBOM coverage")

# A fresh, throwaway writable layer: no change to the scanned filesystem.
source_probe = """
sed -i 's/^Types: deb$/Types: deb-src/' /etc/apt/sources.list.d/debian.sources
apt-get update -o APT::Update::Error-Mode=any >&2
cd /tmp
apt-get source --download-only --only-source tang=15-2 jose=14-2 \
    jansson=2.14-2 http-parser=2.9.4-6 >&2
sha256sum ./*.dsc ./*.tar.* >&2
apt-cache showsrc --only-source "$@" |
    awk '/^Package: / {p=$2} /^Version: / {print p, $2}'
"""
with (out / "source.log").open("w") as log:
    index = subprocess.check_output(
        [
            "podman",
            "run",
            "--rm",
            "--user=0",
            image,
            "sh",
            "-ec",
            source_probe,
            "probe",
            *sorted({row[3] for row in rows}),
        ],
        text=True,
        stderr=log,
    )
available = set(index.splitlines())
missing = set()
with tarfile.open(out / "notices.tar") as notices, (out / "inventory.tsv").open(
    "w"
) as f:
    writer = csv.writer(f, delimiter="\t", lineterminator="\n")
    writer.writerow(
        [
            "binary",
            "version",
            "arch",
            "source",
            "source_version",
            "indexed",
            "copyright_sha256",
            "syft_declared_unreviewed",
        ]
    )
    for row in rows:
        name, version, _, source, revision = row
        notice = notices.extractfile(f"doc/{name}/copyright").read()
        if not notice:
            raise SystemExit(f"Empty copyright: {name}")
        key = f"{source} {revision}"
        if key not in available:
            missing.add(key)
        writer.writerow(
            [
                *row,
                key in available,
                hashlib.sha256(notice).hexdigest(),
                licenses[name, version],
            ]
        )
print(image, len(rows), "binaries;", len({tuple(r[3:]) for r in rows}), "sources")
print("Not in current source indexes:", sorted(missing))
print("NOASSERTION:", sorted(k[0] for k, v in licenses.items() if v == "NOASSERTION"))
