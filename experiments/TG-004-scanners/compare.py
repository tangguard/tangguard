"""Reconcile private scanner outputs. Print counts, not vulnerability details."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from urllib.parse import parse_qs, urlsplit


def inventory():
    # Read individual members, never unpack arbitrary image paths into the host.
    # Record overwritten versions too. This is not a general layer merger.
    layers = []
    modules = set()
    with tarfile.open("image.tar") as archive:
        (manifest,) = json.load(archive.extractfile("manifest.json"))
        print("image config:", manifest["Config"])
        for layer in manifest["Layers"]:
            with tarfile.open(fileobj=archive.extractfile(layer)) as files:
                for member in files:
                    name = member.name.removeprefix("./")
                    if not member.isfile() or not (
                        "tangguard" in name or name == "usr/local/bin/entrypoint.sh"
                    ):
                        continue
                    content = files.extractfile(member).read()
                    layers.append((layer, name, hashlib.sha256(content).hexdigest()))
                    if name in ("usr/local/bin/tangguard", "usr/local/bin/tangguardctl"):
                        binary = Path(name).name
                        Path(binary).write_bytes(content)
                        build = subprocess.check_output(["go", "version", "-m", binary], text=True)
                        Path(binary + ".build").write_text(build)
                        for line in build.splitlines():
                            if line.startswith("\tdep\t"):
                                modules.add(tuple(line.split()[1:3]))
    Path("layers.json").write_text(json.dumps(layers, indent=2))
    if not modules or not any(name == "usr/libexec/tangguard-worker" for _, name, _ in layers):
        sys.exit("Incomplete application inventory")
    return modules


def sbom(tool, debs, modules):
    raw = Path(tool + ".json").read_text()
    doc = json.loads(raw)
    packages = {(p["name"], p.get("versionInfo")): p for p in doc["packages"]}
    matched = 0
    for (name, version), source in debs.items():
        pkg = packages.get((name, version))
        if not pkg:
            continue
        src, revision = source
        ref = next(
            r["referenceLocator"] for r in pkg["externalRefs"] if r["referenceType"] == "purl"
        )
        upstream = parse_qs(urlsplit(ref).query).get("upstream", [""])[0]
        if (
            source == (name, version)
            or upstream == f"{src}@{revision}"
            or (upstream == src and revision == version)
            or pkg.get("sourceInfo") == f"built package from: {src} {revision}"
        ):
            matched += 1
    print(
        tool,
        doc["spdxVersion"],
        "deb name/version",
        len(debs.keys() & packages.keys()),
        "source mapping",
        matched,
        "Go deps",
        len(modules & packages.keys()),
        "files",
        len(doc.get("files", [])),
        "launcher mentioned",
        "tangguard-worker" in raw,
    )


def matches(tool, kind):
    doc = json.loads(Path(f"{tool}-{kind}.json").read_text())
    if tool == "trivy":
        return {
            (p["PkgName"], p["VulnerabilityID"])
            for r in doc["Results"]
            for p in r.get("Vulnerabilities", [])
        }
    return {(m["artifact"]["name"], m["vulnerability"]["id"]) for m in doc["matches"]}


def main():
    os.umask(0o077)
    os.chdir(sys.argv[1])
    modules = inventory()
    debs = {}
    for line in Path("dpkg.tsv").read_text().splitlines():
        name, version, src, rev = line.split("\t")
        debs[name, version] = (src, rev)
    print("dpkg", len(debs), "source pairs", len(set(debs.values())), "Go deps", len(modules))
    for tool in ("syft", "trivy"):
        sbom(tool, debs, modules)
    control = ("libzstd1", "CVE-2026-124851")
    results = {}
    for tool in ("trivy", "grype"):
        base = matches(tool, "base")
        image = matches(tool, "image")
        results[tool] = image
        print(
            tool,
            "base to runtime",
            len(base),
            len(image),
            "SPDX replay differences",
            len(image ^ matches(tool, "spdx")),
            "backport recognized",
            control in base and control not in image,
        )
    tracker = json.loads(Path("debian.json").read_text())
    sources = {name: src for (name, _), (src, _) in debs.items()}
    for first, second in (("grype", "trivy"), ("trivy", "grype")):
        delta = results[first] - results[second]
        unique = {(sources.get(name), cve) for name, cve in delta}
        opened = sum(
            tracker.get(src, {}).get(cve, {}).get("releases", {}).get("trixie", {}).get("status")
            == "open"
            for src, cve in unique
        )
        print(
            first,
            "only: binary pairs",
            len(delta),
            "source pairs",
            len(unique),
            "Debian open",
            opened,
        )


if __name__ == "__main__":
    main()
