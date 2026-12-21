"""Experimental, opt-in offline SPDX generation. See docs/release.md."""

import base64
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import uuid
from urllib.parse import parse_qs, unquote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from inventory import ARTIFACTS, blob, check, digest, verified_inventory

PINS = {
    "amd64": "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
    "arm64": "fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595",
}
BASE = "docker.io/library/debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
BINS = ("usr/local/bin/tangguard", "usr/local/bin/tangguardctl")


def scanner_command(engine, runtime, arch, tmp):
    scanner = tmp / "trivy"
    with open(os.environ["TANGGUARD_TRIVY_ARCHIVE"], "rb") as stream:
        check(digest(stream) == "sha256:" + PINS[arch], "unverified Trivy archive")
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:gz") as archive, scanner.open("xb") as out:
            shutil.copyfileobj(archive.extractfile("trivy"), out)
    scanner.chmod(0o555)
    check(os.getuid() != 0, "use a non-root account")
    user = ["--userns=keep-id"] if runtime == "podman" else [f"--user={os.getuid()}:{os.getgid()}"]
    return [
        engine,
        "run",
        "--rm",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=128",
        "--memory=768m",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=512m",
        *user,
        "-e",
        "HOME=/tmp",
        "-e",
        "GOMAXPROCS=2",
        "-v",
        f"{scanner}:/scanner:ro,Z",
    ]


def scan(command, tmp, kind="image", vulnerabilities=False):
    flags = [
        kind,
        "--offline-scan",
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-version-check",
        "--cache-backend",
        "memory",
    ]
    mounts = []
    if vulnerabilities:
        mounts.extend(["-v", f"{tmp}/cache:/cache:ro,Z"])
        flags.extend(["--cache-dir", "/cache", "--format", "json", "--ignorefile="])
    else:
        flags.extend(["--format", "spdx-json"])
    if kind == "image":
        mounts.extend(["-v", f"{tmp}/selected:/image:ro,Z"])
        flags.extend(["--input", "/image", "--skip-check-update"])
        if vulnerabilities:
            flags.extend(["--scanners", "vuln"])
    else:
        mounts.extend(["-v", f"{tmp}/sbom.spdx.json:/sbom.json:ro,Z"])
        flags.append("/sbom.json")
    return json.loads(
        subprocess.check_output([*command, *mounts, BASE, "/scanner", *flags], timeout=120)
    )


def modules(binary, source=Path(".")):
    # Inspect only; never run the application or download a toolchain.
    text = subprocess.check_output(
        ["go", "version", "-m", binary],
        text=True,
        env=dict(os.environ, GOTOOLCHAIN="local", GOENV="off"),
    )
    mod = (source / "go.mod").read_text()
    version = re.search(r"^go (\S+)$", mod, re.M)[1]
    check(text.splitlines()[0].endswith(": go" + version), "Go version mismatch")
    root = re.search(r"^module (\S+)$", mod, re.M)[1]
    check(f"\tmod\t{root}\t" in text and "\t=>\t" not in text, "unexpected Go module")
    deps = [(root, None, None), ("stdlib", "v" + version, None)]
    sums = (source / "go.sum").read_text().splitlines()
    for line in text.splitlines():
        if line.startswith("\tdep\t"):
            _, name, ver, sha = line.split()
            check(f"{name} {ver} {sha}" in sums, "unlocked Go dependency")
            deps.append((name, ver, base64.b64decode(sha.removeprefix("h1:"), validate=True).hex()))
    return deps


def reconcile(doc, report, config, deps):
    check(
        doc["spdxVersion"] == "SPDX-2.3"
        and doc["SPDXID"] == "SPDXRef-DOCUMENT"
        and doc["dataLicense"] == "CC0-1.0"
        and not doc.get("files")
        and doc["documentNamespace"]
        and doc["creationInfo"]["created"]
        and "Tool: trivy-0.77.0" in doc["creationInfo"]["creators"],
        "unexpected SPDX format",
    )
    packages = doc["packages"]
    ids = {p["SPDXID"] for p in packages} | {doc["SPDXID"]}
    check(len(ids) == len(packages) + 1, "duplicate SPDX identity")
    for rel in doc["relationships"]:
        check({rel["spdxElementId"], rel["relatedSpdxElement"]} <= ids, "dangling relationship")
    (container,) = [p for p in packages if p.get("primaryPackagePurpose") == "CONTAINER"]
    check(
        container["name"] == "/image"
        and dict(
            spdxElementId=doc["SPDXID"],
            relationshipType="DESCRIBES",
            relatedSpdxElement=container["SPDXID"],
        )
        in doc["relationships"],
        "wrong SPDX subject",
    )
    check(not any(i.startswith("SPDXRef-TangGuard-File-") for i in ids), "reserved file ID")
    images = [a["comment"] for a in container["annotations"] if a["comment"].startswith("ImageID:")]
    check(images == ["ImageID: " + config], "wrong scanner image")
    expected = Counter(
        (p["name"], p["version"], p["architecture"])
        for p in report["packages"]
        if p["state"] == "installed"
    )
    deb, go, other = Counter(), Counter(), Counter()
    for p in packages:
        name, version = p["name"], p.get("versionInfo")
        urls = [
            r["referenceLocator"] for r in p.get("externalRefs", []) if r["referenceType"] == "purl"
        ]
        if not urls:
            other[name] += 1
            continue
        (url,) = urls
        if url.startswith("pkg:deb/debian/"):
            package, query = url.split("?")
            qualifiers = parse_qs(query, keep_blank_values=True)
            epoch, _, release = version.rpartition(":")
            check(
                unquote(package) == f"pkg:deb/debian/{name}@{release}"
                and qualifiers.get("epoch", []) == ([epoch] if epoch else []),
                "wrong Debian purl",
            )
            (arch,) = qualifiers["arch"]
            deb[name, version, arch] += 1
        else:
            check(
                url == "pkg:golang/" + name + ("@" + version if version else ""), "unexpected purl"
            )
            hashes = [
                c["checksumValue"] for c in p.get("checksums", []) if c["algorithm"] == "SHA256"
            ]
            check(len(hashes) <= 1, "duplicate Go checksum")
            go[p["sourceInfo"], name, version, hashes[0] if hashes else None] += 1
    check(deb == expected, "Debian package mismatch")
    check(other == Counter(["/image", "debian", *BINS]), "unexpected scanner components")
    check(
        go == Counter(("package found in: " + path, *dep) for path in BINS for dep in deps[path]),
        "Go component mismatch",
    )
    return container


def supplement(doc, container, report, files):
    image = report["image"]
    doc["name"] = container["name"] = f"TangGuard {image['platform']}@{image['digest']}"
    doc["documentNamespace"] = "https://github.com/tangguard/tangguard/spdx/" + str(uuid.uuid4())
    doc["creationInfo"]["creators"].append("Tool: TangGuard-sbom")
    doc["files"] = []
    installed = [row for row in report["artifacts"] if row["state"] == "installed"]
    check(
        Counter(row["path"] for row in installed) == Counter("/" + name for name in files),
        "missing or duplicate application file",
    )
    for row in installed:
        name = row["path"].lstrip("/")
        data = files[name].read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        check("sha256:" + sha == row["digest"], "application digest mismatch")
        ident = f"SPDXRef-TangGuard-File-{len(doc['files'])}"
        doc["files"].append(
            dict(
                SPDXID=ident,
                fileName="./" + name,
                checksums=[
                    dict(algorithm="SHA256", checksumValue=sha),
                    dict(
                        algorithm="SHA1",
                        checksumValue=hashlib.sha1(data, usedforsecurity=False).hexdigest(),
                    ),
                ],
                licenseConcluded="NOASSERTION",
                copyrightText="NOASSERTION",
            )
        )
        doc["relationships"].append(
            dict(
                spdxElementId=container["SPDXID"],
                relationshipType="CONTAINS",
                relatedSpdxElement=ident,
            )
        )


def select(dest, layout, report):
    subprocess.run(
        [
            "skopeo",
            "copy",
            "--preserve-digests",
            f"oci:{dest}/image:runtime",
            f"oci:{layout}:runtime",
        ],
        check=True,
    )
    (descriptor,) = json.loads((layout / "index.json").read_bytes())["manifests"]
    check(descriptor["digest"] == report["image"]["digest"], "wrong selected manifest")
    return json.loads(blob(layout, descriptor, "manifest.v1+json").read_bytes())["config"]["digest"]


def rescan(engine, runtime, src, private):
    """Scan the downloaded SPDX and OCI layout, preserving all candidate bytes."""
    import vulnerabilities

    os.umask(0o077)
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    report = verified_inventory(src)
    image = report["image"]
    original = src / "sbom.spdx.json"
    check(json.loads(original.read_bytes())["name"] ==
          f"TangGuard {image['platform']}@{image['digest']}", "wrong SPDX subject")
    private.mkdir()
    with tempfile.TemporaryDirectory(dir=private) as directory:
        tmp = Path(directory)
        config = select(src, tmp / "selected", report)
        shutil.copyfile(original, tmp / original.name)
        command = scanner_command(engine, runtime, arch, tmp)
        updated = vulnerabilities.download(tmp)
        replay = scan(command, tmp, "sbom", vulnerabilities=True)
        direct = scan(command, tmp, "image", vulnerabilities=True)
        vulnerabilities.compare(replay, direct, config)
        vulnerabilities.fresh(updated)
        (private / "vulnerabilities.json").write_text(json.dumps(replay, indent=2) + "\n")
        (private / "fingerprint").write_text(vulnerabilities.fingerprint(replay, config) + "\n")


def main(engine, runtime, target):
    os.umask(0o077)
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    dest = Path("dist/linux-" + arch).resolve()
    output = dest / "sbom.spdx.json"
    findings = dest / "vulnerabilities.json"
    findings.unlink(missing_ok=True)
    output.unlink(missing_ok=True)
    if not os.getenv("TANGGUARD_TRIVY_ARCHIVE"):
        sys.exit("Experimental: set TANGGUARD_TRIVY_ARCHIVE as described in docs/release.md")
    with tempfile.TemporaryDirectory(dir=dest) as directory:
        tmp = Path(directory)
        layout = tmp / "selected"
        files = {name: tmp / str(i) for i, name in enumerate(sorted(ARTIFACTS))}

        def capture(stream, snapshot):
            with tarfile.open(fileobj=stream, mode="r|") as archive:
                for member in archive:
                    name = str(Path(member.name))
                    if name in files:
                        files[name].write_bytes(archive.extractfile(member).read())

        report = verified_inventory(dest, visit=capture)
        check(report["image"]["platform"] == "linux/" + arch, "wrong platform")
        config = select(dest, layout, report)
        deps = {name: modules(files[name]) for name in BINS}
        command = scanner_command(engine, runtime, arch, tmp)
        doc = scan(command, tmp)
        container = reconcile(doc, report, config, deps)
        supplement(doc, container, report, files)
        path = tmp / output.name
        path.write_text(json.dumps(doc, indent=2) + "\n")
        if target == "runtime-scan":
            import vulnerabilities

            updated = vulnerabilities.download(tmp)
            replay = scan(command, tmp, "sbom", vulnerabilities=True)
            direct = scan(command, tmp, "image", vulnerabilities=True)
            vulnerabilities.compare(replay, direct, config)
            vulnerabilities.fresh(updated)
            private = tmp / findings.name
            private.write_text(json.dumps(replay, indent=2) + "\n")
        path.replace(output)
        if target == "runtime-scan":
            private.replace(findings)
            print("Private experimental report:", findings)
        print("Experimental:", output, doc["name"])


if __name__ == "__main__":
    if sys.argv[1:2] == ["rescan"]:
        _, engine, src, private = sys.argv[1:]
        check(engine in ("docker", "podman"), "unsupported engine")
        rescan(engine, engine, Path(src).resolve(), Path(private).resolve())
    else:
        main(*sys.argv[1:])
