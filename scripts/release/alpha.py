"""Reassemble the exact reviewed OCI index and prerelease files without executing them."""

import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from inventory import OCI, blob, check, verified_inventory
import sources

INDEX = OCI + "index.v1+json"


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def platform(src, arch, version, revision):
    report = verified_inventory(src)
    image = report["image"]
    check(image["platform"] == "linux/" + arch, "wrong platform")
    layout = src / "image"
    (item,) = json.loads((layout / "index.json").read_bytes())["manifests"]
    check(item["digest"] == image["digest"], "unexpected manifest")
    manifest = json.loads(blob(layout, item, "manifest.v1+json").read_bytes())
    config = json.loads(blob(layout, manifest["config"], "config.v1+json").read_bytes())
    labels = config["config"]["Labels"]
    check(labels["org.opencontainers.image.version"] == version, "wrong version")
    check(labels["org.opencontainers.image.revision"] == revision, "wrong revision")
    spdx = json.loads((src / "sbom.spdx.json").read_bytes())
    check(spdx["name"] == f"TangGuard linux/{arch}@{item['digest']}", "wrong SBOM")
    with tarfile.open(src / "debian-sources.tar", "r:") as archive:
        sources.verify(archive, sources.requests(report), image=item["digest"])
        notices = sources.embedded_notices(archive, report)
    item.pop("annotations", None)
    item["platform"] = {"os": "linux", "architecture": arch}
    return item, notices


def assemble(root, output, version, revision, run):
    assets = output / "assets"
    layout = output / "image"
    blobs = layout / "blobs/sha256"
    assets.mkdir(parents=True)
    blobs.mkdir(parents=True)
    items = []
    scans = {}
    for arch in ("amd64", "arm64"):
        src = root / ("linux-" + arch)
        item, notices = platform(src, arch, version, revision)
        items.append(item)
        (assets / f"linux-{arch}-embedded-notices.txt").write_bytes(notices)
        scans[arch] = (src / "scan.sha256").read_text().strip()
        check(re.fullmatch("[0-9a-f]{64}", scans[arch]), "invalid scan digest")
        for path in (src / "image/blobs/sha256").iterdir():
            dest = blobs / path.name
            if not dest.exists():
                os.link(path, dest)
            else:
                check(sha(dest) == sha(path), "conflicting blobs")
        for name in ("redistribution.json", "sbom.spdx.json", "notices.tar.gz", "debian-sources.tar"):
            os.link(src / name, assets / f"linux-{arch}-{name}")
        source = src / "tangguard-source.tar.gz"
        if arch == "amd64":
            os.link(source, assets / source.name)
            snapshot = (src / "snapshot.txt").read_text().strip()
        else:
            check(sha(source) == sha(assets / source.name), "application source mismatch")
            check(snapshot == (src / "snapshot.txt").read_text().strip(), "snapshot mismatch")

    def index(entries):
        return encode({"schemaVersion": 2, "mediaType": INDEX, "manifests": entries})

    data = index(items)
    ident = hashlib.sha256(data).hexdigest()
    (blobs / ident).write_bytes(data)
    (assets / "oci-index.json").write_bytes(data)
    entry = {
        "mediaType": INDEX,
        "digest": "sha256:" + ident,
        "size": len(data),
        "annotations": {"org.opencontainers.image.ref.name": "alpha"},
    }
    (layout / "index.json").write_bytes(index([entry]))
    (layout / "oci-layout").write_bytes(encode({"imageLayoutVersion": "1.0.0"}))
    provenance = {
        "repository": "https://github.com/tangguard/tangguard",
        "commit": revision,
        "version": version,
        "workflow": ".github/workflows/alpha.yml",
        "run": run,
        "debian_snapshot": snapshot,
        "index": entry["digest"],
        "platforms": items,
        "private_scan_sha256": scans,
    }
    (assets / "provenance.json").write_bytes(encode(provenance))
    lines = [f"{sha(path)}  {path.name}\n" for path in sorted(assets.iterdir())]
    sums = assets / "SHA256SUMS"
    sums.write_text("".join(lines))
    return sha(sums), entry["digest"]


if __name__ == "__main__":
    env = os.environ
    run = env["CANDIDATE"] or env["GITHUB_RUN_ID"]
    approval, digest = assemble(
        Path("candidate"), Path("release"), env["TG_VERSION"], env["GITHUB_SHA"], run
    )
    if env["CANDIDATE"]:
        check(approval == env["APPROVAL"], "not the approved candidate")
    with open(env["GITHUB_STEP_SUMMARY"], "a") as summary:
        print(f"Candidate `{run}` · `{env['TG_VERSION']}` · `{env['GITHUB_SHA']}`\n", file=summary)
        print(f"Index `{digest}`\n\nSHA256SUMS digest `{approval}`\n", file=summary)
        print("Rescan both downloads privately. Review notices and source before promotion.", file=summary)
