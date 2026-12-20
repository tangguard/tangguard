"""Experimental Trivy feed retrieval and direct-image comparison."""

from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import shutil
import subprocess
import tarfile

from inventory import check, digest

REPO = "docker://ghcr.io/aquasecurity/trivy-db"


def fresh(updated, now=None):
    now = now or datetime.now(timezone.utc)
    check(timedelta(0) <= now - updated <= timedelta(hours=48), "stale or future Trivy database")


def metadata(data):
    check(type(data["Version"]) is int and data["Version"] == 2, "unsupported Trivy database")
    value = data["UpdatedAt"]
    check(
        re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z", value),
        "invalid database UpdatedAt",
    )
    return datetime.fromisoformat(value)


def unpack(layer, db):
    # Never extract paths or links from a registry artifact.
    limits = {"metadata.json": 16384, "trivy.db": 4 * 1024**3}
    db.mkdir(parents=True)
    with tarfile.open(layer, "r|gz") as archive:
        for item in archive:
            check(
                item.isfile() and 0 < item.size <= limits.pop(item.name, 0),
                "invalid database member",
            )
            with (db / item.name).open("xb") as out:
                shutil.copyfileobj(archive.extractfile(item), out)
    check(not limits, "incomplete database")
    return metadata(json.loads((db / "metadata.json").read_bytes()))


def download(tmp):
    # Override local mirrors. Resolve the mutable tag once; copy only by digest.
    skopeo = ["skopeo", "--registries-conf", "/dev/null"]
    raw = subprocess.check_output(
        [*skopeo, "inspect", "--raw", "--no-creds", "--tls-verify=true", REPO + ":2"], timeout=60
    )
    manifest = json.loads(raw)
    check(
        manifest["schemaVersion"] == 2
        and manifest["artifactType"] == "application/vnd.aquasec.trivy.config.v1+json",
        "unexpected Trivy artifact",
    )
    (layer,) = manifest["layers"]
    sha = layer["digest"]
    check(
        layer["mediaType"] == "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"
        and re.fullmatch("sha256:[0-9a-f]{64}", sha)
        and 0 < layer["size"] <= 512 * 1024**2,
        "unexpected Trivy layer",
    )
    ref = REPO + "@sha256:" + hashlib.sha256(raw).hexdigest()
    dest = tmp / "feed"
    subprocess.run(
        [
            *skopeo,
            "copy",
            "--src-no-creds",
            "--src-tls-verify=true",
            "--preserve-digests",
            ref,
            f"dir:{dest}",
        ],
        check=True,
        timeout=300,
    )
    check((dest / "manifest.json").read_bytes() == raw, "database manifest mismatch")
    path = dest / sha[7:]
    with path.open("rb") as stream:
        check(
            path.stat().st_size == layer["size"] and digest(stream) == sha,
            "database layer mismatch",
        )
    updated = unpack(path, tmp / "cache/db")
    fresh(updated)
    print("Trivy database:", ref, sha, updated.isoformat(), flush=True)
    return updated


def results(report, config, kind):
    check(
        report["SchemaVersion"] == 2
        and report["ArtifactType"] == kind
        and report["Metadata"]["ImageID"] == config,
        "unexpected scan subject",
    )
    targets = Counter()
    findings = Counter()
    for row in report["Results"]:
        target = row["Type"], row["Target"] if row["Type"] != "debian" else "debian"
        targets[target] += 1
        for v in row.get("Vulnerabilities", []):
            findings[
                target,
                v["PkgName"],
                v["InstalledVersion"],
                v["VulnerabilityID"],
                v["Severity"],
                v.get("FixedVersion"),
                v.get("Status"),
            ] += 1
    check(
        targets
        == Counter(
            [
                ("debian", "debian"),
                ("gobinary", "usr/local/bin/tangguard"),
                ("gobinary", "usr/local/bin/tangguardctl"),
            ]
        ),
        "incomplete runtime scan",
    )
    return targets, findings


def compare(replay, direct, config):
    check(
        results(replay, config, "spdx") == results(direct, config, "container_image"),
        "SPDX and direct image scans disagree",
    )


def fingerprint(report, config):
    """Compare reviewed findings across hosts without exporting the report."""
    _, findings = results(report, config, "spdx")
    rows = sorted(json.dumps(row, separators=(",", ":")) for row in findings.elements())
    return hashlib.sha256(json.dumps([config, rows]).encode()).hexdigest()
