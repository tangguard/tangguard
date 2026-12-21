"""Verify durable public release evidence without Actions artifacts or mutable channels."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import alpha
from inventory import blob, check
import verify_candidate as local

REPO = local.REPO
IMAGE = "ghcr.io/" + REPO
PLATFORM_FILES = ("redistribution.json", "sbom.spdx.json", "notices.tar.gz",
                  "debian-sources.tar", "embedded-notices.txt")
STANDARD = {"SHA256SUMS", "oci-index.json", "provenance.json"}
ASSETS = STANDARD | {"tangguard-source.tar.gz"} | {
    f"linux-{arch}-{name}" for arch in local.ARCHES for name in PLATFORM_FILES
}


def release_identity(tag, release, statement):
    revision = release["target_commitish"]
    check(release["immutable"] is True and release["draft"] is False
          and release["prerelease"] is True and release["tag_name"] == tag
          and re.fullmatch("[0-9a-f]{40}", revision), "wrong or mutable release")
    predicate = statement["predicate"]
    check(predicate["repository"] == REPO and predicate["tag"] == tag
          and predicate["databaseId"] == str(release["id"]), "wrong release attestation")
    subjects = statement["subject"]
    check({"digest": {"sha1": revision}, "uri": f"pkg:github/{REPO}@{tag}"} in subjects,
          "wrong signed commit")
    signed = {item["name"]: item["digest"]["sha256"] for item in subjects if "name" in item}
    check(len(subjects) == len(ASSETS) + 1 and signed.keys() == ASSETS
          and sorted(a["name"] for a in release["assets"]) == sorted(ASSETS), "unexpected assets")
    return revision, signed


def checksums(sums, signed):
    lines = sums.splitlines()
    expected = {f"{digest}  {name}" for name, digest in signed.items() if name != "SHA256SUMS"}
    check(len(lines) == len(expected) and set(lines) == expected, "signed asset inventory mismatch")


def provenance(doc, revision, version, digest, items):
    check(doc["repository"] == "https://github.com/" + REPO and doc["workflow"] == local.WORKFLOW
          and doc["version"] == version and doc["commit"] == revision and doc["index"] == digest
          and doc["platforms"] == items and re.fullmatch("[1-9][0-9]{0,19}", doc["run"]),
          "provenance mismatch")
    check([item["platform"] for item in items] ==
          [{"os": "linux", "architecture": arch} for arch in local.ARCHES], "unexpected platforms")


def platform(layout, item, version, revision):
    manifest = json.loads(blob(layout, item, "manifest.v1+json").read_bytes())
    config = json.loads(blob(layout, manifest["config"], "config.v1+json").read_bytes())
    labels = config["config"]["Labels"]
    check(manifest["schemaVersion"] == 2 and config["os"] == "linux"
          and config["architecture"] == item["platform"]["architecture"]
          and labels["org.opencontainers.image.version"] == version
          and labels["org.opencontainers.image.revision"] == revision, "image identity mismatch")
    check(manifest["layers"] and len(manifest["layers"]) == len(config["rootfs"]["diff_ids"]),
          "incomplete image")
    for layer in manifest["layers"]:
        blob(layout, layer, "layer.v1.tar+gzip" if layer["mediaType"].endswith("+gzip") else "layer.v1.tar")


def prepare_full(root, layout, assets, item, version, revision):
    arch = item["platform"]["architecture"]
    src = root / "candidate" / ("linux-" + arch)
    image = src / "image"
    image.mkdir(parents=True)
    (image / "blobs").symlink_to(layout / "blobs", target_is_directory=True)
    os.link(layout / "oci-layout", image / "oci-layout")
    descriptor = dict(item, annotations={"org.opencontainers.image.ref.name": "runtime"})
    (image / "index.json").write_bytes(alpha.encode(dict(schemaVersion=2, manifests=[descriptor])))
    for name in PLATFORM_FILES:
        os.link(assets / f"linux-{arch}-{name}", src / name)
    _, notices = alpha.platform(src, arch, version, revision)
    check(notices == (src / "embedded-notices.txt").read_bytes(), "embedded notice mismatch")


def verify(root, tag, engine=None, runtime=None):
    version = tag[1:]
    release = local.api("releases/tags/" + tag)
    verified = subprocess.check_output(["gh", "release", "verify", tag, "-R", REPO, "--format", "json"])
    (root / "release-attestation.json").write_bytes(verified)
    revision, signed = release_identity(tag, release, json.loads(verified)["verificationResult"]["statement"])
    assets = root / "release/assets"
    assets.mkdir(parents=True)
    for name in sorted(ASSETS if engine else STANDARD):
        path = assets / name
        url = f"https://github.com/{REPO}/releases/download/{tag}/{name}"
        subprocess.run(["curl", "-qfsSL", "--proto", "=https", "--retry", "3", "-o", path, url],
                       check=True, timeout=900)
        check(alpha.sha(path) == signed[name], "release asset hash mismatch")
    checksums((assets / "SHA256SUMS").read_text(), signed)
    index = json.loads((assets / "oci-index.json").read_bytes())
    check(index["schemaVersion"] == 2 and index["mediaType"] == alpha.INDEX, "invalid OCI index")
    digest = "sha256:" + signed["oci-index.json"]
    doc = json.loads((assets / "provenance.json").read_bytes())
    provenance(doc, revision, version, digest, index["manifests"])
    local.attest(root, revision, doc["run"])
    layout = root / "runtime"
    remote = "docker://" + IMAGE
    raw = subprocess.check_output(["skopeo", "inspect", "--no-creds", "--raw", remote + ":" + version])
    check(raw == (assets / "oci-index.json").read_bytes(), "version tag differs from signed index")
    subprocess.run(["skopeo", "copy", "--src-no-creds", "--all", "--preserve-digests",
                    remote + "@" + digest, f"oci:{layout}:alpha"], check=True, timeout=900)
    for item in index["manifests"]:
        platform(layout, item, version, revision)
        if engine:
            prepare_full(root, layout, assets, item, version, revision)
    result = dict(mode="full" if engine else "standard", version=version, revision=revision,
                  index=digest, sha256sums=signed["SHA256SUMS"], run=doc["run"])
    if engine:
        result["scans"] = local.review(engine, runtime, root, revision, version, compare_native=False)
    return result
