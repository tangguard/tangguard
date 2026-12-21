"""Verify an alpha outside Actions. Candidate files are data, never build inputs here."""

import base64
import hashlib
import io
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
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import alpha
import evidence
from inventory import ARTIFACTS, check, verified_inventory
import sbom

REPO = "tangguard/tangguard"
WORKFLOW = ".github/workflows/alpha.yml"
ARCHES = ("amd64", "arm64")


def api(path):
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{REPO}/{path}"]))


def candidate(info, jobs, run):
    check(str(info["id"]) == run and info["repository"]["full_name"] == REPO
          and info["head_repository"]["full_name"] == REPO and info["head_branch"] == "main"
          and info["event"] == "workflow_dispatch" and info["path"] == WORKFLOW
          and info["run_attempt"] == 1, "unexpected run identity")
    title = re.fullmatch(r"Alpha (0\.1\.0-alpha\.[1-9][0-9]{0,5}) · (release|rehearse|build)",
                         info["display_title"])
    check(title and re.fullmatch("[0-9a-f]{40}", info["head_sha"]), "unexpected version or commit")
    passed = {j["name"] for j in jobs if j["conclusion"] == "success"}
    check({"gate", "review"} <= passed and (title[2] == "build" or "qualify" in passed)
          and all(any(name.startswith(f"{stage} ({arch},") for name in passed)
                  for stage in ("build", "rescan") for arch in ARCHES), "qualification incomplete")
    return title[1], info["head_sha"], title[2]


def unpack(path, item, dest):
    check(path.stat().st_size == item["size_in_bytes"] and "sha256:" + alpha.sha(path) == item["digest"],
          "artifact ZIP mismatch")
    allowed = {"redistribution.json", "sbom.spdx.json", "notices.tar.gz", "debian-sources.tar",
               "tangguard-source.tar.gz", "snapshot.txt", "scan.sha256", "aggregate.json",
               "image/index.json", "image/oci-layout"}
    with zipfile.ZipFile(path) as archive:
        check(len(archive.infolist()) <= 128 and sum(m.file_size for m in archive.infolist()) <= 2**31,
              "unexpected artifact size")
        for member in archive.infolist():
            name = member.filename
            check(name in allowed or re.fullmatch("image/blobs/sha256/[0-9a-f]{64}", name),
                  "unexpected ZIP entry")
            target = dest / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as src, target.open("xb") as out:
                shutil.copyfileobj(src, out)


def attest(root, revision, run):
    invocation = f"https://github.com/{REPO}/actions/runs/{run}/attempts/1"
    for name in ("SHA256SUMS", "oci-index.json"):
        path = root / "release/assets" / name
        data = subprocess.check_output([
            "gh", "attestation", "verify", path, "--repo", REPO, "--source-digest", revision,
            "--source-ref", "refs/heads/main", "--signer-workflow", f"{REPO}/{WORKFLOW}",
            "--deny-self-hosted-runners", "--format", "json",
        ])
        (root / f"{name}.attestation.json").write_bytes(data)
        statements = [v["verificationResult"]["statement"] for v in json.loads(data)]
        digest = alpha.sha(path)
        check(any(s["predicate"]["runDetails"]["metadata"]["invocationId"] == invocation
                  and any(x["name"] == name and x["digest"]["sha256"] == digest for x in s["subject"])
                  for s in statements), "wrong attested subject or workflow run")


def module_hash(data, suffix):
    # Go's h1 directory hash (golang.org/x/mod/sumdb/dirhash.Hash1).
    digest = hashlib.sha256()
    if suffix == "mod":
        digest.update(f"{hashlib.sha256(data).hexdigest()}  go.mod\n".encode())
    else:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()
            check(len(set(names)) == len(names) and sum(m.file_size for m in archive.infolist()) <= 500 << 20,
                  "unexpected module ZIP")
            for name in sorted(names):
                check("\n" not in name, "invalid module path")
                with archive.open(name) as stream:
                    digest.update(f"{hashlib.file_digest(stream, 'sha256').hexdigest()}  {name}\n".encode())
    return "h1:" + base64.b64encode(digest.digest()).decode()


def application(root, revision, version):
    tree = subprocess.check_output(["git", "ls-tree", "-rz", revision])
    expected = {}
    for line in tree.rstrip(b"\0").split(b"\0"):
        header, name = line.decode().split("\t", 1)
        mode, kind, oid = header.split()
        check(kind == "blob" and mode in ("100644", "100755"), "unsupported source type")
        expected["tangguard/" + name] = (mode == "100755", oid)
    modules = {}
    for line in subprocess.check_output(["git", "show", revision + ":go.sum"], text=True).splitlines():
        name, ver, digest = line.split()
        prefix = f"tangguard/modules/{name}/@v/{ver.removesuffix('/go.mod')}"
        if ver.endswith("/go.mod"):
            modules[prefix + ".mod"] = digest
        else:
            modules[prefix + ".zip"] = digest
            modules[prefix + ".info"] = ver
    labels = {"tangguard/REVISION": revision, "tangguard/VERSION": version}
    with tarfile.open(root / "release/assets/tangguard-source.tar.gz", "r|gz") as archive:
        for member in archive:
            if member.isdir():
                continue
            check(member.isfile() and member.size <= 64 << 20, "unexpected application source entry")
            data = archive.extractfile(member).read()
            name = member.name
            if name in modules:
                value = modules.pop(name)
                actual = json.loads(data)["Version"] if name.endswith(".info") else module_hash(data, name[-3:])
                check(actual == value, "module source mismatch")
            elif name in labels:
                check(data == (labels.pop(name) + "\n").encode(), "source identity mismatch")
            else:
                check(name in expected, "unexpected source path")
                executable, oid = expected.pop(name)
                blob = f"blob {len(data)}\0".encode() + data
                check(bool(member.mode & 0o111) == executable and
                      hashlib.sha1(blob, usedforsecurity=False).hexdigest() == oid, "Git source mismatch")
                if name in ("tangguard/go.mod", "tangguard/go.sum"):
                    (root / Path(name).name).write_bytes(data)
    check(not (expected or labels or modules), "incomplete application sources")


def verify_spdx(root, src):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        files = {name: Path(tmp) / str(i) for i, name in enumerate(sorted(ARTIFACTS))}

        def capture(stream, snapshot):
            with tarfile.open(fileobj=stream, mode="r|") as archive:
                for member in archive:
                    path = str(Path(member.name))
                    if path in files:
                        check(member.isfile() and member.size <= 128 << 20, "unexpected runtime file")
                        files[path].write_bytes(archive.extractfile(member).read())

        report = verified_inventory(src, visit=capture)
        config = sbom.select(src, Path(tmp) / "selected", report)
        deps = {name: sbom.modules(files[name], root) for name in sbom.BINS}
        doc = json.loads((src / "sbom.spdx.json").read_bytes())
        original = doc.pop("files")
        links = doc["relationships"][-len(original):]
        del doc["relationships"][-len(original):]
        container, = [p for p in doc["packages"] if p.get("primaryPackagePurpose") == "CONTAINER"]
        check(container["name"] == doc["name"], "wrong SPDX image")
        container["name"] = "/image"
        sbom.reconcile(doc, report, config, deps)
        sbom.supplement(doc, container, report, files)
        check(doc["files"] == original and doc["relationships"][-len(original):] == links,
              "SPDX application file mismatch")


def verify(engine, runtime, run, root):
    path = "actions/runs/" + run
    info = api(path)
    version, revision, mode = candidate(info, api(path + "/attempts/1/jobs?per_page=100")["jobs"], run)
    check(subprocess.check_output(["git", "rev-parse", "origin/main"], text=True).strip() == revision,
          "fetch and review origin/main without checking it out")
    metadata = api(path + "/artifacts")
    ids = evidence.artifacts(metadata)
    (root / "run.json").write_bytes(alpha.encode(info))
    (root / "artifacts.json").write_bytes(alpha.encode(metadata))
    print(f"Candidate {run}, {version}, {revision}, artifacts {ids}", flush=True)
    for item in metadata["artifacts"]:
        archive = root / (item["name"] + ".zip")
        with archive.open("xb") as out:
            subprocess.run(["gh", "api", f"repos/{REPO}/actions/artifacts/{item['id']}/zip"],
                           stdout=out, check=True, timeout=600)
        unpack(archive, item, root / "candidate" / item["name"])
    digest, index = alpha.assemble(root / "candidate", root / "release", version, revision, run)
    attest(root, revision, run)
    application(root, revision, version)
    print(f"Signed OCI index {index}; application sources match Git and go.sum.", flush=True)
    if not os.getenv("TANGGUARD_TRIVY_ARCHIVE"):
        arch = {"x86_64": "64bit", "aarch64": "ARM64"}[platform.machine()]
        url = f"https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-{arch}.tar.gz"
        os.environ["TANGGUARD_TRIVY_ARCHIVE"] = str(root / "trivy.tar.gz")
        subprocess.run(["curl", "-qfsSL", "--proto", "=https", "-o", root / "trivy.tar.gz", url], check=True)
    if subprocess.run([engine, "image", "inspect", sbom.BASE], stdout=subprocess.DEVNULL).returncode:
        subprocess.run([engine, "pull", sbom.BASE], check=True)
    baseline = json.loads(Path(".github/alpha-baseline.json").read_bytes())
    results = {}
    for arch in ARCHES:
        src = root / "candidate" / ("linux-" + arch)
        evidence.verify_notices(src)
        verify_spdx(root, src)
        private = root / ("review-" + arch)
        sbom.rescan(engine, runtime, src, private)
        report = private / "vulnerabilities.json"
        if mode != "build":
            evidence.scan(src, report, True)
        data = evidence.summary(json.loads(report.read_bytes()), json.loads((src / "redistribution.json").read_bytes()))
        results[arch] = data
        old = baseline[arch]
        changes = [k for k in ("findings", "packages") if old[k] != data[k]]
        print(f"{arch}: {data['records']} records, {data['advisories']} IDs "
              f"({data['advisories'] - old['advisories']:+d} vs {baseline['version']}); "
              f"changed: {', '.join(changes) or 'none'}; fingerprint {data['fingerprint']}", flush=True)
    (root / "results.json").write_bytes(alpha.encode(results))
    check(api("branches/main")["commit"]["sha"] == revision, "main has advanced")
    check(evidence.artifacts(api(path + "/artifacts")) == ids, "artifact selection changed")
    print(f"PASS: local verification of {run}. Review private findings and release scope.")
    if mode == "release":
        print("Only if you independently approve and accept SR-001, use this review comment:")
        print(f"Verified SHA256SUMS: {digest}\nAccept SR-001")
    else:
        print(f"Audit only ({mode}); no approval. SHA256SUMS: {digest}")


if __name__ == "__main__":
    engine, runtime, run = sys.argv[1:]
    check(re.fullmatch("[1-9][0-9]{0,19}", run), "expected a numeric run ID")
    check(os.getuid() != 0 and not os.getenv("GITHUB_ACTIONS"), "use a local non-root review host")
    check(not subprocess.check_output(["git", "status", "--porcelain"]), "use a clean trusted checkout")
    os.umask(0o077)
    root = Path(tempfile.mkdtemp(prefix=f"tangguard-review-{run}-", dir=Path.home()))
    print(f"Private evidence: {root}", flush=True)
    with (root / "verification.log").open("xb") as log:
        os.dup2(log.fileno(), 2)
        try:
            verify(engine, runtime, run, root)
        except Exception:
            print("FAIL: see private verification.log. Do not approve.", flush=True)
            raise
