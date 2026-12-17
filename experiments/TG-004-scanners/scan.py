"""Disposable Linux AMD64 comparison. Only use the private directory from fetch.sh."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

BASE = "docker.io/library/debian@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d"
RUN = [
    "podman",
    "run",
    "--rm",
    "--pull=never",
    "--network=none",
    "--read-only",
    "--read-only-tmpfs=false",
    "--tmpfs",
    "/tmp:rw,noexec,nosuid,nodev,size=512m",
    "--userns=keep-id",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--pids-limit=128",
    "-e",
    "HOME=/tmp",
    "-e",
    "GOMAXPROCS=2",
    "-e",
    "GRYPE_CHECK_FOR_APP_UPDATE=false",
    "-e",
    "SYFT_CHECK_FOR_APP_UPDATE=false",
    "-e",
    "GRYPE_DB_AUTO_UPDATE=false",
    "-e",
    "GRYPE_DB_CACHE_DIR=/cache",
]
TRIVY = [
    "image",
    "--input",
    "/input.tar",
    "--offline-scan",
    "--skip-db-update",
    "--skip-java-db-update",
    "--skip-check-update",
    "--skip-version-check",
    "--cache-backend",
    "memory",
    "--cache-dir",
    "/cache",
]


def run(label, tool, args, mounts, *, negative=False, env=()):
    cmd = RUN + ["-v", f"{Path.cwd()}/{tool}:/scanner:ro,z"]
    for pair in env:
        cmd += ["-e", pair]
    for spec in mounts:
        cmd += ["-v", f"{Path.cwd()}/{spec},z"]
    cmd += ["--entrypoint", "/scanner", BASE, *args]
    with open(label + ".json", "wb") as out, open(label + ".log", "wb") as log:
        start = time.monotonic()
        result = subprocess.run(cmd, stdout=out, stderr=log, timeout=180)
    print(f"{label}: exit {result.returncode} in {time.monotonic()-start:.2f}s", flush=True)
    if result.returncode not in (0, 1) or (not negative and result.returncode):
        sys.exit(f"Inspect private {label}.log")
    return result.returncode


def controls():
    image = ["image.tar:/input.tar:ro"]
    trivy = TRIVY + ["--scanners", "vuln", "--format", "json"]
    grype = ["docker-archive:/input.tar", "-o", "json"]
    for tool, args in [("trivy", trivy), ("grype", grype)]:
        if not run(tool + "-missing", tool, args, image, negative=True):
            sys.exit("Unexpected success without database")
    stale = Path("stale/db")
    stale.mkdir(exist_ok=True, parents=True)
    metadata = json.loads(Path("trivy-cache/db/metadata.json").read_text())
    metadata.update(UpdatedAt="2000-01-01T00:00:00Z", NextUpdate="2000-01-02T00:00:00Z")
    (stale / "metadata.json").write_text(json.dumps(metadata))
    if not (stale / "trivy.db").exists():
        os.link("trivy-cache/db/trivy.db", stale / "trivy.db")
    run("trivy-stale", "trivy", trivy, image + ["stale:/cache:ro"], negative=True)
    run(
        "grype-stale",
        "grype",
        grype,
        image + ["grype-cache:/cache:ro"],
        negative=True,
        env=["GRYPE_DB_MAX_ALLOWED_BUILT_AGE=1s"],
    )
    run(
        "grype-spdx",
        "grype",
        ["sbom:/syft.json", "-o", "json"],
        ["grype-cache:/cache:ro", "syft.json:/syft.json:ro"],
    )
    run(
        "trivy-spdx",
        "trivy",
        [
            "sbom",
            "--skip-db-update",
            "--cache-dir",
            "/cache",
            "--skip-version-check",
            "--format",
            "json",
            "/trivy.json",
        ],
        ["trivy-cache:/cache:ro", "trivy.json:/trivy.json:ro"],
    )


def main():
    if len(sys.argv) not in (2, 3) or sys.argv[2:] not in ([], ["--historical"]):
        sys.exit("Usage: scan.py PRIVATE_DIRECTORY [--historical]")
    if sys.argv[2:]:
        print("Historical replay only: Grype age check relaxed except for stale control")
        RUN.extend(["-e", "GRYPE_DB_MAX_ALLOWED_BUILT_AGE=87600h"])
    os.umask(0o077)
    os.chdir(sys.argv[1])
    if os.getuid() == 0 or Path.cwd().stat().st_mode & 0o077:
        sys.exit("Use a private working directory as a non-root user")
    if (
        subprocess.check_output(
            ["podman", "info", "--format", "{{.Host.Security.Rootless}}"], text=True
        ).strip()
        != "true"
    ):
        sys.exit("Rootless Podman required")
    cache = Path("grype-cache")
    if not cache.exists():
        cache.mkdir()
        run(
            "import",
            "grype",
            ["db", "import", "/db.tar.zst"],
            ["grype-db.tar.zst:/db.tar.zst:ro", "grype-cache:/cache:rw"],
        )
    for name in ("image", "base"):
        image = [f"{name}.tar:/input.tar:ro"]
        if name == "image":
            run("syft", "syft", ["docker-archive:/input.tar", "-o", "spdx-json"], image)
            run("trivy", "trivy", TRIVY + ["--format", "spdx-json"], image)
        run(
            "trivy-" + name,
            "trivy",
            TRIVY + ["--scanners", "vuln", "--format", "json"],
            image + ["trivy-cache:/cache:ro"],
        )
        run(
            "grype-" + name,
            "grype",
            ["docker-archive:/input.tar", "-o", "json"],
            image + ["grype-cache:/cache:ro"],
        )
    for name in ("image.tar", "base.tar"):
        with open(name, "rb") as f:
            print(name, hashlib.file_digest(f, "sha256").hexdigest())
    controls()


if __name__ == "__main__":
    main()
