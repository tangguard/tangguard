"""Export committed application sources and check a native, networkless rebuild."""

import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from inventory import check, verified_inventory

ARCHIVE = Path("dist/tangguard-source.tar.gz")

# Use a fresh cache, so only modules requested by this revision are exported.
DOWNLOAD = """
sha256sum go.mod go.sum > /tmp/inputs
go mod download
go mod verify
sha256sum -c /tmp/inputs
"""
PACK = (
    """
tar -xf -
cd tangguard
printf '%s\\n' "$1" > REVISION
if [[ -n $2 ]]; then printf '%s\\n' "$2" > VERSION; fi
export GOPROXY=file:///opt/modules
"""
    + DOWNLOAD
    + """
cp -R "$(go env GOMODCACHE)/cache/download" modules
find modules -type f ! -name '*.zip' ! -name '*.mod' ! -name '*.info' -delete
cd ..
tar --sort=name --format=gnu --owner=0 --group=0 --mode='u+rwX,go+rX,go-w' \
    --mtime=@0 -cf - tangguard | gzip -n >&3
"""
)
REBUILD = (
    """
tar -xzf -
cd tangguard
test "$(cat REVISION)" = "$1" || { echo "Source archive does not match HEAD" >&2; exit 1; }
if [[ -f VERSION ]]; then
    export TG_VERSION="$(cat VERSION)" TG_REVISION="$1"
fi
test -z "$(ls -A /opt/modules)"
export TANGGUARD_MODULE_PROXY="file://$PWD/modules"
export GOPROXY="$TANGGUARD_MODULE_PROXY"
"""
    + DOWNLOAD
    + """
make build
cd bin
sha256sum tangguard tangguardctl tangguard-worker LICENSE* PATENTS-Go go-yaml/* >&3
"""
)


def compare(report, rebuilt):
    expected = {}
    for item in report["artifacts"]:
        if item["state"] != "installed":
            continue
        path = item["path"]
        if path.startswith("/usr/share/doc/tangguard/"):
            name = path.removeprefix("/usr/share/doc/tangguard/")
        elif path in (
            "/usr/local/bin/tangguard",
            "/usr/local/bin/tangguardctl",
            "/usr/libexec/tangguard-worker",
        ):
            name = Path(path).name
        else:
            continue
        expected[name] = item["digest"].removeprefix("sha256:")
    actual = {name: sha for sha, name in (line.split() for line in rebuilt.splitlines())}
    for name in sorted(expected.keys() | actual.keys()):
        check(expected.get(name) == actual.get(name), f"rebuild mismatch: {name}")
    print(f"Matched {len(expected)} application files against {report['image']['digest']}")


def main(target, engine, runtime, image):
    os.umask(0o077)
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    cmd = [
        engine,
        "run",
        "--rm",
        "-i",
        "--network=none",
        "--pull=never",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "-w",
        "/tmp",
        "-e",
        "HOME=/tmp",
        "-e",
        "GOPATH=/tmp/go",
        "-e",
        "LC_ALL=C",
    ]
    # Keep logs off the binary stdout pipe. Never mount the checkout or a host cache.
    shell = [image, "bash", "-euo", "pipefail", "-c"]
    if target == "source-archive":
        if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=normal"]):
            sys.exit("Source archive requires a clean checkout; check git status")
        source = subprocess.check_output(["git", "archive", "--prefix=tangguard/", revision])
        ARCHIVE.parent.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ARCHIVE.parent) as tmp:
            path = Path(tmp) / ARCHIVE.name
            with path.open("wb") as out:
                subprocess.run(
                    cmd + shell + ["exec 3>&1 1>&2\n" + PACK, "pack", revision, os.getenv("TG_VERSION", "")],
                    input=source,
                    stdout=out,
                    check=True,
                )
            os.replace(path, ARCHIVE)
        print(ARCHIVE, revision)
    else:
        arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
        report = verified_inventory(Path("dist") / ("linux-" + arch))
        mask = "/opt/modules:ro,size=1m" + (",notmpcopyup" if runtime == "podman" else "")
        with ARCHIVE.open("rb") as source:
            rebuilt = subprocess.check_output(
                cmd
                + ["--tmpfs", mask]
                + shell
                + ["exec 3>&1 1>&2\n" + REBUILD, "rebuild", revision],
                stdin=source,
            )
        compare(report, rebuilt.decode())


if __name__ == "__main__":
    main(*sys.argv[1:])
