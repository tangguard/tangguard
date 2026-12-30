"""Reconcile local OCI evidence and assemble deterministic, offline notices."""

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from inventory import check, required_files, verified_inventory

DOC = Path("usr/share/doc")
COMMON = Path("usr/share/common-licenses")
# Debian 13 base-files. Require the complete set, including alias names.
REQUIRED = set("""
AGPL-3.0 Apache-2.0 Artistic Artistic-2.0 BSD BSL-1.0 CC-BY-3.0 CC-BY-4.0
CC-BY-SA-3.0 CC-BY-SA-4.0 CC0-1.0 GFDL GFDL-1.1 GFDL-1.2 GFDL-1.3
GPL GPL-1 GPL-2 GPL-3 LGPL LGPL-2 LGPL-2.1 LGPL-3 MPL-1.1 MPL-2.0 OFL-1.1
""".split())
APPLICATION = {
    "LICENSE": "tangguard/LICENSE",
    "LICENSE-Go": "go/LICENSE",
    "PATENTS-Go": "go/PATENTS",
    "LICENSE-go-sqlite3": "go-sqlite3/LICENSE",
    "LICENSE-cobra": "cobra/LICENSE.txt",
    "LICENSE-pflag": "pflag/LICENSE",
    "LICENSE-websocket": "coder-websocket/LICENSE.txt",
    "go-yaml/LICENSE": "go-yaml/LICENSE",
    "go-yaml/LICENSE-MIT": "go-yaml/LICENSE-MIT",
    "go-yaml/NOTICE": "go-yaml/NOTICE",
}


def copyright_path(pkg):
    version = pkg["version"]
    check(re.fullmatch(r"[0-9][a-zA-Z0-9.+:~-]*", version), "unsafe package version")
    return f"debian/{pkg['name']}/{version}/{pkg['architecture']}/copyright"


def whiteout(member, path):
    # OCI layer.md: explicit deletions and opaque directories mask only
    # lower layers, even if the replacement occurs first in tar order.
    opaque = path.name == ".wh..wh..opq"
    name = path.name[4:]
    error = f"review documentation whiteout: {str(path)!r}"
    check(opaque or (name and name not in (".", "..") and not name.startswith(".wh.")), error)
    target = path.parent if opaque else path.with_name(name)
    check(
        member.isfile()
        and member.size == 0
        and target.is_relative_to(DOC)
        and target != DOC
        and not target.is_relative_to(DOC / "tangguard")
        and re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", target.relative_to(DOC).parts[0]),
        error,
    )
    print(f"Debian documentation whiteout: {str(path)!r}", file=sys.stderr)
    return target


class Notices:
    def __init__(self):
        self.tree = {}
        self.files = {}
        self.active = {}

    def resolve(self, path):
        # Debian uses sibling links for package documentation and GPL/LGPL aliases.
        # Resolve against the in-memory snapshot only, never the host filesystem.
        seen = set()
        while path not in seen:
            seen.add(path)
            parent = self.tree.get(path.parent)
            if isinstance(parent, Path):
                path = parent / path.name
                continue
            data = self.tree.get(path)
            if isinstance(data, bytes):
                return data
            check(isinstance(data, Path), f"missing notice: {path}")
            path = data
        raise ValueError(f"notice link cycle: {path}")

    def visit(self, stream, snapshot):
        additions = {}
        removed = set()
        directories = set()
        with tarfile.open(fileobj=stream, mode="r|") as archive:
            for member in archive:
                path = Path(member.name)
                check(path != COMMON.with_name(".wh.common-licenses"), "common licenses removed")
                if not (path.is_relative_to(DOC) or path.is_relative_to(COMMON)):
                    continue
                if path.name.startswith(".wh."):
                    removed.add(whiteout(member, path))
                    continue
                if member.isdir():
                    directories.add(path)
                    continue
                check(path not in (DOC, COMMON), "notice root replaced")
                if path.is_relative_to(COMMON):
                    check(path.parent == COMMON, "unexpected nested common license")
                elif not path.is_relative_to(DOC / "tangguard"):
                    check(
                        (path.parent == DOC and member.issym())
                        or (path.parent.parent == DOC and path.name == "copyright"),
                        f"review unexpected documentation: {path}",
                    )
                check(path not in additions, f"duplicate notice: {path}")
                if member.issym():
                    check(
                        re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9+.-]*", member.linkname),
                        f"unsafe notice link: {path}",
                    )
                    value = path.parent / member.linkname
                else:
                    check(
                        member.isfile() and 0 < member.size <= 8 * 1024**2,
                        f"invalid notice file: {path}",
                    )
                    value = archive.extractfile(member).read()
                    check(value.strip(), f"empty notice: {path}")
                additions[path] = value
        # Keep archived evidence in self.files. An active package must
        # resolve against the new view, never against a deleted notice.
        if removed:
            self.tree = {
                path: data
                for path, data in self.tree.items()
                if path not in removed and removed.isdisjoint(path.parents)
            }
        self.tree.update(additions)
        for path in directories:
            check(path not in self.tree, f"notice replaced by directory: {path}")
        for path in removed:
            check(path.parent not in self.tree, f"whiteout below non-directory: {path}")
        for path in self.tree:
            check(path.parent not in self.tree, f"notice below non-directory: {path}")
        if snapshot is not None:
            self.active = snapshot
        for pkg in self.active.values():
            self.add(copyright_path(pkg), self.resolve(DOC / pkg["name"] / "copyright"))
        for path in self.tree:
            if path.parent == COMMON:
                self.add(f"common-licenses/{path.name}", self.resolve(path))
            if path.is_relative_to(DOC / "tangguard"):
                name = str(path.relative_to(DOC / "tangguard"))
                self.add(APPLICATION[name], self.resolve(path))

    def add(self, name, data):
        check(self.files.setdefault(name, data) == data, f"conflicting notice: {name}")

    def finish(self, report):
        for name in REQUIRED:
            check(f"common-licenses/{name}" in self.files, f"missing common license: {name}")
        required = required_files(report["image"]["digest"])
        expected = {value for name, value in APPLICATION.items() if f"usr/share/doc/tangguard/{name}" in required}
        check(expected <= self.files.keys(), "missing application notices")
        packages = [dict(p, notice=copyright_path(p)) for p in report["packages"]]
        check(all(p["notice"] in self.files for p in packages), "missing package notices")
        index = dict(
            image=report["image"],
            packages=packages,
            sha256={k: hashlib.sha256(v).hexdigest() for k, v in self.files.items()},
        )
        self.files["index.json"] = (json.dumps(index, indent=2, sort_keys=True) + "\n").encode()
        return self.files


def collect(dest):
    output = dest / "notices.tar.gz"
    output.unlink(missing_ok=True)
    notices = Notices()
    report = verified_inventory(dest, visit=notices.visit)
    files = notices.finish(report)
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        path = Path(tmp) / "notices.tar.gz"
        with path.open("wb") as raw, gzip.GzipFile(
            filename="", fileobj=raw, mode="wb", mtime=0
        ) as gz:
            with tarfile.open(fileobj=gz, mode="w|") as archive:
                for name, data in sorted(files.items()):
                    member = tarfile.TarInfo(name)
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
        with tarfile.open(path) as archive:
            check(archive.getnames() == sorted(files), "archive member mismatch")
            for member in archive:
                check(
                    member.isfile() and archive.extractfile(member).read() == files[member.name],
                    "archive content mismatch",
                )
        os.replace(path, output)
    print(output, report["image"]["digest"])


if __name__ == "__main__":
    os.umask(0o077)
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    collect(Path("dist") / ("linux-" + arch))
