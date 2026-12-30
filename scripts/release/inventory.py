"""Inventory one local TangGuard runtime. Never unpack or execute its contents."""

import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

STATUS = "var/lib/dpkg/status"
ARTIFACTS = {
    "usr/local/bin/tangguard",
    "usr/local/bin/tangguardctl",
    "usr/libexec/tangguard-worker",
    "usr/local/bin/entrypoint.sh",
    "usr/share/tangguard/getting-started.txt",
    *(
        "usr/share/doc/tangguard/" + name
        for name in (
            "LICENSE",
            "LICENSE-Go",
            "PATENTS-Go",
            "LICENSE-go-sqlite3",
            "LICENSE-cobra",
            "LICENSE-pflag",
            "LICENSE-websocket",
            "go-yaml/LICENSE",
            "go-yaml/LICENSE-MIT",
            "go-yaml/NOTICE",
        )
    ),
}
OCI = "application/vnd.oci.image."
WATCHED = {Path(p) for p in ARTIFACTS | {STATUS}}
PARENTS = {parent for path in WATCHED for parent in path.parents}


def required_files(manifest):
    pre_websocket = ARTIFACTS - {"usr/share/doc/tangguard/LICENSE-websocket"}
    # Only the two immutable Alpha 1 images predate the Cobra CLI.
    if manifest in {
        "sha256:eee8538297dfac183e9b645914230b41f876beb12624a8867e9357b37f06b45a",
        "sha256:906a2e796920f6f1b687a9a24c6c2ac8ddf2941f3f9a24c970e774e240995c75",
    }:
        return pre_websocket - {"usr/share/doc/tangguard/LICENSE-cobra", "usr/share/doc/tangguard/LICENSE-pflag"}
    # Alpha 2 shipped the CLI but no WebSocket listener.
    if manifest in {
        "sha256:fb24806ba1a6057edb7b0ec56c63553f7ef7ece3ba992647d6fe423200402fca",
        "sha256:f747295fc0764ac11c6eb1e97d12cbd65507bf1516bb006c20e408d866e1ccb3",
    }:
        return pre_websocket
    return ARTIFACTS


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(stream):
    return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def blob(layout, descriptor, media):
    ident = descriptor["digest"]
    check(descriptor["mediaType"] == OCI + media, "unsupported OCI media type")
    check(re.fullmatch(r"sha256:[0-9a-f]{64}", ident), "invalid digest")
    path = layout / "blobs/sha256" / ident[7:]
    with path.open("rb") as stream:
        check(
            path.stat().st_size == descriptor["size"] and digest(stream) == ident,
            f"corrupt OCI blob {ident}",
        )
    return path


def embedded_sources(value):
    """Debian records exact source relations, not binary dependency alternatives."""
    result = []
    for entry in value.split(","):
        match = re.fullmatch(
            r"([a-z0-9][a-z0-9+.-]+)\s*\(=\s*([0-9][a-zA-Z0-9.+:~-]*)\)", entry.strip()
        )
        check(match, "invalid embedded source relation")
        result.append(dict(name=match[1], version=match[2]))
    return result


def packages(data, arch):
    """Parse dpkg status snapshots, retaining epochs and source versions for binNMUs."""
    snapshot = {}
    for stanza in data.decode().strip().split("\n\n"):
        fields = {}
        key = None
        for line in stanza.splitlines():
            if line.startswith((" ", "\t")):
                check(key is not None, "orphan dpkg continuation")
                if key in ("built-using", "static-built-using"):
                    fields[key] += " " + line.strip()
                continue
            key, sep, value = line.partition(":")
            key = key.lower()
            check(sep and key and key not in fields, "invalid dpkg stanza")
            fields[key] = value.strip()
        state = fields["status"].split()
        check(len(state) == 3 and state[1] == "ok", "invalid package state")
        if state[2] in ("config-files", "not-installed"):
            continue
        check(state[2] == "installed", "incomplete package transaction")
        name, version, target = (fields[k] for k in ("package", "version", "architecture"))
        source = re.fullmatch(
            r"([a-z0-9][a-z0-9+.-]+)(?: \(([^()\s]+)\))?", fields.get("source", name)
        )
        key = (name, target)
        check(
            source
            and version
            and target in (arch, "all")
            and key not in snapshot
            and re.fullmatch(r"[a-z0-9][a-z0-9+.-]+", name),
            "invalid package identity",
        )
        snapshot[key] = dict(
            name=name,
            architecture=target,
            version=version,
            source=dict(name=source[1], version=source[2] or version),
            built_using=embedded_sources(fields["built-using"]) if "built-using" in fields else [],
            static_built_using=(
                embedded_sources(fields["static-built-using"]) if "static-built-using" in fields else []
            ),
        )
    check(snapshot, "empty package database")
    return snapshot


def transition(active, snapshot, layer, history):
    # Keep one record per installation interval, not one per status-file rewrite.
    for key, old in list(active.items()):
        if snapshot.get(key) != old["package"]:
            old["state"] = "superseded" if key in snapshot else "removed"
            del active[key]
    for key, package in sorted(snapshot.items()):
        if key not in active:
            active[key] = dict(package=package, layer=layer, state="installed")
            history.append(active[key])


def inspect_layer(stream, arch):
    snapshot = None
    artifacts = {}
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for member in archive:
            path = Path(member.name)
            check(not path.is_absolute() and ".." not in path.parts, "unsafe layer path")
            if path.name.startswith(".wh."):
                victim = path.parent
                if path.name != ".wh..wh..opq":
                    victim /= path.name[4:]
                check(
                    victim not in WATCHED and victim not in PARENTS,
                    "whiteout affects inventory inputs",
                )
            if path not in WATCHED:
                if not member.isdir():
                    check(path not in PARENTS, "inventory parent replaced")
                    check(
                        not str(path).startswith(
                            (
                                "usr/local/bin/",
                                "usr/libexec/tangguard",
                                "usr/share/tangguard/",
                                "usr/share/doc/tangguard/",
                            )
                        ),
                        f"unreviewed application path: {path}",
                    )
                continue
            check(member.isfile() and member.size > 0, f"invalid inventory input: {path}")
            content = archive.extractfile(member)
            if str(path) == STATUS:
                check(snapshot is None and member.size <= 16 * 1024**2, "invalid dpkg snapshot")
                snapshot = packages(content.read(), arch)
            else:
                check(str(path) not in artifacts, "duplicate application path")
                artifacts[str(path)] = digest(content)
    return snapshot, artifacts


def inventory(layout, arch, expected_layers, *, visit=None):
    manifests = json.loads((layout / "index.json").read_bytes())["manifests"]
    # Skopeo can retain previous untagged exports in a reused layout.
    selected = [
        item
        for item in manifests
        if item.get("annotations", {}).get("org.opencontainers.image.ref.name") == "runtime"
    ]
    check(len(selected) == 1, "expected exactly one runtime manifest")
    descriptor = selected[0]
    manifest = json.loads(blob(layout, descriptor, "manifest.v1+json").read_bytes())
    config = json.loads(blob(layout, manifest["config"], "config.v1+json").read_bytes())
    check(
        manifest["schemaVersion"] == 2 and config["rootfs"]["type"] == "layers", "invalid OCI image"
    )
    check(
        config["os"] == "linux" and config["architecture"] == arch and arch in ("amd64", "arm64"),
        "platform mismatch",
    )
    check(config["rootfs"]["diff_ids"] == expected_layers, "export differs from local image")
    active, files = {}, {}
    layers, history, artifacts = [], [], []
    for layer, diff in zip(manifest["layers"], expected_layers, strict=True):
        compressed = layer["mediaType"].endswith("+gzip")
        path = blob(layout, layer, "layer.v1.tar" + ("+gzip" if compressed else ""))
        with (gzip.open if compressed else open)(path, "rb") as stream:
            check(digest(stream) == diff, "uncompressed layer hash mismatch")
            stream.seek(0)
            snapshot, changes = inspect_layer(stream, arch)
            if visit is not None:
                stream.seek(0)
                visit(stream, snapshot)
        ident = layer["digest"]
        layers.append(dict(digest=ident, diff_id=diff))
        if snapshot is not None:
            transition(active, snapshot, ident, history)
        for name, sha in sorted(changes.items()):
            if name in files:
                files[name]["state"] = "superseded"
            files[name] = dict(path="/" + name, digest=sha, layer=ident, state="installed")
            artifacts.append(files[name])
    check(active, "missing dpkg status")
    check(files.keys() == required_files(descriptor["digest"]), "missing required application files")
    return dict(
        schema_version=1,
        image=dict(platform="linux/" + arch, digest=descriptor["digest"], layers=layers),
        packages=[
            dict(**row["package"], layer=row["layer"], state=row["state"]) for row in history
        ],
        artifacts=artifacts,
    )


def verified_inventory(dest, *, visit=None):
    expected = json.loads((dest / "redistribution.json").read_bytes())
    arch = expected["image"]["platform"].removeprefix("linux/")
    diffs = [layer["diff_id"] for layer in expected["image"]["layers"]]
    report = inventory(dest / "image", arch, diffs, visit=visit)
    check(report == expected, "redistribution inventory differs from image")
    return report


def main(engine, runtime):
    os.umask(0o077)
    tag = "localhost/tangguard:dev"
    (image,) = json.loads(subprocess.check_output([engine, "image", "inspect", tag]))
    arch = image["Architecture"]
    check(arch in ("amd64", "arm64"), "unsupported architecture")
    dest = Path("dist") / ("linux-" + arch)
    dest.mkdir(parents=True, exist_ok=True)
    output = dest / "redistribution.json"
    (dest / "notices.tar.gz").unlink(missing_ok=True)
    (dest / "debian-sources.tar").unlink(missing_ok=True)
    (dest / "sbom.spdx.json").unlink(missing_ok=True)
    (dest / "vulnerabilities.json").unlink(missing_ok=True)
    output.unlink(missing_ok=True)
    transport = "containers-storage" if runtime == "podman" else "docker-daemon"
    layout = dest / "image"
    subprocess.run(
        ["skopeo", "copy", "--format", "oci", f"{transport}:{tag}", f"oci:{layout}:runtime"],
        check=True,
    )
    report = inventory(layout, arch, image["RootFS"]["Layers"])
    with tempfile.NamedTemporaryFile(dir=dest, mode="w", delete=False) as tmp:
        json.dump(report, tmp, indent=2)
        tmp.write("\n")
    os.replace(tmp.name, output)
    print(output, report["image"]["digest"])


if __name__ == "__main__":
    main(*sys.argv[1:])
