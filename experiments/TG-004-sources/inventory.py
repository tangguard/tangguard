"""Verify and index a fresh private collect.sh sample, not arbitrary archives."""

import hashlib
import json
import os
from pathlib import Path
import sys
import tarfile


def require(ok, label):
    if not ok:
        sys.exit(f"Inventory mismatch: {label}")


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fields(text):
    return dict(
        line.split(": ", 1)
        for line in text.splitlines()
        if not line.startswith(" ") and ": " in line
    )


def checksums(text):
    rows = text.split("\nChecksums-Sha256:\n", 1)[1].splitlines()
    files = {}
    for row in rows:
        if not row.startswith(" "):
            break
        sha, size, name = row.split()
        require(name == Path(name).name and name not in files, name)
        files[name] = (sha, int(size))
    require(files, "empty SHA256 list")
    return files


def indexes(kind, wanted):
    found = {}
    for path in sorted(Path("debian/indexes").glob("*_" + kind)):
        suite, part = path.name.rsplit("_main_", 1)
        release = path.with_name(suite + "_InRelease").read_text()
        key = "main/" + part.replace("_", "/")
        require(
            [digest(path), str(path.stat().st_size), key]
            in [line.split() for line in release.splitlines()],
            path,
        )
        for stanza in path.read_text().split("\n\n"):
            if not stanza or stanza.splitlines()[0].removeprefix("Package: ") not in wanted:
                continue
            data = fields(stanza)
            pair = (data["Package"], data["Version"])
            if kind == "Sources":
                value = checksums(stanza)
            else:
                pair += (data["Architecture"],)
                src, _, rev = data.get("Source", data["Package"]).partition(" (")
                value = (data["SHA256"], src, rev.removesuffix(")") or data["Version"])
            require(found.setdefault(pair, value) == value, pair)
    return found


def debian():
    rows = {}
    for stage in ("base", "image"):
        rows[stage] = [line.split("\t") for line in Path(stage + ".tsv").read_text().splitlines()]
        require(rows[stage], stage)
    all_rows = rows["base"] + rows["image"]
    binaries = indexes("Packages", {r[0] for r in all_rows})
    sources = indexes("Sources", {r[3] for r in all_rows})
    packages = []
    for stage, records in rows.items():
        with tarfile.open(stage + "-notices.tar") as notices:
            require(
                any(m.isfile() and m.name.startswith("common-licenses/") for m in notices), stage
            )
            for name, version, arch, src, rev in records:
                notice = notices.extractfile(f"doc/{name}/copyright").read()
                require(notice, name)
                sha, source, revision = binaries[name, version, arch]
                require((src, rev) == (source, revision), name)
                packages.append(
                    dict(
                        stage=stage,
                        name=name,
                        version=version,
                        arch=arch,
                        source=src,
                        revision=rev,
                        deb_sha256=sha,
                        copyright_sha256=hashlib.sha256(notice).hexdigest(),
                    )
                )
    directory = Path("debian/sources")
    expected = set()
    bundles = []
    for src, rev in sorted({tuple(r[3:]) for r in all_rows}):
        files = sources[src, rev]
        for name, (sha, size) in files.items():
            path = directory / name
            require(
                not path.is_symlink() and path.stat().st_size == size and digest(path) == sha, path
            )
            expected.add(name)
        (dsc,) = [name for name in files if name.endswith(".dsc")]
        text = (directory / dsc).read_text()
        meta = fields(text)
        require((meta["Source"], meta["Version"]) == (src, rev), dsc)
        require(checksums(text) == {n: v for n, v in files.items() if n != dsc}, dsc)
        bundles.append(dict(source=src, version=rev, files=files))
    require(expected == {p.name for p in directory.iterdir()}, "source directory")
    print(len(bundles), "source revisions;", len(expected), "files")
    return packages, bundles


def layers(image, base, packages):
    manifest = json.loads(Path("manifest.json").read_text())
    require("sha256:" + digest("manifest.json") == image["Digest"], "manifest")
    require(manifest["config"]["digest"] == "sha256:" + image["Id"], "config")
    ids = image["RootFS"]["Layers"]
    require(len(manifest["layers"]) == len(ids), "manifest layers")
    require(base["RootFS"]["Layers"] == ids[:1], "base layer")
    entries = []
    application = {}
    statuses = []
    with tarfile.open("image.tar") as archive:
        (saved,) = json.load(archive.extractfile("manifest.json"))
        config = archive.extractfile(saved["Config"]).read()
        require(hashlib.sha256(config).hexdigest() == image["Id"], "saved config")
        require(json.loads(config)["rootfs"]["diff_ids"] == ids, "layer order")
        for i, (name, ident) in enumerate(zip(saved["Layers"], ids, strict=True)):
            stream = archive.extractfile(name)
            require("sha256:" + hashlib.file_digest(stream, "sha256").hexdigest() == ident, name)
            with tarfile.open(fileobj=archive.extractfile(name)) as layer:
                for member in layer:
                    path = member.name.removeprefix("./")
                    entry = dict(
                        layer=i,
                        path=path,
                        mode=member.mode,
                        uid=member.uid,
                        gid=member.gid,
                        type=member.type.decode(),
                        target=member.linkname,
                    )
                    if member.isfile():
                        sha = hashlib.file_digest(layer.extractfile(member), "sha256").hexdigest()
                        entry["sha256"] = sha
                        if path == "var/lib/dpkg/status":
                            statuses.append(i)
                            stage = ("base", "image")[i]
                            records = layer.extractfile(member).read().decode().split("\n\n")
                            installed = {
                                (p["Package"], p["Version"], p["Architecture"])
                                for p in map(fields, records)
                                if p.get("Status") == "install ok installed"
                            }
                            expected = {
                                (p["name"], p["version"], p["arch"])
                                for p in packages
                                if p["stage"] == stage
                            }
                            require(installed == expected, stage + " package coverage")
                        if i >= 2:
                            if path in application:
                                require(path == "usr/share/tangguard/getting-started.txt", path)
                                with tarfile.open("tangguard.tar") as source:
                                    template = source.extractfile("containers/getting-started.txt")
                                    require(
                                        hashlib.file_digest(template, "sha256").hexdigest()
                                        == application[path],
                                        "onboarding template",
                                    )
                            application[path] = sha
                    elif i >= 2:
                        require(member.isdir(), path)
                    entries.append(entry)
    require(statuses == [0, 1], "review changed package layer layout")
    for line in Path("rebuilt.sha256").read_text().splitlines():
        sha, name = line.split()
        if name == "tangguard-worker":
            prefix = "usr/libexec/"
        elif name in ("tangguard", "tangguardctl"):
            prefix = "usr/local/bin/"
        else:
            prefix = "usr/share/doc/tangguard/"
        require(application.pop(prefix + name) == sha, name)
    require(
        set(application)
        == {"usr/local/bin/entrypoint.sh", "usr/share/tangguard/getting-started.txt"},
        "runtime packaging",
    )
    with tarfile.open("tangguard.tar") as source:
        for path, sha in application.items():
            data = source.extractfile("containers/" + Path(path).name).read()
            require(
                hashlib.sha256(data.replace(b"@IMAGE_REF@", b"localhost/tangguard:dev")).hexdigest()
                == sha,
                path,
            )
    print(len(ids), "layers;", len(entries), "members; application rebuild matched")
    return entries


def main():
    os.umask(0o077)
    os.chdir(sys.argv[1])
    output = Path("inventory.json")
    output.unlink(missing_ok=True)
    packages, sources = debian()
    image, base = [json.loads(Path(stage + ".json").read_text())[0] for stage in ("image", "base")]
    entries = layers(image, base, packages)
    hashes = {
        p.name: digest(p) for p in sorted(Path(".").iterdir()) if p.is_file() and p.suffix != ".log"
    }
    report = dict(
        platform=image["Os"] + "/" + image["Architecture"],
        manifest=image["Digest"],
        revision=Path("revision").read_text().strip(),
        sha256=hashes,
        packages=packages,
        sources=sources,
        members=entries,
    )
    output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
