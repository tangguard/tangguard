"""Synthetic OCI fixtures; no engine, network or filesystem extraction."""

import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory as inv
import notices
import sources


def package(name, version, source=""):
    return (
        f"Package: {name}\nVersion: {version}\nArchitecture: arm64\n"
        f"Status: install ok installed\n{source}"
        "Description: test\n Source: ignored\n\n"
    ).encode()


def layer(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            if isinstance(data, str):
                member.type = tarfile.SYMTYPE
                member.linkname = data
                archive.addfile(member)
                continue
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return buffer.getvalue()


class InventoryTests(unittest.TestCase):
    def test_embedded_history(self):
        old = package("demo", "2+b1", "Source: demo (2)\nBuilt-Using: liba (= 1:2-3),\n"
                      " libb (= 3)\nStatic-Built-Using: liba (= 1:2-3), libc (= 1~rc1)\n")
        new = package("demo", "3", "Static-Built-Using: libc (= 2)\n")
        diffs = self.fixture(
            layer({inv.STATUS: old, **dict.fromkeys(inv.ARTIFACTS, b"app")}),
            layer({inv.STATUS: new}),
        )
        report = inv.inventory(self.root, "arm64", diffs)
        first, second = report["packages"]
        self.assertEqual(first["state"], "superseded")
        self.assertEqual([x["name"] for x in first["built_using"]], ["liba", "libb"])
        self.assertEqual(second["built_using"], [])
        self.assertEqual(sources.requests(report), {
            ("demo", "2"), ("demo", "3"), ("liba", "1:2-3"), ("libb", "3"),
            ("libc", "1~rc1"), ("libc", "2"),
        })

    def test_embedded_relations_require_exact_versions(self):
        for value in ("", "liba", "liba (>= 1)", "liba (= 1),", "liba (= 1) | libb (= 2)",
                      "liba (= 1),\n invalid", "liba (= 1)\nbuilt-using: libb (= 1)"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                inv.packages(package("demo", "1", f"Built-Using: {value}\n"), "arm64")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.blobs = self.root / "blobs/sha256"
        self.blobs.mkdir(parents=True)

    def put(self, kind, data):
        sha = hashlib.sha256(data).hexdigest()
        (self.blobs / sha).write_bytes(data)
        return dict(mediaType=inv.OCI + kind, digest="sha256:" + sha, size=len(data))

    def fixture(self, *layers):
        diffs = ["sha256:" + hashlib.sha256(data).hexdigest() for data in layers]
        config = dict(os="linux", architecture="arm64", rootfs=dict(diff_ids=diffs, type="layers"))
        manifest = dict(
            schemaVersion=2,
            config=self.put("config.v1+json", json.dumps(config).encode()),
            layers=[self.put("layer.v1.tar+gzip", gzip.compress(data)) for data in layers],
        )
        descriptor = self.put("manifest.v1+json", json.dumps(manifest).encode())
        descriptor["annotations"] = {"org.opencontainers.image.ref.name": "runtime"}
        (self.root / "index.json").write_text(json.dumps(dict(manifests=[descriptor])))
        return diffs

    def test_notices(self):
        prefix = "usr/share/doc/"
        first = {
            inv.STATUS: package("example", "1") + package("gone", "1"),
            prefix + "example/copyright": b"old",
            prefix + "gone": "example",
        }
        second = {
            inv.STATUS: package("example", "2"),
            prefix + "example/copyright": b"new",
            prefix + "example/.wh..wh..opq": b"",
            prefix + ".wh.gone": b"",
            **dict.fromkeys(inv.ARTIFACTS, b"app"),
            **{f"usr/share/common-licenses/{name}": b"license" for name in notices.REQUIRED},
            "usr/share/common-licenses/GPL": "GPL-3",
        }
        diffs = self.fixture(layer(first), layer(second))
        report = inv.inventory(self.root, "arm64", diffs)
        dest = self.root / "output"
        dest.mkdir()
        (dest / "image").symlink_to(self.root)
        evidence = dest / "redistribution.json"
        evidence.write_text(json.dumps(report))
        output = dest / "notices.tar.gz"
        notices.collect(dest)
        original = output.read_bytes()
        notices.collect(dest)
        self.assertEqual(original, output.read_bytes())
        with tarfile.open(output) as archive:
            index = json.load(archive.extractfile("index.json"))
            self.assertEqual(index["image"], report["image"])
            self.assertTrue(all(m.isfile() and m.mtime == 0 for m in archive))
            for row in index["packages"]:
                data = archive.extractfile(row["notice"]).read()
                self.assertEqual(data, b"old" if row["version"] == "1" else b"new")
                self.assertEqual(index["sha256"][row["notice"]], hashlib.sha256(data).hexdigest())
            self.assertEqual(archive.extractfile("common-licenses/GPL").read(), b"license")
        report["packages"].pop()
        evidence.write_text(json.dumps(report))
        with self.assertRaisesRegex(ValueError, "inventory differs"):
            notices.collect(dest)
        self.assertFalse(output.exists())

    def test_package_whiteouts(self):
        prefix = "usr/share/doc/"
        doc = prefix + "example/copyright"
        old = inv.packages(package("example", "1"), "arm64")
        new = inv.packages(package("example", "2"), "arm64")
        for marker in (".wh.example", "example/.wh.copyright", "example/.wh..wh..opq"):
            deletion = {prefix + marker: b""}
            for changes in (deletion, {**deletion, doc: b"new"}, {doc: b"new", **deletion}):
                with self.subTest(paths=list(changes)):
                    collector = notices.Notices()
                    collector.visit(io.BytesIO(layer({doc: b"old"})), old)
                    if doc not in changes:
                        with self.assertRaisesRegex(ValueError, "missing notice"):
                            collector.visit(io.BytesIO(layer(changes)), new)
                    else:
                        collector.visit(io.BytesIO(layer(changes)), new)
                        self.assertEqual(collector.resolve(Path(doc)), b"new")
                    self.assertEqual(collector.files["debian/example/1/arm64/copyright"], b"old")

    def test_whiteout_restrictions(self):
        collector = notices.Notices()
        alias = "usr/share/doc/example"
        files = {alias: "other", "usr/share/doc/other/copyright": b"old"}
        collector.visit(io.BytesIO(layer(files)), inv.packages(package("example", "1"), "arm64"))
        with self.assertRaisesRegex(ValueError, "whiteout below non-directory"):
            collector.visit(io.BytesIO(layer({alias + "/.wh.copyright": b""})), None)
        for name, value in [
            ("doc/.wh.tangguard", b""),
            ("doc/tangguard/.wh.LICENSE", b""),
            ("doc/.wh..wh..opq", b""),
            ("common-licenses/.wh.GPL", b""),
            ("doc/example/.wh.", b""),
            ("doc/example/.wh..wh.bad", b""),
            ("doc/example/.wh.copyright", b"payload"),
            ("doc/example/.wh.copyright", "link"),
        ]:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "whiteout"):
                files = {"usr/share/" + name: value}
                notices.Notices().visit(io.BytesIO(layer(files)), None)

    def test_notice_failures(self):
        doc = "usr/share/doc/example"
        snapshot = inv.packages(package("example", "1"), "arm64")
        for files in [
            {},
            {doc: "absent"},
            {doc: "example"},
            {doc: "../other"},
            {doc + "/copyright": "/etc/passwd"},
            {doc + "/copyright": b" "},
            {"usr/share/.wh.common-licenses": b""},
        ]:
            with self.subTest(files=files), self.assertRaises(ValueError):
                notices.Notices().visit(io.BytesIO(layer(files)), snapshot)
        collector = notices.Notices()
        collector.visit(io.BytesIO(layer({doc + "/copyright": b"one"})), snapshot)
        with self.assertRaisesRegex(ValueError, "missing common license"):
            collector.finish({})
        with self.assertRaisesRegex(ValueError, "conflicting notice"):
            collector.visit(io.BytesIO(layer({doc + "/copyright": b"two"})), None)

    def test_reused_layout(self):
        layers = self.fixture(
            layer({inv.STATUS: package("example", "1"), **dict.fromkeys(inv.ARTIFACTS, b"data")})
        )
        index = self.root / "index.json"
        selected = json.loads(index.read_bytes())["manifests"][0]
        index.write_text(json.dumps(dict(manifests=[{"digest": "obsolete"}, selected])))
        self.assertEqual(
            inv.inventory(self.root, "arm64", layers)["image"]["digest"], selected["digest"]
        )
        for manifests in ([], [selected, selected]):
            index.write_text(json.dumps(dict(manifests=manifests)))
            with self.assertRaisesRegex(ValueError, "exactly one runtime"):
                inv.inventory(self.root, "arm64", layers)

    def test_history(self):
        same = package("stable", "1:2.0-1")
        old = same + package("gone", "1") + package("libfoo", "1")
        new = same + package("libfoo", "2-1+b2", "Source: foo (2-1)\n")
        path = "usr/share/tangguard/getting-started.txt"
        layers = self.fixture(
            layer({inv.STATUS: old, path: b"original"}),
            layer({inv.STATUS: new}),
            layer({p: b"new" for p in inv.ARTIFACTS}),
        )
        report = inv.inventory(self.root, "arm64", layers)
        rows = report["packages"]
        self.assertEqual(
            [(p["name"], p["state"]) for p in rows],
            [
                ("gone", "removed"),
                ("libfoo", "superseded"),
                ("stable", "installed"),
                ("libfoo", "installed"),
            ],
        )
        self.assertEqual(rows[3]["source"], dict(name="foo", version="2-1"))
        self.assertEqual(rows[2]["source"]["version"], "1:2.0-1")
        self.assertEqual(rows[3]["layer"], report["image"]["layers"][1]["digest"])
        copies = [a for a in report["artifacts"] if a["path"] == "/" + path]
        self.assertEqual([a["state"] for a in copies], ["superseded", "installed"])
        self.assertEqual(copies[1]["digest"], "sha256:" + hashlib.sha256(b"new").hexdigest())

    def test_corruption(self):
        diffs = self.fixture(layer({inv.STATUS: package("example", "1")}))
        with self.assertRaisesRegex(ValueError, "differs from local"):
            inv.inventory(self.root, "arm64", [])
        with self.assertRaisesRegex(ValueError, "missing required"):
            inv.inventory(self.root, "arm64", diffs)
        for blob in self.blobs.iterdir():
            if blob.read_bytes().startswith(b"\x1f\x8b"):
                blob.write_bytes(bytes(blob.stat().st_size))
        with self.assertRaisesRegex(ValueError, "corrupt OCI"):
            inv.inventory(self.root, "arm64", diffs)

    def test_ambiguous_evidence(self):
        pkg = package("example", "1")
        for name, data in [
            (inv.STATUS, pkg + pkg),
            ("var/lib/.wh.dpkg", b""),
            ("usr/local/bin/.wh..wh..opq", b""),
            ("../escape", b""),
            ("usr/local/bin/unreviewed", b"new"),
        ]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                inv.inspect_layer(io.BytesIO(layer({name: data})), "arm64")
