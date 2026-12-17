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
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return buffer.getvalue()


class InventoryTests(unittest.TestCase):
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
        (self.root / "index.json").write_text(json.dumps(dict(manifests=[descriptor])))
        return diffs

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
