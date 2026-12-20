"""Exercise source archive checks without network access or an engine."""

import hashlib
import io
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sources

ORIGINAL = b"shared original"
NAME = "sample_1.orig.tar.xz"


def descriptor(version, data=ORIGINAL):
    sha = hashlib.sha256(data).hexdigest()
    return (
        f"Source: sample\nVersion: {version}\nChecksums-Sha256:\n" f" {sha} {len(data)} {NAME}\n"
    ).encode()


def write(path, files):
    with tarfile.open(path, "w") as archive:
        for name, data in files:
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))


class SourceTests(unittest.TestCase):
    def test_collection(self):
        packages = [
            dict(source=dict(name="sample", version=version), state=state,
                 built_using=[], static_built_using=[])
            for version, state in [
                ("1:1-1", "superseded"),
                ("1:1-2", "installed"),
                ("1:1-1", "removed"),
            ]
        ]
        report = dict(image=dict(digest="sha256:" + "a" * 64), packages=packages)
        files = [
            (NAME, ORIGINAL),
            ("sample_1-1.dsc", descriptor("1:1-1")),
            ("sample_1-2.dsc", descriptor("1:1-2")),
        ]

        def fake_fetch(engine, pairs, snapshot, path):
            self.assertEqual(pairs, {("sample", "1:1-1"), ("sample", "1:1-2")})
            write(path, files)

        with tempfile.TemporaryDirectory() as tmp, patch.object(
            sources, "verified_inventory", return_value=report
        ), patch.object(sources, "fetch", fake_fetch):
            output = Path(tmp) / "debian-sources.tar"
            sources.collect(Path(tmp), "unused", "")
            with tarfile.open(output) as archive:
                self.assertEqual(
                    archive.extractfile("IMAGE").read().decode().strip(), report["image"]["digest"]
                )
                pairs = sources.requests(report)
                sources.verify(archive, pairs, image=report["image"]["digest"])
            with tarfile.open(output) as archive, self.assertRaisesRegex(ValueError, "IMAGE"):
                sources.verify(archive, pairs, image="wrong")
            with tarfile.open(output) as archive:
                sums = archive.extractfile("SHA256SUMS").read().decode().splitlines()
                self.assertEqual(len(sums), 4)
                for line in sums:
                    sha, name = line.split()
                    self.assertEqual(
                        sha, hashlib.file_digest(archive.extractfile(name), "sha256").hexdigest()
                    )
            files.pop()
            with self.assertRaisesRegex(ValueError, "missing source revisions"):
                sources.collect(Path(tmp), "unused", "")
            self.assertFalse(output.exists())

    def test_reject_incomplete_or_conflicting_files(self):
        dsc = ("sample.dsc", descriptor("1"))
        payload = (NAME, ORIGINAL)
        for files in [
            [dsc],
            [dsc, (NAME, b"X" * len(ORIGINAL))],
            [dsc, payload, payload],
            [dsc, payload, ("../escape", b"")],
            [dsc, payload, ("extra", b"")],
            [dsc, payload, ("other.dsc", descriptor("2", b"other"))],
        ]:
            with self.subTest(files=files), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "sample.tar"
                write(path, files)
                pairs = {("sample", "1")}
                if files[-1][0] == "other.dsc":
                    pairs.add(("sample", "2"))
                with tarfile.open(path) as archive, self.assertRaises(ValueError):
                    sources.verify(archive, pairs)
