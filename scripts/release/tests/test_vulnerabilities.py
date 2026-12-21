"""Offline controls for the optional scanner. No registry or scanner needed."""

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vulnerabilities as scan
import evidence


class ScanTests(unittest.TestCase):
    def test_artifact_selection(self):
        def artifact(arch, ident):
            return dict(name="linux-" + arch, id=ident, expired=False, digest="sha256:" + "a"*64)

        a, b = artifact("amd64", 21), artifact("arm64", 31)
        self.assertEqual(evidence.artifacts(dict(total_count=2, artifacts=[b, a])), "21,31")
        for pair in ([a, a], [a, dict(b, expired=True)], [a, dict(b, digest=None)], [a]):
            with self.assertRaises((ValueError, TypeError)):
                evidence.artifacts(dict(total_count=2, artifacts=pair))

    def test_database_clock(self):
        now = datetime(2026, 12, 18, 3, tzinfo=timezone.utc)
        stamp = "2026-12-16T03:00:00.000000000Z"
        data = {"Version": 2, "UpdatedAt": stamp, "DownloadedAt": now.isoformat()}
        scan.fresh(scan.metadata(data), now)
        for updated in (now + timedelta(seconds=1), now - timedelta(hours=48, seconds=1)):
            with self.assertRaises(ValueError):
                scan.fresh(updated, now)
        for bad in (
            {"Version": 2},
            dict(data, Version=1),
            dict(data, UpdatedAt="2026-12-18"),
            dict(data, UpdatedAt="2026-13-18T03:00:00Z"),
        ):
            with self.assertRaises((ValueError, KeyError)):
                scan.metadata(bad)

    def test_feed_contents(self):
        data = json.dumps(dict(Version=2, UpdatedAt="2026-12-18T03:00:00Z")).encode()
        members = [("metadata.json", data), ("trivy.db", b"fixture")]
        for extra in (
            [],
            [members[1]],
            [("../escape", b"x")],
            [("extra", b"x")],
            [("trivy.db", b"")],
        ):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                path = root / "db.tar.gz"
                with tarfile.open(path, "w:gz") as archive:
                    for name, content in members[:1] + extra:
                        item = tarfile.TarInfo(name)
                        item.size = len(content)
                        archive.addfile(item, io.BytesIO(content))
                if extra == [members[1]]:
                    self.assertEqual(scan.unpack(path, root / "db").hour, 3)
                else:
                    with self.assertRaises(ValueError):
                        scan.unpack(path, root / "db")
                self.assertFalse((root / "escape").exists())

    def test_feed_substitution(self):
        sha = hashlib.sha256(b"good").hexdigest()
        raw = json.dumps(
            dict(
                schemaVersion=2,
                artifactType="application/vnd.aquasec.trivy.config.v1+json",
                layers=[
                    dict(
                        digest="sha256:" + sha,
                        size=4,
                        mediaType="application/vnd.aquasec.trivy.db.layer.v1.tar+gzip",
                    )
                ],
            )
        ).encode()
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            scan.subprocess, "check_output", return_value=raw
        ), patch.object(scan.subprocess, "run") as copy_feed:
            feed = Path(tmp) / "feed"
            feed.mkdir()
            (feed / sha).write_bytes(b"evil")
            for content, reason in [(b"{}", "manifest mismatch"), (raw, "layer mismatch")]:
                (feed / "manifest.json").write_bytes(content)
                with self.assertRaisesRegex(ValueError, reason):
                    scan.download(Path(tmp))
                self.assertIn(
                    scan.REPO + "@sha256:" + hashlib.sha256(raw).hexdigest(),
                    copy_feed.call_args.args[0],
                )

    def test_comparison(self):
        item = dict(PkgName="sample", InstalledVersion="1", VulnerabilityID="test", Severity="HIGH")
        report = dict(
            SchemaVersion=2,
            ArtifactType="spdx",
            Metadata=dict(ImageID="current"),
            Results=[
                dict(Type="debian", Target="/sbom.json", Vulnerabilities=[item]),
                dict(Type="gobinary", Target="usr/local/bin/tangguard"),
                dict(Type="gobinary", Target="usr/local/bin/tangguardctl"),
            ],
        )
        direct = copy.deepcopy(report)
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)
            (src / "redistribution.json").write_text('{"packages":[]}')
            private = src / "private"
            private.write_text(json.dumps(report))
            evidence.scan(src, private, False)
            evidence.scan(src, private, True)
            public = (src / "aggregate.json").read_text()
            self.assertNotIn("sample", public)
            self.assertNotIn("HIGH", public)
            # The count is unchanged but the advisory changed.
            private.write_text(json.dumps(report).replace('"test"', '"replacement"'))
            with self.assertRaisesRegex(ValueError, "rescan differ"):
                evidence.scan(src, private, True)
        fingerprint = scan.fingerprint(report, "current")
        report["Results"].reverse()
        self.assertEqual(scan.fingerprint(report, "current"), fingerprint)
        report["Results"].reverse()
        duplicate = copy.deepcopy(report)
        duplicate["Results"][0]["Vulnerabilities"].append(item)
        self.assertNotEqual(scan.fingerprint(duplicate, "current"), fingerprint)
        direct["ArtifactType"] = "container_image"
        direct["Results"][0]["Target"] = "/image"
        scan.compare(report, direct, "current")
        with self.assertRaisesRegex(ValueError, "subject"):
            scan.compare(report, direct, "old")
        for findings in (
            [],
            [item, item],
            [dict(item, FixedVersion="2")],
            [dict(item, Severity="LOW")],
        ):
            direct["Results"][0]["Vulnerabilities"] = findings
            with self.assertRaisesRegex(ValueError, "disagree"):
                scan.compare(report, direct, "current")
        direct["Results"].pop()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            scan.compare(report, direct, "current")
