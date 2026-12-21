"""Verify that public release evidence cannot be substituted across tags or builds."""

import json
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify_release as public


class PublishedRelease(unittest.TestCase):
    def test_release_identity(self):
        tag = "v0.1.0-alpha.2"
        revision = "a" * 40
        assets = [dict(name=name, digest=dict(sha256="b" * 64)) for name in public.ASSETS]
        release = dict(id=45, immutable=True, draft=False, prerelease=True, tag_name=tag,
                       target_commitish=revision, assets=assets)
        commit = dict(uri=f"pkg:github/{public.REPO}@{tag}", digest=dict(sha1=revision))
        predicate = dict(repository=public.REPO, tag=tag, databaseId="45")
        statement = dict(predicate=predicate, subject=[commit, *assets])
        actual, signed = public.release_identity(tag, release, statement)
        self.assertEqual(actual, revision)
        for change in (dict(immutable=False), dict(id=46), dict(target_commitish="b" * 40),
                       dict(tag_name="other"), dict(assets=assets[:-1])):
            with self.assertRaises(ValueError):
                public.release_identity(tag, dict(release, **change), statement)
        with self.assertRaises(ValueError):
            public.release_identity(tag, release, dict(statement, subject=[commit, *assets, assets[0]]))
        lines = [f"{value}  {name}\n" for name, value in signed.items() if name != "SHA256SUMS"]
        public.checksums("".join(lines), signed)
        for invalid in (lines[:-1], lines + lines[:1], [lines[0].replace("b", "c"), *lines[1:]]):
            with self.assertRaises(ValueError):
                public.checksums("".join(invalid), signed)

    def test_provenance(self):
        items = [dict(platform=dict(os="linux", architecture=a)) for a in ("amd64", "arm64")]
        doc = dict(repository="https://github.com/" + public.REPO, workflow=public.local.WORKFLOW,
                   version="version", commit="commit", index="digest", platforms=items, run="123")
        public.provenance(doc, "commit", "version", "digest", items)
        for key in ("workflow", "version", "commit", "index", "repository", "run"):
            with self.assertRaises(ValueError):
                public.provenance(dict(doc, **{key: "wrong"}), "commit", "version", "digest", items)
        with self.assertRaises(ValueError):
            public.provenance(dict(doc, platforms=items[:1]), "commit", "version", "digest", items[:1])

    def test_reject_ambiguous_or_mutable_input(self):
        script = Path(__file__).resolve().parents[2] / "verify"
        for args in (["alpha"], ["latest"], ["../v0.1.0-alpha.1"], ["--candidate", "0"],
                     ["v0.1.0-alpha.1", "--candidate", "12"]):
            result = subprocess.run([script, "--json", *args], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stdout)["error"], "invalid_arguments")
