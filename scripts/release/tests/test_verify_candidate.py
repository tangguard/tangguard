"""Local release boundary: signed identities, source and artifact substitution."""

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify_candidate as local


class LocalVerification(unittest.TestCase):
    def test_waiting_run_must_have_finished_qualification(self):
        repo = {"full_name": local.REPO}
        info = dict(id=45, repository=repo, head_repository=repo, head_branch="main",
                    event="workflow_dispatch", path=local.WORKFLOW, run_attempt=1,
                    head_sha="a"*40, display_title="Alpha 0.1.0-alpha.3 · release", status="waiting")
        jobs = [dict(name=name, conclusion="success") for name in (
            "gate", "review", "build (amd64, x)", "build (arm64, y)",
            "rescan (amd64, x)", "rescan (arm64, y)", "qualify")]
        self.assertEqual(local.candidate(info, jobs, "45"), ("0.1.0-alpha.3", "a"*40, "release"))
        for change in (dict(head_branch="dev"), dict(id=46), dict(run_attempt=2),
                       dict(path="other"), dict(head_repository={"full_name": "other/repo"})):
            with self.assertRaises(ValueError):
                local.candidate(dict(info, **change), jobs, "45")
        with self.assertRaises(ValueError):
            local.candidate(info, jobs[:-1], "45")

    def test_zip_confined_to_known_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "input.zip"
            for name in ("../escaped", "image/../../escaped", "/unknown", "image/blobs/sha256/xyz"):
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr(name, "bad")
                item = dict(size_in_bytes=path.stat().st_size, digest="sha256:" + local.alpha.sha(path))
                with self.assertRaisesRegex(ValueError, "entry"):
                    local.unpack(path, item, root / "out")
                self.assertFalse((root / "escaped").exists())
            with path.open("ab") as out:
                out.write(b"tampered")
            with self.assertRaisesRegex(ValueError, "ZIP mismatch"):
                local.unpack(path, dict(item, size_in_bytes=path.stat().st_size), root / "out")

    def test_wrong_invocation_or_subject_even_with_successful_gh(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            assets = root / "release/assets"
            assets.mkdir(parents=True)
            for name in ("SHA256SUMS", "oci-index.json"):
                (assets / name).write_bytes(b"fixture")
            digest = hashlib.sha256(b"fixture").hexdigest()
            for run, sha in (("2", digest), ("1", "b"*64)):
                invocation = f"https://github.com/{local.REPO}/actions/runs/{run}/attempts/1"
                statement = dict(predicate=dict(runDetails=dict(metadata=dict(invocationId=invocation))),
                                 subject=[dict(name="SHA256SUMS", digest=dict(sha256=sha))])
                data = json.dumps([dict(verificationResult=dict(statement=statement))]).encode()
                with patch.object(local.subprocess, "check_output", return_value=data):
                    with self.assertRaisesRegex(ValueError, "attested subject"):
                        local.attest(root, "a"*40, "1")
