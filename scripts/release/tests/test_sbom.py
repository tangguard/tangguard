"""Scanner-independent controls for the experimental SPDX reconciliation."""

import copy
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sbom


class Coverage(unittest.TestCase):
    def setUp(self):
        self.report = dict(
            packages=[
                dict(name="sample", version="1:2+3", architecture="all", state="installed"),
                dict(name="sample", version="1:1", architecture="all", state="superseded"),
            ]
        )
        self.deps = {path: [("stdlib", "v1", None)] for path in sbom.BINS}
        self.url = "pkg:deb/debian/sample@2%2B3?arch=all&epoch=1"

        def ref(url):
            return [dict(referenceType="purl", referenceLocator=url)]

        packages = [
            dict(
                name="/image",
                primaryPackagePurpose="CONTAINER",
                annotations=[dict(comment="ImageID: current")],
            ),
            dict(name="debian"),
            dict(name="sample", versionInfo="1:2+3", externalRefs=ref(self.url)),
        ]
        for path in sbom.BINS:
            packages.extend(
                [
                    dict(name=path),
                    dict(
                        name="stdlib",
                        versionInfo="v1",
                        externalRefs=ref("pkg:golang/stdlib@v1"),
                        sourceInfo="package found in: " + path,
                    ),
                ]
            )
        for i, p in enumerate(packages):
            p["SPDXID"] = f"SPDXRef-{i}"
        self.doc = dict(
            spdxVersion="SPDX-2.3",
            SPDXID="SPDXRef-DOCUMENT",
            dataLicense="CC0-1.0",
            creationInfo=dict(creators=["Tool: trivy-0.77.0"], created="2026-12-17T00:00:00Z"),
            documentNamespace="urn:uuid:test",
            packages=packages,
            relationships=[
                dict(
                    spdxElementId="SPDXRef-DOCUMENT",
                    relationshipType="DESCRIBES",
                    relatedSpdxElement="SPDXRef-0",
                )
            ],
        )

    def test_identity(self):
        sbom.reconcile(self.doc, self.report, "current", self.deps)
        with self.assertRaisesRegex(ValueError, "wrong scanner image"):
            sbom.reconcile(self.doc, self.report, "old", self.deps)
        self.doc["relationships"][0]["relatedSpdxElement"] = "missing"
        with self.assertRaisesRegex(ValueError, "dangling"):
            sbom.reconcile(self.doc, self.report, "current", self.deps)

    def test_package_mismatches(self):
        for url in [
            self.url.replace("all", "amd64"),
            self.url.replace("epoch=1", "epoch=2"),
            self.url.replace("2%2B3", "1"),
        ]:
            doc = copy.deepcopy(self.doc)
            doc["packages"][2]["externalRefs"][0]["referenceLocator"] = url
            with self.assertRaises(ValueError):
                sbom.reconcile(doc, self.report, "current", self.deps)
        for index in (2, -1):
            doc = copy.deepcopy(self.doc)
            doc["packages"].pop(index)
            with self.assertRaises(ValueError):
                sbom.reconcile(doc, self.report, "current", self.deps)
        self.report["packages"][1]["state"] = "installed"
        with self.assertRaisesRegex(ValueError, "Debian package"):
            sbom.reconcile(self.doc, self.report, "current", self.deps)

    def test_application(self):
        with tempfile.TemporaryDirectory() as tmp:
            worker = Path(tmp) / "worker"
            worker.write_bytes(b"worker")
            sha = hashlib.sha256(b"worker").hexdigest()
            name = "usr/libexec/tangguard-worker"
            report = dict(
                image=dict(platform="linux/amd64", digest="sha256:" + "a" * 64),
                artifacts=[dict(path="/" + name, digest="sha256:" + sha, state="installed")],
            )

            def supplement():
                doc = copy.deepcopy(self.doc)
                sbom.supplement(doc, doc["packages"][0], report, {name: worker})
                return doc

            doc = supplement()
            self.assertIn(report["image"]["digest"], doc["name"])
            self.assertEqual(doc["files"][0]["checksums"][0]["checksumValue"], sha)
            worker.write_bytes(b"broken")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                supplement()
            report["artifacts"].clear()
            with self.assertRaisesRegex(ValueError, "missing"):
                supplement()
