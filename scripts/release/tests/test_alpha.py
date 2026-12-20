"""Exercise two synthetic native exports, including Skopeo index transport."""

import hashlib
import json
import lzma
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from test_inventory import inv, layer, package
from test_sources import descriptor, NAME, ORIGINAL
import alpha


def fixture(root, arch, *, omit_embedded=False, copyright_data=b"sample attribution"):
    dest = root / ("linux-" + arch)
    layout = dest / "image"
    blobs = layout / "blobs/sha256"
    blobs.mkdir(parents=True)

    def put(kind, data):
        digest = hashlib.sha256(data).hexdigest()
        (blobs / digest).write_bytes(data)
        return dict(mediaType=inv.OCI + kind, digest="sha256:" + digest, size=len(data))

    status = package("demo", "1", "Built-Using: sample (= 1)\n").replace(b"arm64", arch.encode())
    data = layer({inv.STATUS: status, **dict.fromkeys(inv.ARTIFACTS, b"app")})
    content = put("layer.v1.tar", data)
    labels = {"org.opencontainers.image.version": "v", "org.opencontainers.image.revision": "r"}
    diffs = [content["digest"]]
    conf = dict(os="linux", architecture=arch, rootfs=dict(diff_ids=diffs, type="layers"),
                config=dict(Labels=labels))
    manifest = dict(schemaVersion=2, mediaType=inv.OCI + "manifest.v1+json",
                    config=put("config.v1+json", alpha.encode(conf)), layers=[content])
    item = put("manifest.v1+json", alpha.encode(manifest))
    item["annotations"] = {"org.opencontainers.image.ref.name": "runtime"}
    (layout / "index.json").write_text(json.dumps(dict(manifests=[item])))
    (dest / "redistribution.json").write_bytes(alpha.encode(inv.inventory(layout, arch, diffs)))
    name = f"TangGuard linux/{arch}@{item['digest']}"
    (dest / "sbom.spdx.json").write_bytes(alpha.encode(dict(name=name)))
    payloads = {
        "IMAGE": (item["digest"] + "\n").encode(),
        "demo.dsc": descriptor("1").replace(b"Source: sample", b"Source: demo"),
        NAME: ORIGINAL,
    }
    if not omit_embedded:
        delta = lzma.compress(layer({"debian/copyright": copyright_data}))
        payloads["sample_1.debian.tar.xz"] = delta
        payloads["sample.dsc"] = descriptor("1", delta).replace(
            NAME.encode(), b"sample_1.debian.tar.xz"
        )
    payloads["SHA256SUMS"] = alpha.sources.checksums(
        {name: hashlib.sha256(data).hexdigest() for name, data in payloads.items()}
    )
    (dest / "debian-sources.tar").write_bytes(layer(payloads))
    (dest / "scan.sha256").write_text("a" * 64)
    for path in ("notices.tar.gz", "tangguard-source.tar.gz", "snapshot.txt"):
        (dest / path).write_bytes(b"fixture")


class AlphaTests(unittest.TestCase):
    def test_reject_invalid_embedded_notice(self):
        for data in (b" ", "../link"):
            with self.subTest(data=data), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                fixture(root, "amd64", copyright_data=data)
                with self.assertRaisesRegex(ValueError, "copyright"):
                    alpha.platform(root / "linux-amd64", "amd64", "v", "r")

    def test_incomplete_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "linux-amd64"
            fixture(root, "amd64", omit_embedded=True)
            with self.assertRaisesRegex(ValueError, "missing source revisions"):
                alpha.platform(dest, "amd64", "v", "r")

    def test_corrupt_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture(root, "amd64")
            dest = root / "linux-amd64"
            path = dest / "debian-sources.tar"
            original = path.read_bytes()
            for old, new, error in [
                (b"  sample.dsc\n", b"  absent.dsc\n", "SHA256SUMS"),
                (ORIGINAL, b"x" * len(ORIGINAL), "corrupt"),
            ]:
                with self.subTest(error=error):
                    path.write_bytes(original.replace(old, new))
                    with self.assertRaisesRegex(ValueError, error):
                        alpha.platform(dest, "amd64", "v", "r")

    def test_promotion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for arch in ("amd64", "arm64"):
                fixture(root, arch)

            def assemble(name, revision="r"):
                return alpha.assemble(root, root / name, "v", revision, "11")

            original = assemble("review")
            self.assertIn(
                b"sample attribution",
                (root / "review/assets/linux-arm64-embedded-notices.txt").read_bytes(),
            )
            self.assertEqual(original, assemble("publish"))
            if shutil.which("skopeo"):
                subprocess.run(["skopeo", "copy", "--all", "--preserve-digests",
                                f"oci:{root}/publish/image:alpha", f"oci:{root}/copy:alpha"], check=True)
                index = json.loads((root / "copy/index.json").read_bytes())
                self.assertEqual(index["manifests"][0]["digest"], original[1])
            with self.assertRaisesRegex(ValueError, "revision"):
                assemble("wrong", "other")
            (root / "linux-arm64/notices.tar.gz").write_bytes(b"changed")
            self.assertNotEqual(original[0], assemble("altered")[0])
            (root / "linux-arm64/tangguard-source.tar.gz").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "source mismatch"):
                assemble("different")
