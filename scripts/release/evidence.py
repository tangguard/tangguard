"""Publish only aggregate scan evidence; compare fresh native replays before approval."""

import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import alpha
from inventory import check, verified_inventory
import notices
import vulnerabilities


def summary(report, inventory):
    config = report["Metadata"]["ImageID"]
    _, findings = vulnerabilities.results(report, config, "spdx")
    packages = [{k: v for k, v in p.items() if k != "layer"} for p in inventory["packages"]]
    return {
        "fingerprint": vulnerabilities.fingerprint(report, config),
        "records": findings.total(),
        "advisories": len({row[3] for row in findings}),
        # Compare findings across releases independently of image identity.
        "findings": hashlib.sha256(alpha.encode(sorted(map(json.dumps, findings.elements())))).hexdigest(),
        "packages": hashlib.sha256(alpha.encode(packages)).hexdigest(),
    }


def scan(src, report, replay):
    data = summary(json.loads(report.read_bytes()), json.loads((src / "redistribution.json").read_bytes()))
    path = src / "aggregate.json"
    if replay:
        check(path.read_bytes() == alpha.encode(data), "build and native rescan differ")
    else:
        path.write_bytes(alpha.encode(data))


def artifacts(response):
    items = sorted(response["artifacts"], key=lambda a: a["name"])
    check(response["total_count"] == 2 and [a["name"] for a in items] ==
          ["linux-amd64", "linux-arm64"], "unexpected artifact set")
    for item in items:
        check(not item["expired"] and type(item["id"]) is int and item["id"] > 0
              and re.fullmatch("sha256:[0-9a-f]{64}", item["digest"]), "invalid artifact")
    return ",".join(str(a["id"]) for a in items)


def verify_notices(src):
    collector = notices.Notices()
    expected = collector.finish(verified_inventory(src, visit=collector.visit))
    with tarfile.open(src / "notices.tar.gz") as archive:
        for item in archive:
            check(item.isfile() and item.name in expected and item.size == len(expected[item.name])
                  and archive.extractfile(item).read() == expected.pop(item.name), "notice mismatch")
    check(not expected, "missing notices")


def report():
    baseline = json.loads(Path(".github/alpha-baseline.json").read_bytes())
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        print("## Hosted candidate consistency checks\n", file=out)
        print("Native recovery, offline rebuilds, OCI/SPDX rescans, sources and notices passed.\n", file=out)
        print(f"Compared with `{baseline['version']}`. A changed set requires private review.\n", file=out)
        print("| Platform | Records | Advisory IDs (delta) | Findings | Debian packages |", file=out)
        print("|---|---:|---:|---|---|", file=out)
        for arch in ("amd64", "arm64"):
            src = Path("candidate") / ("linux-" + arch)
            verify_notices(src)
            data = json.loads((src / "aggregate.json").read_bytes())
            old = baseline[arch]
            count = int(data["advisories"])
            changes = ["same" if data[k] == old[k] else "changed" for k in ("findings", "packages")]
            print(f"| {arch} | {int(data['records'])} | {count} ({count-old['advisories']:+d}) | "
                  f"{changes[0]} | {changes[1]} |", file=out)
        print("\nIndependent local verification is mandatory before publication. "
              "Review [SR-001 and release-specific decisions]"
              "(https://github.com/tangguard/tangguard/blob/"
              f"{os.environ['GITHUB_SHA']}/docs/security/accepted-risks.md). "
              "Prior acceptance does not carry forward. Verify immutable releases remain enforced. "
              "Publication: immutable prerelease, source, revision, version and `alpha` only.", file=out)


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode in ("scan", "replay"):
        scan(Path(sys.argv[2]), Path(sys.argv[3]), mode == "replay")
    elif mode == "ids":
        print(artifacts(json.load(sys.stdin)))
    elif mode == "report":
        report()
    else:
        sys.exit("unknown evidence operation")
