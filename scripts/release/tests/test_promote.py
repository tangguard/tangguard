"""Exercise the actual promotion script with local, disposable services only."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "promote"
SHA = "a" * 40
VERSION = "0.1.0-alpha.2"
SOURCE = VERSION + "-source"
REVISION = "sha-" + SHA

# No command here delegates to a network client, registry or container engine.
FIXTURE = r"""
sleep() { echo wait >>log; }
gh() {
    case "$1 $2" in
    'attestation verify') return 0 ;;
    'release verify-asset') test "$FAULT" != release_digest ;;
    'release create'|'release edit') echo "$2" >>log ;;
    'release download') cp -r assets retrieved ;;
    'release verify')
        echo verify >>log
        if [[ $FAULT == signature ]]; then echo 'signature mismatch' >&2; return 1; fi
        if [[ $FAULT == delay || $FAULT == timeout ]]; then
            if [[ $FAULT == timeout || ! -f delayed ]]; then
                touch delayed
                echo "no attestations for tag $tag (sha1:$GITHUB_SHA)" >&2
                return 1
            fi
        fi ;;
    "api repos/$repo") echo '{"visibility":"public"}' ;;
    "api repos/$repo/branches/main") jq -n --arg s "$GITHUB_SHA" '{commit:{sha:$s}}' ;;
    "api repos/$repo/git/matching-refs/tags/$tag") echo '[]' ;;
    "api repos/$repo/git/ref/tags/$tag")
        jq -n --arg s "$GITHUB_SHA" '{object:{type:"commit",sha:(if env.FAULT=="tag" then "wrong" else $s end)}}' ;;
    "api repos/$repo/releases/tags/$tag")
        jq -n --arg s "$GITHUB_SHA" --arg t "$tag" \
          '{target_commitish:$s,tag_name:$t,immutable:(env.FAULT!="mutable"),prerelease:true,draft:false,
            assets:[{name:"SHA256SUMS"},{name:"provenance.json"},{name:"oci-index.json"}]}' ;;
    "api $package") echo '{"visibility":"public","repository":{"full_name":"tangguard/tangguard"}}' ;;
    *) exit 99 ;;
    esac
}
curl() {
    if [[ $FAULT == asset ]]; then echo wrong; else cat "assets/${!###*/}"; fi
}
docker() {
    case $1 in
    build) cat >/dev/null ;;
    create) echo fixture ;;
    cp) cp -r assets source-check; if [[ $FAULT == source ]]; then echo wrong >source-check/oci-index.json; fi ;;
    rm) return 0 ;;
    *) exit 99 ;;
    esac
}
skopeo() {
    local last=${!#}
    case $1 in
    login) cat >/dev/null ;;
    list-tags) jq -Rn '{Tags:[inputs]}' <registry ;;
    inspect)
        if [[ $2 == --no-creds ]]; then
            if [[ $FAULT == index ]]; then echo wrong; else cat assets/oci-index.json; fi
        else
            jq -n --arg v "$CHANNEL" '{Labels:{"org.opencontainers.image.version":$v}}'
        fi ;;
    copy)
        if [[ $last == docker://* ]]; then
            echo "${last##*:}" >>log
            echo "${last##*:}" >>registry
        else
            echo "read:$last" >>log
        fi ;;
    *) exit 99 ;;
    esac
}
source "$1"
"""


class Promotion(unittest.TestCase):
    def test_environment_approval(self):
        comment = "Verified SHA256SUMS: " + "a"*64 + "\nAccept SR-001"
        approval = dict(state="approved", user=dict(id=38620285), comment=comment,
                        environments=[dict(id=31625468790, name="alpha-release")])

        def accepted(history, attempt="1"):
            result = subprocess.run(
                ["bash", "-c", """
                gh() {
                    test "$*" = "api repos/tangguard/tangguard/actions/runs/123/approvals" || exit 99
                    cat
                }
                source "$1"
                """, "fixture", str(SCRIPT.with_name("require-approval"))],
                input=json.dumps(history), text=True, timeout=5,
                env=dict(PATH=os.environ["PATH"], GITHUB_REPOSITORY="tangguard/tangguard",
                         GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT=attempt,
                         IDS="12,13", CANDIDATE="120", APPROVAL="a"*64),
            )
            return result.returncode == 0

        self.assertTrue(accepted([approval]))
        self.assertTrue(accepted([dict(approval, comment=comment.replace("\n", "\r\n") + "\r\n")]))
        self.assertFalse(accepted([approval], attempt="2"))
        for history in ([], [approval, approval], [dict(approval, state="rejected")],
                        [dict(approval, comment="")], [dict(approval, user=dict(id=10))],
                        [dict(approval, comment="Accept SR-001")],
                        [dict(approval, comment=comment.replace("a"*64, "b"*64))],
                        [dict(approval, comment=comment.splitlines()[0])],
                        [dict(approval, comment=comment + "\nexcept this one")],
                        [dict(approval, environments=[dict(id=1, name="alpha-release")])]):
            with self.subTest(history=history):
                self.assertFalse(accepted(history))

    def promote(self, *, resume=True, tags=(), fault="", channel="0.1.0-alpha.1", ok=True):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "release"
            assets = path / "assets"
            assets.mkdir(parents=True)
            (path / "registry").write_text("alpha\n" + "".join(t + "\n" for t in tags))
            (path / "log").touch()
            (assets / "oci-index.json").write_text("{}")
            (assets / "provenance.json").write_text('{"index":"sha256:fixture"}')
            sums = "".join(
                f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                for p in sorted(assets.iterdir())
            )
            (assets / "SHA256SUMS").write_text(sums)
            result = subprocess.run(
                ["bash", "-c", FIXTURE, "fixture", str(SCRIPT)], cwd=tmp,
                env=dict(PATH=os.environ["PATH"], GH_TOKEN="fixture", GITHUB_ACTOR="fixture",
                         GITHUB_REPOSITORY="tangguard/tangguard", GITHUB_REF="refs/heads/main",
                         GITHUB_SHA=SHA, TG_VERSION=VERSION, CANDIDATE="123", RUNNER_TEMP=tmp,
                         APPROVAL=hashlib.sha256(sums.encode()).hexdigest(),
                         RESUME=str(resume).lower(), CHANNEL=channel, FAULT=fault),
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode == 0, ok, result.stderr)
            return (path / "log").read_text().splitlines()

    def test_delayed_attestation(self):
        self.assertEqual(self.promote(resume=False, fault="delay"), [
            "create", "edit", "verify", "wait", "verify", SOURCE,
            "read:docker-daemon:localhost/tg-source:check", REVISION, "read:oci:check:alpha",
            VERSION, "alpha",
        ])

    def test_failure_stops_before_registry_writes(self):
        self.assertEqual(self.promote(fault="timeout", ok=False), ["verify", "wait"] * 6 + ["verify"])
        for fault in ("tag", "mutable", "signature", "release_digest", "asset"):
            with self.subTest(fault=fault):
                self.assertEqual(self.promote(fault=fault, ok=False),
                                 [] if fault in ("tag", "mutable") else ["verify"])
        self.assertEqual(self.promote(tags=[SOURCE], fault="source", ok=False),
                         ["verify", "read:docker-daemon:localhost/tg-source:check"])

    def test_resume_only_missing_suffix(self):
        order = [SOURCE, REVISION, VERSION, "alpha"]
        for n in range(5):
            with self.subTest(n=n):
                log = self.promote(tags=order[:min(n, 3)], channel=VERSION if n == 4 else "0.1.0-alpha.1")
                self.assertEqual([x for x in log if not x.startswith("read:")], ["verify", *order[n:]])
                self.assertIn("read:oci:check:alpha", log)
                self.assertIn("read:docker-daemon:localhost/tg-source:check", log)

    def test_conflicting_state(self):
        for opts in (dict(tags=[REVISION]), dict(tags=[SOURCE, VERSION]),
                     dict(tags=[SOURCE, REVISION], fault="index"), dict(channel="0.1.0-alpha.3"),
                     dict(channel=VERSION), dict(resume=False, tags=[SOURCE])):
            with self.subTest(opts=opts):
                self.assertEqual(self.promote(**opts, ok=False), [])
