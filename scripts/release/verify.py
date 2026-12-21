"""Command-line interface shared by recipients and candidate reviewers."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_candidate
import verify_release


class Parser(argparse.ArgumentParser):
    def error(self, message):
        if "--json" in sys.argv:
            print(json.dumps(dict(schema_version=1, ok=False, error="invalid_arguments")))
            self.exit(2)
        super().error(message)


def arguments():
    parser = Parser(prog="scripts/verify", description="Verify a published TangGuard alpha or a hosted release candidate.",
                    allow_abbrev=False)
    parser.add_argument("version", nargs="?", help="immutable release tag, e.g. v0.1.0-alpha.2")
    parser.add_argument("--candidate", metavar="RUN_ID", help="full pre-publication verification")
    parser.add_argument("--full", action="store_true", help="also verify sources, notices, SPDX and rescan")
    parser.add_argument("--json", action="store_true", help="emit one JSON result on stdout")
    parser.add_argument("--verbose", action="store_true", help="send detailed diagnostics to stderr")
    args = parser.parse_args()
    if args.candidate is not None:
        if args.version or not re.fullmatch("[1-9][0-9]{0,19}", args.candidate):
            parser.error("use --candidate RUN_ID without a version")
    elif not re.fullmatch(r"v0\.1\.0-alpha\.[1-9][0-9]{0,5}", args.version or ""):
        parser.error("supply a version such as v0.1.0-alpha.2 or --candidate RUN_ID")
    return args


def engine():
    cli = os.getenv("CONTAINER_ENGINE") or ("podman" if shutil.which("podman") else "docker")
    if cli not in ("docker", "podman") or not shutil.which(cli):
        raise ValueError("install Docker or Podman")
    version = subprocess.check_output([cli, "--version"], text=True)
    return cli, "podman" if version.lower().startswith("podman") else cli


@contextmanager
def diagnostics(root, verbose):
    # Redirect descriptors too: skopeo, gh and the scanner inherit them.
    sys.stdout.flush()
    sys.stderr.flush()
    stdout, stderr = os.dup(1), os.dup(2)
    try:
        with (root / "verification.log").open("xb") as log:
            for fd in (1, 2):
                os.dup2(stderr if verbose else log.fileno(), fd)
            try:
                yield
            except Exception:
                traceback.print_exc()
                raise
    finally:
        sys.stdout.flush()
        sys.stderr.flush()
        os.dup2(stdout, 1)
        os.dup2(stderr, 2)
        os.close(stdout)
        os.close(stderr)


def run(args, root):
    if args.candidate:
        if os.getenv("GITHUB_ACTIONS") or subprocess.check_output(["git", "status", "--porcelain"]):
            raise ValueError("use a clean local trusted checkout")
        result = verify_candidate.verify(*engine(), args.candidate, root)
    elif args.full:
        result = verify_release.verify(root, args.version, *engine())
    else:
        result = verify_release.verify(root, args.version)
    if "scans" in result:
        baseline = json.loads(Path(".github/alpha-baseline.json").read_bytes())
        result["baseline"] = baseline["version"]
        for arch, data in result["scans"].items():
            old = baseline[arch]
            data["delta"] = data["advisories"] - old["advisories"]
            data["changed"] = [k for k in ("findings", "packages") if old[k] != data[k]]
    result["platforms"] = ["linux/" + a for a in verify_candidate.ARCHES]
    if not args.candidate:
        result["image"] = verify_release.IMAGE + "@" + result["index"]
    return result


def display(result):
    if not result["ok"]:
        hints = {
            "gh_failed": "Check gh auth status, read access and attestation support.",
            "git_failed": "Check that the release commit is present in the local Git checkout.",
            "curl_failed": "Could not download a required file.",
            "skopeo_failed": "Check registry access and free space.",
            "missing_input_or_tool": "Check the required tools and local input files.",
            "permission_denied": "Use a non-root account with a writable home directory.",
            "verification_failed": "Required evidence is unavailable or inconsistent.",
        }
        hint = hints.get(result["error"], result["error"])
        print(f"Verification failed. {hint} Use --verbose for details.", file=sys.stderr)
    else:
        print(f"PASS: TangGuard v{result['version']} ({result['mode']}) · AMD64 and ARM64")
        print("Revision:", result["revision"])
        print("Signed image:" if "image" in result else "Signed index:", result.get("image", result["index"]))
        if "artifacts" in result:
            print(f"Candidate {result['run']} · artifact IDs {result['artifacts']}")
        if "scans" in result:
            print(f"Sources, notices and SPDX verified. Current scans vs {result['baseline']}:")
            for arch, scan in result["scans"].items():
                print(f"  {arch}: {scan['records']} findings, {scan['advisories']} advisory IDs "
                      f"({scan['delta']:+d}); changed: {', '.join(scan['changed']) or 'none'}")
                if "artifacts" in result:
                    print("  Fingerprint:", scan["fingerprint"])
        print("Experimental release. Verification does not establish safety for production.")
    if "evidence" in result:
        print("Private evidence:", result["evidence"], file=sys.stderr)
    if result.get("mode") == "release" and result["ok"]:
        print("Only after reviewing the evidence and accepting SR-001, use this approval comment:")
        print(f"Verified SHA256SUMS: {result['sha256sums']}\nAccept SR-001")


def main():
    args = arguments()
    os.umask(0o077)
    result = dict(schema_version=1, ok=False)
    retain = args.full or args.candidate
    root = None
    try:
        if retain and os.getuid() == 0:
            raise PermissionError("use a non-root account")
        root = Path(tempfile.mkdtemp(prefix="tangguard-review-", dir=Path.home() if retain else None))
        if retain:
            result["evidence"] = str(root)
        with diagnostics(root, args.verbose):
            result.update(run(args, root))
        result["ok"] = True
    except Exception as exc:
        result["error"] = "verification_failed"
        if isinstance(exc, FileNotFoundError):
            result["error"] = "missing_input_or_tool"
        if isinstance(exc, PermissionError):
            result["error"] = "permission_denied"
        if isinstance(exc, subprocess.CalledProcessError):
            result["error"] = f"{Path(exc.cmd[0]).name}_failed"
    finally:
        if root and not retain:
            shutil.rmtree(root, ignore_errors=True)
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        display(result)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
