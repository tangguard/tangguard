"""Classify a complete checkout diff and check lightweight inputs without running them."""

import ast
import os
from pathlib import Path
import posixpath
import re
import subprocess
import sys
from urllib.parse import unquote


def changed_paths(base):
    if not re.fullmatch(r"[0-9a-f]{40}", base) or base == "0" * 40:
        return []
    # Compare the tested PR merge against its base, or the whole push against
    # its previous tip. A force push can leave that tip outside fetched history.
    if subprocess.run(["git", "cat-file", "-e", base + "^{commit}"]).returncode:
        return []
    diff = subprocess.check_output(
        ["git", "diff", "--no-renames", "--name-only", "-z", base, "HEAD", "--"]
    )
    return [os.fsdecode(name) for name in diff.split(b"\0") if name]


def lightweight(path, project):
    if path in {"AGENTS.md", "CONTRIBUTING.md", "SECURITY.md"}:
        return True
    if path == "README.md":
        return project != "python"  # Included in the distribution metadata.
    if path.startswith("docs/") and path.endswith(".md"):
        return True
    if project == "server" and path == "ROADMAP.md":
        return True
    # Only isolated experiments. The server Makefile checks experiments/go.mod.
    return project in {"server", "ha"} and path.startswith("experiments/") and path.count("/") >= 2


def check_links():
    # Check all tracked Markdown so deleting a target also checks its callers.
    files = set(os.fsdecode(p) for p in subprocess.check_output(
        ["git", "ls-files", "-z"]).split(b"\0") if p)
    targets = files | {str(parent) for f in files for parent in Path(f).parents}
    for name in sorted(files):
        if not name.endswith(".md") or Path(name).is_symlink():
            continue
        text = Path(name).read_text(encoding="utf-8")
        for link in re.findall(r"\]\(([^)\s]+)\)", text):
            if re.match(r"[a-zA-Z][\w+.-]*:|//", link):
                continue
            path = unquote(re.split(r"[?#]", link, maxsplit=1)[0])
            if path:
                root = "" if path.startswith("/") else posixpath.dirname(name)
                if posixpath.normpath(posixpath.join(root, path.lstrip("/"))) not in targets:
                    sys.exit(f"Missing local Markdown target in {name!r}: {link!r}")


def check_experiment(name):
    path = Path(name)
    if not path.is_file() or path.is_symlink():
        return
    if path.suffix == ".py":
        ast.parse(path.read_bytes(), filename=name)
    elif path.suffix == ".sh" or path.name in {"init", "prepare"}:
        subprocess.run(["bash", "-n", "--", name], check=True)
    elif path.suffix == ".go":
        subprocess.run(["gofmt", name], stdout=subprocess.DEVNULL, check=True)
    elif path.suffix == ".c":
        subprocess.run(["gcc", "-fsyntax-only", name], check=True)


if __name__ == "__main__":
    project = sys.argv[1]
    if project not in {"server", "python", "ha"}:
        sys.exit("Unknown project")
    paths = []
    if os.environ.get("GITHUB_EVENT_NAME") in {"pull_request", "push"}:
        paths = changed_paths(os.environ.get("BASE_SHA", ""))
    scope = "light" if paths and all(lightweight(p, project) for p in paths) else "full"
    print(f"Verification: {scope} ({len(paths)} changed paths)")
    check_links()
    for name in paths:
        if name.startswith("experiments/"):
            check_experiment(name)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print(f"scope={scope}", file=output)
