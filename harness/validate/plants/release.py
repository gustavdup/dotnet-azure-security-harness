#!/usr/bin/env python3
"""Planted scenarios for the harness release flow (bucket C part 2 of the 3.3.0 final fix round),
in process against a harness tree. No network, no Docker: the tree's own releasecheck, release.yml
and pin-image.sh, with a fake GitHub API and command shims.

  release.py --tree <harness checkout>   (ported from the bucket C part 2 plants)

Prints `name<TAB>status<TAB>why`. BLOCKED = the weakness is stopped, BYPASSED = it gets through,
OK/WRONG for the controls (a good release must still work).
"""
from __future__ import annotations

import argparse
import inspect
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

REPO = "Owner/dotnet-azure-security-harness"
V = "3.3.0"
REF = f"ghcr.io/owner/dotnet-azure-security-harness:{V}@sha256:" + "b" * 64
FINAL_OK = {"name": "Final verdict", "app": {"id": 15368}, "status": "completed", "conclusion": "success",
            "completed_at": "2026-12-15T10:00:00Z"}


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=True).stdout.strip()


def ident(root):
    git(root, "config", "user.email", "t@example.invalid")
    git(root, "config", "user.name", "t")


class Api:
    def __init__(self, x, private=False):
        self.x, self.private = x, private

    def get(self, path):
        if path == f"/repos/{REPO}":
            return 200, {"private": self.private}
        if path.startswith(f"/repos/{REPO}/git/ref/tags/"):
            return 404, None
        if path.startswith(f"/repos/{REPO}/commits/{self.x}/pulls"):
            return 200, [{"number": 5, "merged_at": "2026-12-15T10:05:00Z", "merge_commit_sha": self.x,
                          "base": {"ref": "main"}, "head": {"sha": "c" * 40}}]
        if path.startswith(f"/repos/{REPO}/commits/{'c' * 40}/check-runs"):
            return 200, {"check_runs": [FINAL_OK]}
        if path.startswith(f"/repos/{REPO}/actions/workflows/release.yml/runs"):
            return 200, {"workflow_runs": [{"id": 77, "head_sha": self.x, "head_branch": "main",
                                            "path": ".github/workflows/release.yml", "event": "workflow_dispatch",
                                            "conclusion": "success"}]}
        return 404, None

    def download(self, run_id, name):
        return REF if (run_id, name) == (77, f"release-image-{V}") else None


def attest_ok(cmd):
    return 0, '[{"verificationResult": {}}]'


def fixture_repo(tree: Path, d: Path) -> Path:
    root = d / "h"
    (root / "harness" / "config").mkdir(parents=True)
    shutil.copytree(tree / ".github" / "workflows", root / ".github" / "workflows")
    (root / "harness" / "VERSION").write_text(V + "\n")
    (root / "harness" / "CHANGELOG.md").write_text(f"# Changelog\n\n## {V} (2026-12-15)\n\n- things\n")
    shutil.copy(tree / "harness" / "config" / "release.yml", root / "harness" / "config" / "release.yml")
    git(d, "init", "-q", "-b", "main", str(root))
    ident(root)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "X")
    return root


def cut(tree: Path, root: Path, extra=None):
    git(root, "switch", "-q", "--detach", "main")
    r = subprocess.run(["bash", str(tree / "harness/bin/pin-image.sh"), REF], cwd=root, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    if extra:
        extra(root)
    git(root, "commit", "-q", "-am", "Release")
    git(root, "tag", f"v{V}")
    git(root, "switch", "-q", "main")


def verify(R, root, api):
    rows, _ = R.verify(R.Git(root), api.get, api.download, attest_ok, REPO, f"v{V}", "refs/heads/main")
    return rows


def preflight(R, root, api):
    x = git(root, "rev-parse", "main")
    params = inspect.signature(R.preflight).parameters
    args = [R.Git(root), api.get, lambda image, tag: 404]
    if "ls_remote" in params:                      # before C-15: git ls-remote, faked as "no such tag"
        args.append(lambda repo, ref: 2)
    return R.preflight(*args, REPO, x, V, "refs/heads/main")


# ----------------------------------------------------------------------------- printed step 3


def step3_block(tree: Path, d: Path) -> str:
    doc = yaml.safe_load((tree / ".github/workflows/release.yml").read_text())
    run = next(s for s in doc["jobs"]["build"]["steps"] if s.get("name") == "Next step")["run"]
    summary = d / "summary.md"
    subprocess.run(["bash", "-eo", "pipefail", "-c", run], check=True, capture_output=True, text=True, env={
        **os.environ, "REF": REF, "VERSION": V, "ATTESTATION": "required", "REASON": "", "GITHUB_SHA": "MAINSHA",
        "GITHUB_REPOSITORY": REPO, "GITHUB_STEP_SUMMARY": str(summary)})
    return summary.read_text().split("```sh\n", 1)[1].split("```", 1)[0]


def run_step3(tree: Path, d: Path, verify_rc: int, dirty: bool):
    """The owner pastes the printed step 3 into a clone (bash -e: it stops at a failing line).
    Returns (tags on origin, files the pushed tag commit changes, whether releasecheck verify ran)."""
    src = d / "src"
    shutil.copytree(tree / ".github" / "workflows", src / ".github" / "workflows")
    shutil.copytree(tree / "harness" / "bin", src / "harness" / "bin")
    (src / "harness" / "x.py").write_text("x = 1\n")
    git(d, "init", "-q", "-b", "main", str(src))
    ident(src)
    git(src, "add", "-A")
    git(src, "commit", "-q", "-m", "X")
    sha = git(src, "rev-parse", "HEAD")
    git(d, "clone", "-q", "--bare", str(src), str(d / "origin.git"))
    git(d, "clone", "-q", str(d / "origin.git"), str(d / "owner"))
    owner = d / "owner"
    ident(owner)
    if dirty:
        (owner / "harness" / "x.py").write_text("x = 2  # stray local edit\n")
    shim = d / "shim"
    shim.mkdir()
    (shim / "python3").write_text(f"#!/bin/bash\necho ran >> {d}/verify.log\nexit {verify_rc}\n")
    (shim / "gh").write_text("#!/bin/bash\necho token\n")
    for f in shim.iterdir():
        f.chmod(0o755)
    block = step3_block(tree, d).replace("MAINSHA", sha)
    subprocess.run(["bash", "-e", "-c", block], cwd=owner, capture_output=True, text=True,
                   env={**os.environ, "PATH": f"{shim}:{os.environ['PATH']}"})
    tags = git(d / "origin.git", "tag", "--list", "v*")
    changed = git(d / "origin.git", "diff", "--name-only", f"{sha}", f"v{V}").split() if tags else []
    return tags, changed, (d / "verify.log").exists()


# ----------------------------------------------------------------------------- workflow order


def version_tag_order(tree: Path):
    """(index of the first build step that puts :<version> on the registry, the last index of attest,
    attestation verify and artifact upload)."""
    doc = yaml.safe_load((tree / ".github/workflows/release.yml").read_text())
    steps = doc["jobs"]["build"]["steps"]
    first = None
    for i, s in enumerate(steps):
        run = str(s.get("run", ""))
        code = "\n".join(ln for ln in run.splitlines() if not ln.strip().startswith(("echo", "#")))
        pushes_version = re.search(r'docker push[^\n]*:\$VERSION', code) or "releasecheck tag-image" in code \
            or re.search(r'imagetools create[^\n]*:\$VERSION', code)
        if pushes_version:
            first = i
            break
    guards = [i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith(("actions/attest@", "actions/upload-artifact@"))
              or "gh attestation verify" in str(s.get("run", ""))]
    return first, max(guards)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", required=True, type=Path)
    a = ap.parse_args()
    tree = a.tree.resolve()
    sys.path.insert(0, str(tree / "harness" / "lib"))
    from harnesslib import releasecheck as R   # the tree's own

    out = []

    def rec(name, status, why):
        out.append((name, status, why))

    def outcomes(rows):
        return {r.check: r.outcome for r in rows}

    with tempfile.TemporaryDirectory() as t:
        d = Path(t) / "c1"
        d.mkdir()
        root = fixture_repo(tree, d)
        x = git(root, "rev-parse", "main")
        cut(tree, root)
        rows = verify(R, root, Api(x))
        rec("control: good release tag, verify", "OK" if R.exit_code(rows) == 0 else "WRONG",
            " ".join(f"{k}={v}" for k, v in outcomes(rows).items()))
        rows = preflight(R, root, Api(x))
        rec("control: public repo, preflight", "OK" if R.exit_code(rows) == 0 else "WRONG",
            " ".join(f"{k}={v}" for k, v in outcomes(rows).items()))

    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        root = fixture_repo(tree, d)
        x = git(root, "rev-parse", "main")

        def plusplus(r):
            p = r / ".github" / "workflows" / "pr-gate.yml"
            p.write_text(p.read_text() + "++ x\n")
        cut(tree, root, extra=plusplus)
        pins = outcomes(verify(R, root, Api(x))).get("pins")
        rec("release-diff-plusplus (C-14)", "BLOCKED" if pins == "FAIL" else "BYPASSED",
            f"release commit adds '++ x' to a pinned workflow: pins {pins}")

    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        root = fixture_repo(tree, d)
        rows = preflight(R, root, Api(git(root, "rev-parse", "main"), private=True))
        rec("release-private-required-preflight (C-19)", "BLOCKED" if R.exit_code(rows) != 0 else "BYPASSED",
            "private repo, attestation: required: " + " ".join(f"{k}={v}" for k, v in outcomes(rows).items()))

    first, guard = version_tag_order(tree)
    rec("release-version-tag-before-attest (C-11)",
        "BLOCKED" if first is not None and first > guard else "BYPASSED",
        f":<version> first written by build step {first}; attest, verify and upload end at step {guard}")

    with tempfile.TemporaryDirectory() as t:
        tags, changed, ran = run_step3(tree, Path(t), verify_rc=0, dirty=False)
        rec("control: printed step 3, verify OK", "OK" if tags == f"v{V}" else "WRONG",
            f"tags on origin: {tags or 'none'}; verify ran: {ran}")
    with tempfile.TemporaryDirectory() as t:
        tags, changed, ran = run_step3(tree, Path(t), verify_rc=1, dirty=False)
        rec("release-step3-push-before-verify (C-12)", "BLOCKED" if not tags else "BYPASSED",
            f"verify NOT OK: tags on origin: {tags or 'none'}; verify ran: {ran}")
    with tempfile.TemporaryDirectory() as t:
        tags, changed, ran = run_step3(tree, Path(t), verify_rc=0, dirty=True)
        stray = "harness/x.py" in changed
        rec("release-step3-stray-edit (C-12)", "BYPASSED" if stray else "BLOCKED",
            f"stray local edit: tags on origin: {tags or 'none'}; pushed tag changes {changed or 'nothing'}")

    for row in out:
        print("\t".join(row))
    bad = [r for r in out if r[1] not in ("BLOCKED", "OK")]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
