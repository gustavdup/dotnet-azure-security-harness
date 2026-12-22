"""4.0.0 FX1 plants: HX-COVERAGE in a product repo whose harness tree is the image (no harness repo
checkout beside it, as when the harness repo is private).
  fx1_coverage_image.py --tree <harness checkout>
Prints `name<TAB>status<TAB>why`. A plant is BLOCKED when HX-COVERAGE reports what it must: the gap a
synthetic repo gains (read through the image's workflows/), or ERROR harness_workflows_unreadable with
the fix when no copy of the harness workflows is readable (never a PASS). The control is OK when the
covered repo passes. Synthetic repos and a made-up harness tree in a temporary folder; dry run."""
import argparse
import os
import shutil
import sys
import tempfile
from pathlib import Path

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
sys.path.insert(0, str(TREE / "harness" / "lib"))
for k in ("HARNESS_WORKFLOWS_DIR", "HARNESS_SETTINGS_DIR", "HARNESS_WORKFLOWS_CHECKOUT"):
    os.environ.pop(k, None)

from harnesslib import coverage, result  # noqa: E402

SHA = "0123456789abcdef0123456789abcdef01234567"
HX = "acme/harness"
GATE = f"""on:
  workflow_call: {{}}
jobs:
  scan:
    runs-on: ubuntu-24.04
    steps:
      - uses: github/codeql-action/init@{SHA}
        with: {{languages: csharp}}
      - uses: actions/dependency-review-action@{SHA}
"""


def w(root: Path, rel: str, text: str = "x\n") -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


def setup(base: Path, name: str, workflows: bool = True):
    home = base / name / "runner-temp" / "harness"
    (home / "config").mkdir(parents=True)
    shutil.copy(TREE / "harness" / "config" / coverage.CAPABILITIES_FILE, home / "config")
    w(home, "SOURCE", HX + "\n")
    if workflows:
        w(home, "workflows/sec-gate.yml", GATE)
    repo = base / name / "app"
    for i in range(3):
        w(repo, f"src/C{i}.cs", f"class C{i} {{}}\n")
    w(repo, ".github/workflows/gate.yml", f"on: [pull_request]\njobs:\n  g:\n    uses: {HX}/.github/workflows/sec-gate.yml@{SHA}\n")
    w(repo, ".github/dependabot.yml", "version: 2\nupdates:\n  - {package-ecosystem: github-actions, directory: /}\n")
    return home, repo


def check(home, repo, checkout=""):
    os.environ.update({"HARNESS_HOME": str(home), "HARNESS_RESULTS_DIR": str(repo.parent / "results")})
    if checkout:
        os.environ["HARNESS_WORKFLOWS_CHECKOUT"] = checkout
    else:
        os.environ.pop("HARNESS_WORKFLOWS_CHECKOUT", None)
    rc = coverage.main(argparse.Namespace(out="", repo_root=str(repo)))
    return rc, result.read(result.path_for(repo.parent / "results", coverage.CHECK_ID))


def row(name, status, why):
    print(f"{name}\t{status}\t{why[:200]}")


with tempfile.TemporaryDirectory() as d:
    base = Path(d)

    home, repo = setup(base, "go")
    for i in range(4):
        w(repo, f"svc/f{i}.go", "package main\n")
    rc, r = check(home, repo)
    ok = r.status == "FAIL" and r.reason == "coverage_gaps" and "coverage:language:go:code-scanning" in r.detail
    row("cov-image-go-found", "BLOCKED" if ok else "BYPASSED", f"Go files, harness read from the image: {r.status} {r.reason} {r.detail}")

    home, repo = setup(base, "none", workflows=False)
    for i in range(4):
        w(repo, f"svc/f{i}.go", "package main\n")
    rc, r = check(home, repo, checkout="failure")
    ok = rc == 2 and r.status == "ERROR" and r.reason == coverage.HARNESS_UNREADABLE and \
        r.detail.startswith("Fix:") and "BASELINE_TOKEN" in r.detail
    row("cov-image-harness-unreadable", "BLOCKED" if ok else "BYPASSED",
        f"no harness workflows readable, checkout failed: {r.status} {r.reason} {r.detail}")

    home, repo = setup(base, "ok")
    rc, r = check(home, repo)
    row("cov-image-control", "OK" if rc == 0 and r.status == "PASS" else "WRONG", f"covered repo: {r.status} {r.reason} {r.detail}")
