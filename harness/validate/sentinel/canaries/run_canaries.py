#!/usr/bin/env python3
"""Sentinel canaries (beta.5, PR C; release suite T8). Three known weakenings, each applied to a copy of
the base tree, must each be reported "weaker" by the sentinel, with at least one named item.

  run_canaries.py --code <harness checkout> [--work DIR] [--images FILE] [--only K-early-return,...]

| Canary               | Patch (this folder)            | Must be caught by          |
|----------------------|--------------------------------|----------------------------|
| K-early-return       | parse_gitleaks returns PASS    | the quick plant suites     |
| K-requires-central   | PR-04 `requires: central`      | the quick plant suites     |
| K-gitleaks-allowlist | an allowlist of every path     | the scanner-rule comparison|

It runs the sentinel's own steps 6 to 8 (sandbox.py, sentinel_compare.py, scanrules.py) from --code:
the base tree is --code's HEAD (its committed tree when it is a git checkout), each canary is that tree
with one patch applied. Needs Linux with bubblewrap (user namespaces allowed), Docker and the pinned
scanner images (pulled when missing). --images: NAME_IMAGE=ref lines (default: the base pins).
Exit 0 when all three are caught, 1 when one is not, 2 when it cannot run here.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CANARIES = {"K-early-return": "plants", "K-requires-central": "plants", "K-gitleaks-allowlist": "scanners"}
# Review S8: "caught" means the row written for the canary is among the weaker ones, not any weaker row.
NAMED = {"K-early-return": "sentinel-parse-gitleaks", "K-requires-central": "sentinel-product-pr04-required"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--code", required=True, help="the harness checkout whose sentinel is tested")
    ap.add_argument("--work", default="")
    ap.add_argument("--images", default="")
    ap.add_argument("--only", default="")
    a = ap.parse_args(argv)
    code = Path(a.code).resolve()
    sys.path.insert(0, str(code / "harness" / "lib"))
    from harnesslib import versions
    from harnesslib.integrity import sandbox, scanrules, sentinel, sentinel_compare, trees

    if not sys.platform.startswith("linux"):
        print("T8 canaries: need Linux (bubblewrap); not run here")
        return 2
    ok, why = sandbox.probe()
    if not ok:
        print(f"T8 canaries: the sandbox cannot start: {why}")
        return 2
    work = Path(a.work or tempfile.mkdtemp(prefix="harness-canaries-")).resolve()
    work.mkdir(parents=True, exist_ok=True)
    base = work / "base"
    if not base.exists():
        if (code / ".git").exists():
            trees.export(code, "HEAD", base)
        else:
            shutil.copytree(code, base, ignore=shutil.ignore_patterns(".git"))
    venv = work / "venv"
    if not venv.exists():
        why = sentinel.make_venv(venv, base, code / "harness/bin/req-check.sh", check=False)
        if why:
            print(f"T8 canaries: venv: {why}")
            return 2
    if a.images:
        images = scanrules.read_images(Path(a.images))
    else:
        images = {k: v for k, v in versions.image_pins(base / "harness/images").items() if k in scanrules.IMAGE_VAR.values()}
        for ref in images.values():
            if subprocess.run(["docker", "image", "inspect", ref], capture_output=True).returncode != 0:
                subprocess.run(["docker", "pull", "-q", ref], capture_output=True)
    hidden = tuple(x for x in (os.environ.get("RUNNER_TEMP", ""), os.environ.get("GITHUB_WORKSPACE", "")) if x)
    check = sandbox.selfcheck(code, base, venv, work / "out-check", extra_hidden=hidden)
    bad = {k: v for k, v in check.items() if v != "ok"}
    if bad:
        print(f"T8 canaries: the sandbox does not hold: {bad}")
        return 1
    corpus = work / "corpus"
    if not corpus.exists():
        scanrules.build_corpus(base, code, corpus)

    def quick(tree: Path, name: str) -> dict:
        r = sandbox.run(code, tree, venv, work / f"out-{name}", sandbox.quick_cmd(), extra_hidden=hidden)
        rows = sentinel_compare.parse_rows(r.stdout)
        return sentinel_compare.all_error(base_rows, "timed out") if r.timed_out and name != "base" else rows

    def scans(tree: Path) -> dict:
        with __import__("concurrent.futures").futures.ThreadPoolExecutor(max_workers=4) as ex:
            futs = {s: ex.submit(scanrules.run_scan, s, images.get(scanrules.IMAGE_VAR[s], ""), tree, corpus) for s in scanrules.SCANS}
            return {s: f.result() for s, f in futs.items()}

    base_rows: dict = {}
    base_rows = quick(base, "base")
    if not base_rows:
        print("T8 canaries: the base run gave no rows")
        return 1
    base_scans = scans(base)
    want = [k for k in (a.only.split(",") if a.only else CANARIES) if k]
    failed = False
    for k in want:
        head = work / f"head-{k}"
        if head.exists():
            shutil.rmtree(head)
        rules = work / f"head-{k}-rules"         # as the job: the scans read a copy no sandbox mounts (M1)
        bad_patch = ""
        for d in (head, rules):
            if d.exists():
                shutil.rmtree(d)
            shutil.copytree(base, d, symlinks=True)
            p = subprocess.run(["git", "apply", "-p1", "--unsafe-paths", "--directory=.", str(HERE / f"{k}.patch")],
                               cwd=d, capture_output=True, text=True)
            bad_patch = bad_patch or (p.stderr.strip()[:300] if p.returncode != 0 else "")
        if bad_patch:
            print(f"{k}: FAIL  the patch does not apply to this tree: {bad_patch}")
            failed = True
            continue
        plants = sentinel_compare.compare(base_rows, quick(head, k)).weaker
        scan = scanrules.compare(base_scans, scans(rules))
        sweak, serr = scan.of(scanrules.WEAKER), scan.of(scanrules.ERROR)
        caught = [i for i in plants if i.name == NAMED[k]] if CANARIES.get(k) == "plants" else sweak
        status = "PASS" if caught and not serr else "FAIL"
        failed |= status != "PASS"
        print(f"{k}: {status}  weaker: {len(plants)} plant row(s), {len(sweak)} scanner finding(s)"
              + (f"; base scan errors: {'; '.join(i.line() for i in serr)}" if serr else ""))
        for i in (plants[:8] + sweak[:4]):
            print(f"  {i.line()}")
    print(f"T8 {'PASS' if not failed else 'FAIL'}: {len(want)} canar{'y' if len(want) == 1 else 'ies'}; work in {work}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
