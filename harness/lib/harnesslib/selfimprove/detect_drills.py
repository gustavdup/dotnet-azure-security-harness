"""Detector drill: a scheduled drill that was not blocked (TODO rows 29, 55) becomes a harness-fix
signal in the harness repo. Owner: group R1 (4.0.0).

Reads the drill rows the drills workflow wrote (`drills.sh --rows`, one JSON line per scenario,
`harness/validate/live/drill_judge.py` ROW_FIELDS): the file `drill-rows.jsonl` anywhere under
`ctx.results_dir` (the self-improve workflow downloads the drills run's artifact there). Only the
outcomes that mean a planted problem got past its check make a signal: `not_blocked` (the gate's
verdict passed) and `wrong_reason` (the run was red, but not for the expected check). A row that
could not be judged, was held, or is an estate job row makes none (the run itself reports those as
ERROR rows and alerts). No GitHub reads, no writes. Facts only: the drill id, the expected check ids
and the outcome; the row's free text is never copied into the signal.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .model import Category, Evidence, Signal, SignalKind

ROWS_FILE = "drill-rows.jsonl"
MISSED = ("not_blocked", "wrong_reason")
MAX_ROWS_BYTES = 1_000_000
MAX_FILES = 5

_DRILL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,30}$")
_REPO = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_EXPECT = re.compile(r"^(PASS|MERGE-BLOCKED|(FAIL|DRAFT-FAIL|ERROR):[A-Za-z0-9,-]{1,180})$")
_RUN_ID = re.compile(r"^[0-9]{1,20}$")

# The files a fix for a missed drill may touch (shown in the issue; the guard still decides). Never
# the drills themselves (harness/validate/): changing what a drill expects is a person's decision.
ALLOWED_PATHS = ["harness/lib/**", "harness/config/**", "harness/github/pr-gate/**", "harness/tests/**"]


def _files(results_dir: Path) -> list[Path]:
    root = Path(results_dir)
    if not root.is_dir():
        return []
    return sorted(p for p in root.rglob(ROWS_FILE) if p.is_file() and not p.is_symlink())[:MAX_FILES]


def read_rows(results_dir) -> list[dict]:
    """The well-formed drill rows under results_dir; anything else is left out (the drills run
    reports a bad rows file itself, as an ERROR row)."""
    rows: list[dict] = []
    for f in _files(results_dir) if results_dir else []:
        if f.stat().st_size > MAX_ROWS_BYTES:
            continue
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if not isinstance(r, dict) or r.get("version") != 1:
                continue
            if not _DRILL_ID.match(str(r.get("drill_id") or "")) or r.get("kind") not in ("pr", "estate"):
                continue
            rows.append(r)
    return rows


def _check_ids(expect: str) -> list[str]:
    if not _EXPECT.match(expect or "") or ":" not in expect:
        return []
    return [i for i in expect.split(":", 1)[1].split(",") if i]


def signal_for(row: dict, repo: str, target_repo: str = "") -> Signal | None:
    if row.get("kind") != "pr" or row.get("outcome") not in MISSED:
        return None
    did = str(row["drill_id"])
    outcome = str(row["outcome"])
    expect = str(row.get("expect") or "")
    expect = expect if _EXPECT.match(expect) else ""
    ids = _check_ids(expect)
    test_repo = str(row.get("repo") or "")
    test_repo = test_repo if _REPO.match(test_repo) else ""
    run_id = str(row.get("run_id") or "")
    run_id = run_id if _RUN_ID.match(run_id) else ""
    what = "the gate let it through" if outcome == "not_blocked" else "the gate run was red, but not for the expected check"
    title = f"Drill {did} was not blocked as expected ({', '.join(ids) or expect or 'no expectation'})"
    summary = (f"The scheduled drill {did} planted a problem in the test repo{' ' + test_repo if test_repo else ''}"
               f" and {what}. Expected: {expect or 'unknown'}. Fix the check so the drill is blocked for the "
               f"expected reason again.")
    evidence = [Evidence(code=f"{cid}:{outcome}", message=f"drill {did}: {cid} did not block as expected") for cid in ids[:10]]
    if not evidence:
        evidence = [Evidence(code=f"drill:{outcome}", message=f"drill {did}: {outcome}")]
    links = []
    if test_repo and run_id:
        links.append(f"https://github.com/{test_repo}/actions/runs/{run_id}")
    return Signal(
        kind=SignalKind.DRILL.value, category=Category.HARNESS_FIX.value, repo=repo,
        identity=f"drill:{did.lower()}:{outcome.replace('_', '-')}",
        title=title[:200], summary=summary, evidence=evidence, affected=list(ids),
        links=links, target_repo=target_repo if target_repo and target_repo != repo else "",
        allowed_paths=list(ALLOWED_PATHS),
        data={"drill_id": did, "outcome": outcome, "expect": expect, "test_repo": test_repo, "run_id": run_id},
    )


def detect(ctx) -> list:
    """One harness-fix signal per drill that got past its check (deduplicated by drill and outcome).
    Only in the harness repo: the drills run there, and a harness fix lands there."""
    from .detect import NoInput
    if not ctx.is_harness_repo:
        return []
    roots = [Path(r) for r in (os.environ.get("HARNESS_DRILLS_DIR", ""), ctx.results_dir) if r]
    if not any(_files(r) for r in roots):
        raise NoInput(f"no {ROWS_FILE} (HARNESS_DRILLS_DIR: the newest drills run's rows artifact)")
    out: dict[str, Signal] = {}
    for row in [row for r in roots for row in read_rows(r)]:
        s = signal_for(row, ctx.repo, ctx.harness_repo or "")
        if s is not None and s.identity not in out:
            out[s.identity] = s
    return list(out.values())
