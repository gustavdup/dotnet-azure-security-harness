#!/usr/bin/env python3
"""The T3 drill judge (drills.sh): did the gate run block for the reason the drill planted?

  drill_judge.py --expect FAIL:PR-02 --conclusion FAILURE --verdict DIR/archive/verdict.json
                 --comment comment.md --run-id <run id> [--id D05]

Proof comes from the run's own verdict.json (the harness-run-pr-gate-<run id> artifact that the
run's verdict job uploaded): each expected check id must have a row with exactly that id and the
expected outcome (BLOCK for FAIL and DRAFT-FAIL, ERROR for ERROR). The pull request comment is a
second check, read only up to its "All checks" table (that table lists every check, passed or not):
each expected id must be named in its "Blocking" part (FAIL) or its "Could not run" part (ERROR).
Ids match whole (the row label <sub>ID</sub>), so PR-04 is not PR-04-KEYS and PR-01 is not PR-01-CA.

Expectations: PASS | FAIL:<ids> | DRAFT-FAIL:<ids> | ERROR:<ids> (ids comma separated).
Prints one line, "PASS <why>" or "FAIL <why>"; exit 0 for PASS, 1 for FAIL, 2 for bad arguments.
"""
from __future__ import annotations

import argparse
import json
import re
import sys

KINDS = {"FAIL": "BLOCK", "DRAFT-FAIL": "BLOCK", "ERROR": "ERROR"}
TAMPER_HEAD = "**Results changed after they were sealed"
SECTION_FOR = {"BLOCK": ("**Blocking**", TAMPER_HEAD), "ERROR": ("**Could not run**",)}


def parse_expect(exp: str) -> tuple[str, list[str]]:
    if exp == "PASS":
        return "PASS", []
    kind, _, ids = exp.partition(":")
    ids_l = [i for i in ids.split(",") if i]
    if kind not in KINDS or not ids_l:
        raise ValueError(f"unknown expectation {exp!r}")
    return kind, ids_l


def named(text: str, check_id: str) -> bool:
    """The section has a row labelled with exactly this check id (the comment puts it in
    <sub>ID</sub>); an id only mentioned in hint text, or a longer id such as PR-04-KEYS, does not count."""
    return f"<sub>{check_id}</sub>" in text


def comment_sections(body: str) -> dict[str, str]:
    """{section heading: its text} for the part of the comment above "All checks" and the first
    collapsed block (warnings, not running): the part that says what blocks."""
    out: dict[str, list[str]] = {}
    cur = ""
    for line in body.splitlines():
        s = line.strip()
        if s.startswith("**All checks**") or s.startswith("<details"):
            break
        if s.startswith("**"):
            cur = s
        out.setdefault(cur, []).append(line)
    return {k: "\n".join(v) for k, v in out.items()}


def comment_names(body: str, check_id: str, outcome: str) -> bool:
    for head, text in comment_sections(body).items():
        if not head.startswith(SECTION_FOR[outcome]):
            continue
        if named(text, check_id) or (check_id == "HX-RESULTS" and head.startswith(TAMPER_HEAD)):
            return True
    return False


def judge(expect: str, conclusion: str, verdict: dict | None, comment: str | None, run_id: str = "") -> tuple[bool, str]:
    """(passed, why) for one drill. verdict is the parsed verdict.json (None: no archive); run_id is
    the gate run it came from (verdict.json run_id is "<run id>-<attempt>"). The verdict's commit is
    the pull request's merge commit, not its head, so the run id ties the archive to the run."""
    kind, ids = parse_expect(expect)
    c = (conclusion or "NONE").upper()
    if not isinstance(verdict, dict) or verdict.get("workflow") != "pr-gate":
        return False, f"verdict job {c}; no readable pr-gate verdict.json in the run archive (never a pass)"
    vrun = str(verdict.get("run_id") or "").split("-")[0]
    if run_id and vrun != run_id:
        return False, f"verdict.json is from run {vrun or 'unknown'}, not the gate run {run_id}"
    rows = [r for r in verdict.get("rows") or [] if isinstance(r, dict)]
    by_id: dict[str, list[str]] = {}
    for r in rows:
        by_id.setdefault(str(r.get("check_id")), []).append(str(r.get("outcome")))
    red = sorted(f"{k}={o}" for k, os_ in by_id.items() for o in os_ if o in ("BLOCK", "ERROR"))
    overall = verdict.get("overall")
    if kind == "PASS":
        if c == "SUCCESS" and overall == "PASS" and not red:
            return True, f"control: verdict job {c}, overall PASS, nothing blocked"
        return False, f"control: verdict job {c}, overall {overall}, blocked or errored: {', '.join(red) or 'none'}"
    want = KINDS[kind]
    problems = []
    if c != "FAILURE":
        problems.append(f"verdict job {c} (expected FAILURE)")
    for i in ids:
        got = by_id.get(i)
        if not got:
            problems.append(f"{i}: no row in verdict.json")
        elif want not in got:
            problems.append(f"{i}: {'/'.join(got)} (expected {want})")
    if not problems:
        if comment is None:
            problems.append("no harness comment on the pull request")
        else:
            miss = [i for i in ids if not comment_names(comment, i, want)]
            if miss:
                where = "Blocking" if want == "BLOCK" else "Could not run"
                problems.append(f"comment does not name {', '.join(miss)} under {where}")
    if problems:
        return False, "; ".join(problems) + f" [red rows: {', '.join(red) or 'none'}]"
    return True, f"verdict job {c}; verdict.json {', '.join(f'{i}={want}' for i in ids)}; comment names them under " \
                 f"{'Blocking' if want == 'BLOCK' else 'Could not run'}"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--expect", required=True)
    ap.add_argument("--conclusion", required=True)
    ap.add_argument("--verdict", help="path to archive/verdict.json (missing or unreadable: FAIL)")
    ap.add_argument("--comment", help="path to the harness comment body (missing: FAIL)")
    ap.add_argument("--run-id", default="", help="the gate run the archive was downloaded from")
    ap.add_argument("--id", default="")
    a = ap.parse_args(argv)
    try:
        parse_expect(a.expect)
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2
    verdict = None
    if a.verdict:
        try:
            with open(a.verdict, encoding="utf-8") as fh:
                verdict = json.load(fh)
        except (OSError, ValueError):
            verdict = None
    comment = None
    if a.comment:
        try:
            with open(a.comment, encoding="utf-8") as fh:
                comment = fh.read() or None
        except OSError:
            comment = None
    ok, why = judge(a.expect, a.conclusion, verdict, comment, a.run_id)
    print(f"{'PASS' if ok else 'FAIL'} {a.id + ': ' if a.id else ''}{why}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
