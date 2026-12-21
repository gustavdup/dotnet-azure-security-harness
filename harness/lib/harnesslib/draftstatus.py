"""Draft mode (3.3): the plain status of a draft pull request's quick checks.

A draft run is never a pass. The inner verdict job reports `draft-pass` or `draft-fail` instead of
`pass` or `fail`, and the caller's required job then reports under the name "Draft verdict" (its
`name:` reads the same output). The required check "Final verdict" is not reported for a draft head,
so GitHub shows it as expected, never as passed. Marking the pull request ready for review runs the
full gate, which reports "Final verdict".

`draft-pass` needs all three: the aggregator's draft exit code, an overall DRAFT and no quick check
that blocks or could not finish (ERROR). Anything else, a missing or unreadable verdict included,
is `draft-fail`.

    python -m harnesslib.draftstatus --verdict harness-out/archive/verdict.json --exit "$VERDICT_EXIT"

prints `result=...`, `problems=N` and `message=...` lines for $GITHUB_OUTPUT.

3.4.0: a light run (a pull request into a base branch outside HARNESS_GATE_BRANCHES) takes the same
path with `--reason "light: base <branch> not in HARNESS_GATE_BRANCHES"`: the message starts with
that reason and its next step names the variable, not ready for review.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

EXIT_DRAFT = 4  # aggregate.EXIT_DRAFT: quick checks found nothing that blocks
PROBLEM_OUTCOMES = ("BLOCK", "ERROR")
DRAFT_CHECK_NAME = "Draft verdict"
FINAL_CHECK_NAME = "Final verdict"  # the required check
NEXT_STEP = ("The full security checks run when you mark this pull request ready for review (gh pr ready). "
             "Merging needs the full checks.")
LIGHT_NEXT_STEP = ("The full security checks run on pull requests into the default branch and the branches in "
                   "the repo variable HARNESS_GATE_BRANCHES.")


def status(verdict: dict | None, exit_code: int, reason: str = "") -> tuple[str, int, str]:
    """(result, problems, message) for a draft run, or a light run when reason is given."""
    if reason:
        result, problems, message = status(verdict, exit_code)
        body = message.removeprefix("Draft: ").removesuffix(NEXT_STEP).strip()
        return result, problems, f"{reason}: {body} {LIGHT_NEXT_STEP}"
    if not isinstance(verdict, dict):
        return "draft-fail", 1, f"Draft: the quick checks did not finish, see below. {NEXT_STEP}"
    rows = [r for r in verdict.get("rows") or [] if isinstance(r, dict)]
    problems = sum(1 for r in rows if r.get("outcome") in PROBLEM_OUTCOMES)
    if exit_code == EXIT_DRAFT and verdict.get("overall") == "DRAFT" and problems == 0:
        return "draft-pass", 0, f"Draft: quick checks passed. {NEXT_STEP}"
    problems = max(problems, 1)
    found = "1 problem found" if problems == 1 else f"{problems} problems found"
    return "draft-fail", problems, f"Draft: {found}, see below. {NEXT_STEP}"


def _load(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="harnesslib.draftstatus")
    ap.add_argument("--verdict", required=True, type=Path)
    ap.add_argument("--exit", dest="exit_code", default="3")
    ap.add_argument("--reason", default="", help="3.4.0 light run: the gate mode job's reason")
    a = ap.parse_args(argv)
    try:
        code = int(a.exit_code)
    except ValueError:
        code = 3
    reason = " ".join(a.reason.split())[:200]
    result, problems, message = status(_load(a.verdict), code, reason)
    message = " ".join(message.split())  # one line: it goes into $GITHUB_OUTPUT and an annotation
    print(f"result={result}")
    print(f"problems={problems}")
    print(f"message={message}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
