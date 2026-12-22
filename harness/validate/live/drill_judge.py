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

Drill rows (4.0.0, TODO rows 29 and 55). With --row-out FILE the judge also appends one JSON line
for the drill to FILE (ROW_FIELDS), with an outcome that tells "the gate let it through" apart from
"could not tell": only not_blocked and wrong_reason mean a planted problem got past its check.

  outcome          status  meaning
  blocked          PASS    the expected checks blocked (or errored) and the comment names them
  control_ok       PASS    a control (expect PASS) passed with nothing blocked
  not_blocked      FAIL    the gate's verdict job passed: the planted problem could have merged
  wrong_reason     FAIL    the verdict job was red, but not for the expected check ids
  control_blocked  FAIL    a control was blocked or errored (the gate blocks clean changes)
  comment_missing  FAIL    blocked for the right reason, but the comment does not say so
  estate_ok        PASS    an estate job ran recently and every check it owns wrote a result
  estate_not_ok    FAIL    an estate job's newest run is too old, missing a check, or a check ERROR
  could_not_judge  ERROR   no gate run, no archive, an archive from another run: never a pass
  held             ERROR   a step was held or not run (nothing was judged)

Other forms (no judging of a pull request):
  drill_judge.py record --id D19a --outcome held --why "..." --row-out FILE [--expect X] [--repo R]
  drill_judge.py estate --id E01 --workflow estate-github --verdict DIR/archive/verdict.json
                 --run-id N --age-hours H --max-age-hours M --checks A,B [--optional C] --row-out FILE
  drill_judge.py payloads --rows FILE --out alerts.jsonl [--now ISO]: one harness alert payload per
                 row (source "drill", page false), for notify.sh; no rows at all is one ERROR payload.
                 Exit 0 all PASS, 1 a FAIL row, 2 an ERROR row or no rows.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone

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


# ------------------------------------------------------------------------------ drill rows (4.0.0)

ROW_VERSION = 1
ROW_FIELDS = ("version", "drill_id", "kind", "repo", "expect", "outcome", "status", "why", "run_id", "timestamp")
OUTCOME_STATUS = {
    "blocked": "PASS", "control_ok": "PASS", "estate_ok": "PASS",
    "not_blocked": "FAIL", "wrong_reason": "FAIL", "control_blocked": "FAIL", "comment_missing": "FAIL",
    "estate_not_ok": "FAIL",
    "could_not_judge": "ERROR", "held": "ERROR",
}
# a planted problem got past its check: the self-improvement signal. Only not_blocked (the change
# could have merged) is severity high, the one the SI-5 e-mail rule fires on.
MISSED = ("not_blocked", "wrong_reason")
_DRILL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,30}$")
_RUN_ID = re.compile(r"^[0-9]{1,20}$")
MAX_WHY = 300


def classify(expect: str, conclusion: str, verdict, comment, run_id: str = "") -> tuple:
    """(outcome, why) for one pull request drill. judge() decides pass or fail; this says which kind
    of fail. Anything not proven from the right run's own verdict.json is could_not_judge."""
    ok, why = judge(expect, conclusion, verdict, comment, run_id)
    kind, ids = parse_expect(expect)
    if ok:
        return ("control_ok" if kind == "PASS" else "blocked"), why
    c = (conclusion or "NONE").upper()
    if not isinstance(verdict, dict) or verdict.get("workflow") != "pr-gate":
        return "could_not_judge", why
    vrun = str(verdict.get("run_id") or "").split("-")[0]
    if run_id and vrun != run_id:
        return "could_not_judge", why
    if kind == "PASS":
        return ("control_blocked" if c in ("SUCCESS", "FAILURE") else "could_not_judge"), why
    # the verdict job's conclusion decides: green means the pull request could merge, red means it
    # could not (whatever the overall field says)
    if c == "SUCCESS":
        return "not_blocked", why
    if c != "FAILURE":
        return "could_not_judge", why          # TIMEOUT, MANY, CANCELLED: the run did not finish its say
    want = KINDS[kind]
    by_id = {}
    for r in verdict.get("rows") or []:
        if isinstance(r, dict):
            by_id.setdefault(str(r.get("check_id")), []).append(str(r.get("outcome")))
    if all(want in by_id.get(i, []) for i in ids):
        return "comment_missing", why
    return "wrong_reason", why


def judge_estate(workflow: str, verdict, run_id: str, age_hours, max_age_hours: float,
                 checks: list, optional: list) -> tuple:
    """(outcome, why) for one estate job (row 55): its newest run is recent enough, its archive is
    that run's own verdict.json for that workflow, every check it owns has a row, none is ERROR, and
    a required check is never NOT_CONFIGURED. A red verdict from findings is still estate_ok: the
    drill proves the job runs and judges, not that the estate is clean."""
    if age_hours is None:
        return "could_not_judge", f"{workflow}: no completed run found"
    if not isinstance(verdict, dict) or verdict.get("workflow") != workflow:
        return "could_not_judge", f"{workflow}: no readable {workflow} verdict.json in the run archive (never a pass)"
    vrun = str(verdict.get("run_id") or "").split("-")[0]
    if run_id and vrun != run_id:
        return "could_not_judge", f"{workflow}: verdict.json is from run {vrun or 'unknown'}, not run {run_id}"
    problems = []
    if float(age_hours) > float(max_age_hours):
        problems.append(f"newest run is {float(age_hours):.0f} hours old (at most {float(max_age_hours):.0f})")
    by_id = {}
    for r in verdict.get("rows") or []:
        if isinstance(r, dict):
            by_id.setdefault(str(r.get("check_id")), []).append(str(r.get("outcome")))
    for cid in list(checks) + list(optional):
        got = by_id.get(cid)
        if not got:
            problems.append(f"{cid}: no row")
        elif "ERROR" in got:
            problems.append(f"{cid}: ERROR")
        elif cid in checks and "NOT_CONFIGURED" in got:
            problems.append(f"{cid}: NOT_CONFIGURED")
    if problems:
        return "estate_not_ok", f"{workflow} run {run_id}: " + "; ".join(problems)
    return "estate_ok", f"{workflow} run {run_id}: {float(age_hours):.0f} hours old, every check wrote a result " \
                        f"(overall {verdict.get('overall')})"


def _parse_ts(s: str):
    try:
        return datetime.strptime(str(s).strip(), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def age_hours(created: str, now: str = ""):
    """Hours between a run's created_at and now (None when either is not ISO UTC with Z)."""
    c, n = _parse_ts(created), _parse_ts(_now(now))
    if c is None or n is None:
        return None
    return max(0.0, (n - c).total_seconds() / 3600.0)


def _now(now: str = "") -> str:
    if now:
        return now
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_row(drill_id: str, outcome: str, why: str, kind: str = "pr", repo: str = "", expect: str = "",
             run_id: str = "", now: str = "") -> dict:
    if not _DRILL_ID.match(drill_id or ""):
        raise ValueError(f"drill id {drill_id!r}: letters, digits and dashes only")
    if outcome not in OUTCOME_STATUS:
        raise ValueError(f"unknown outcome {outcome!r} (one of {', '.join(OUTCOME_STATUS)})")
    if kind not in ("pr", "estate"):
        raise ValueError(f"unknown drill kind {kind!r}")
    run_id = str(run_id or "")
    if run_id and not _RUN_ID.match(run_id):
        run_id = ""
    return {"version": ROW_VERSION, "drill_id": drill_id, "kind": kind, "repo": str(repo or "")[:200],
            "expect": str(expect or "")[:200], "outcome": outcome, "status": OUTCOME_STATUS[outcome],
            "why": " ".join(str(why or "").split())[:MAX_WHY], "run_id": run_id, "timestamp": _now(now)}


def append_row(path: str, row: dict) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, sort_keys=True) + "\n")


def read_rows(path: str) -> tuple:
    """(rows, problems): every line must be a row this module wrote (ROW_FIELDS, a known outcome
    whose status matches). A bad line is a problem, never skipped quietly."""
    rows, problems = [], []
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return [], [f"no drill rows file {path}"]
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            r = json.loads(line)
        except ValueError:
            problems.append(f"line {n}: not JSON")
            continue
        if not isinstance(r, dict) or set(r) != set(ROW_FIELDS) or r.get("version") != ROW_VERSION:
            problems.append(f"line {n}: not a drill row (version {ROW_VERSION})")
            continue
        if r.get("outcome") not in OUTCOME_STATUS or OUTCOME_STATUS[r["outcome"]] != r.get("status") \
                or not _DRILL_ID.match(str(r.get("drill_id") or "")):
            problems.append(f"line {n}: unknown outcome or drill id")
            continue
        rows.append(r)
    return rows, problems


PAYLOAD_SOURCE = "drill"
SEVERITY = {"not_blocked": "high", "wrong_reason": "medium", "control_blocked": "medium", "comment_missing": "medium",
            "estate_not_ok": "medium", "could_not_judge": "medium", "held": "medium"}


def check_id(drill_id: str) -> str:
    """DRILL-D05, DRILL-E01: the row's check id (one per scenario, stable across runs)."""
    return "DRILL-" + re.sub(r"[^A-Z0-9]", "", drill_id.upper())[:20]


def payload(row: dict, run_url=None) -> dict:
    """One harness alert payload (schema 2.0, the advisory-watch contract notify.sh sends) for one
    drill row. Never pages (owner decision D8: e-mail through the Azure rule first)."""
    cid = check_id(row["drill_id"])
    st = row["status"]
    where = f" on {row['repo']}" if row.get("repo") else ""
    fail = {"not_blocked": "not blocked (a planted problem could have merged)",
            "wrong_reason": "blocked, but not by the expected check"}.get(row["outcome"], row["outcome"])
    title = {"PASS": f"Drill {row['drill_id']}{where}: {row['outcome']}",
             "FAIL": f"Drill {row['drill_id']}{where}: {fail}",
             "ERROR": f"Drill {row['drill_id']}{where}: could not be judged ({row['outcome']})"}[st]
    return {"schema_version": "2.0", "check_id": cid, "source": PAYLOAD_SOURCE,
            "severity": "low" if st == "PASS" else SEVERITY.get(row["outcome"], "medium"),
            "status": st, "confidence": "high", "title": title[:200],
            "summary": f"{row['outcome']}: {row['why']}"[:500], "component_id": row.get("repo") or None,
            "advisory_id": None, "url": None, "run_url": run_url,
            "dedup_key": f"drill:{row['drill_id'].lower()}:{(row.get('repo') or 'estate').lower()}",
            "page": False, "timestamp": row["timestamp"]}


def payloads(rows: list, problems: list, now: str = "", run_url=None) -> tuple:
    """(payloads, exit code). No rows at all, or a bad line, is an ERROR payload: a run that judged
    nothing is never quiet."""
    out = [payload(r, run_url) for r in rows]
    if problems or not rows:
        why = "; ".join(problems) if problems else "the drill run wrote no rows (token, marker or setup problem)"
        out.append({"schema_version": "2.0", "check_id": "DRILL-RUN", "source": PAYLOAD_SOURCE, "severity": "medium",
                    "status": "ERROR", "confidence": "high", "title": "Scheduled drills could not run",
                    "summary": why[:500], "component_id": None, "advisory_id": None, "url": None, "run_url": run_url,
                    "dedup_key": "drill:run", "page": False, "timestamp": _now(now)})
    statuses = {p["status"] for p in out}
    code = 2 if "ERROR" in statuses else 1 if "FAIL" in statuses else 0
    return out, code


def _sub_main(argv) -> int:
    ap = argparse.ArgumentParser(prog="drill_judge.py " + argv[0])
    cmd = argv[0]
    if cmd == "record":
        ap.add_argument("--id", required=True)
        ap.add_argument("--outcome", required=True)
        ap.add_argument("--why", default="")
        ap.add_argument("--expect", default="")
        ap.add_argument("--repo", default="")
        ap.add_argument("--run-id", default="")
        ap.add_argument("--kind", default="pr")
        ap.add_argument("--row-out", required=True)
    elif cmd == "estate":
        ap.add_argument("--id", required=True)
        ap.add_argument("--workflow", required=True)
        ap.add_argument("--verdict", default="")
        ap.add_argument("--run-id", default="")
        ap.add_argument("--age-hours", default="")
        ap.add_argument("--created", default="", help="the run's created_at (ISO, UTC); the age is taken from it")
        ap.add_argument("--now", default="")
        ap.add_argument("--max-age-hours", type=float, required=True)
        ap.add_argument("--checks", default="")
        ap.add_argument("--optional", default="")
        ap.add_argument("--repo", default="")
        ap.add_argument("--row-out", default="")
    else:
        ap.add_argument("--rows", required=True)
        ap.add_argument("--out", required=True)
        ap.add_argument("--now", default="")
        ap.add_argument("--run-url", default="")
    a = ap.parse_args(argv[1:])
    try:
        if cmd == "record":
            row = make_row(a.id, a.outcome, a.why, a.kind, a.repo, a.expect, a.run_id)
            append_row(a.row_out, row)
            print(f"{row['status']} {a.id}: {row['outcome']} {row['why']}".rstrip())
            return 0
        if cmd == "estate":
            verdict = _load_json(a.verdict) if a.verdict else None
            age = age_hours(a.created, a.now) if a.created else None
            if age is None and a.age_hours != "":
                try:
                    age = float(a.age_hours)
                except ValueError:
                    age = None
            ids = lambda s: [i for i in s.split(",") if i]
            outcome, why = judge_estate(a.workflow, verdict, a.run_id, age, a.max_age_hours, ids(a.checks), ids(a.optional))
            row = make_row(a.id, outcome, why, "estate", a.repo, a.workflow, a.run_id)
            if a.row_out:
                append_row(a.row_out, row)
            print(f"{'PASS' if row['status'] == 'PASS' else 'FAIL'} {a.id}: {why}")
            return 0 if row["status"] == "PASS" else 1
        rows, problems = read_rows(a.rows)
        out, code = payloads(rows, problems, a.now, a.run_url or None)
        with open(a.out, "w", encoding="utf-8") as fh:
            for p in out:
                fh.write(json.dumps(p, sort_keys=True) + "\n")
        missed = [r["drill_id"] for r in rows if r["outcome"] in MISSED]
        print(f"{len(rows)} drill rows, {len(out)} payloads; missed: {', '.join(missed) or 'none'}; "
              f"exit {code}" + (f"; problems: {'; '.join(problems)}" if problems else ""))
        return code
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2


def _load_json(path: str):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("record", "estate", "payloads"):
        return _sub_main(argv)
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--expect", required=True)
    ap.add_argument("--conclusion", required=True)
    ap.add_argument("--verdict", help="path to archive/verdict.json (missing or unreadable: FAIL)")
    ap.add_argument("--comment", help="path to the harness comment body (missing: FAIL)")
    ap.add_argument("--run-id", default="", help="the gate run the archive was downloaded from")
    ap.add_argument("--id", default="")
    ap.add_argument("--repo", default="", help="the test repo (for the row)")
    ap.add_argument("--row-out", default="", help="append this drill's row (JSON line) to this file")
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
    if a.row_out and a.id:
        outcome, _ = classify(a.expect, a.conclusion, verdict, comment, a.run_id)
        append_row(a.row_out, make_row(a.id, outcome, why, "pr", a.repo, a.expect, a.run_id))
    print(f"{'PASS' if ok else 'FAIL'} {a.id + ': ' if a.id else ''}{why}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
