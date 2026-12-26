"""Markdown job-summary report and the rolling run history.

The report is written to $GITHUB_STEP_SUMMARY and into the run archive. It holds check ids,
statuses, reasons and counts only: never logs, never secrets.
"""
from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import harness_version, mdsafe
from .aggregate import FLIP_NOTICE_DAYS, LIGHT_REASON, JobStatus, Row, Verdict, mode_change_lines, upcoming_text
from .result import BASELINE_TEXT, ERROR_TEXT

ICON = {"PASS": "PASS", "WARN": "WARN", "BLOCK": "**FAIL**", "ERROR": "**ERROR**", "NOT_CONFIGURED": "NOT_CONFIGURED",
        "NOT_RUN": "not run: draft", "BASELINE": BASELINE_TEXT}


def _cell(s) -> str:
    """Untrusted text for a table cell or list item: escaped, one line (mdsafe.text; review I4)."""
    return mdsafe.text(s, 300)


TIER_TEXT = {
    "code_security": ("GitHub Code Security is off for this repository (HARNESS_CODE_SECURITY)",
                      "Buy Code Security for the organisation, set `tier` in baseline.toml, run `repo-baseline plan --apply`"),
    "secret_protection": ("GitHub Secret Protection is off for this repository (HARNESS_SECRET_PROTECTION)",
                          "Buy Secret Protection for the organisation, set `tier` in baseline.toml, run `repo-baseline plan --apply`"),
}


def why_not_running(r: dict) -> tuple[str, str]:
    """(why it did not run, how to turn it on) for a NOT_CONFIGURED verdict row (a dict)."""
    reason = str(r.get("reason") or "")
    if reason.startswith("needs_tier:"):
        return TIER_TEXT.get(reason.split(":", 1)[1], (_cell(reason), "See harness/README.md"))
    why = _cell(r.get("detail") or "") or "Switched off or not set up for this repository"
    return why, _cell(r.get("turn_on") or "") or "See harness/README.md"


def not_running_table(rows: list[dict]) -> list[str]:
    """The "Not running in this repo" table: one line per NOT_CONFIGURED row. Same text in the
    pull request comment, the verdict check output and the nightly run summary."""
    nr = [r for r in rows if r.get("outcome") == "NOT_CONFIGURED"]
    if not nr:
        return []
    out = ["These checks did not run, so they are not a pass. Turn them on to get their protection.", "",
           "| Check | What it checks | Why it did not run | How to turn it on |", "|---|---|---|---|"]
    for r in nr:
        why, how = why_not_running(r)
        out.append(f"| {_cell(r.get('check_id'))} | {_cell(r.get('name'))} | {why} | {how} |")
    return out + [""]


def markdown(v: Verdict, dashboard_note: str = "") -> str:
    light = any(r.outcome == "NOT_RUN" and r.reason == LIGHT_REASON for r in v.rows)
    head = {"PASS": "PASS", "FAIL": "FAIL: blocking findings", "ERROR": ERROR_TEXT,
            "CONFIG_ERROR": "CONFIGURATION ERROR",
            "DRAFT": "Light check: quick checks passed" if light else "Draft: quick checks passed",
            "BASELINE": f"BASELINE: {BASELINE_TEXT} (a first run, not a pass)"}.get(v.overall, _cell(v.overall))
    lines = [f"## Harness verdict ({_cell(v.workflow)}): {head}", ""]
    lines.append(f"Harness {_cell(v.harness_version or '-')}. Event {mdsafe.code(v.event)}, run {mdsafe.code(v.run_id or '-')}, commit {mdsafe.code((v.commit or '-')[:12])}, policy date {_cell(v.today or '-')} (local time). "
                 f"Tiers: Secret Protection {'on' if v.tiers.get('secret_protection') else 'off'}, "
                 f"Code Security {'on' if v.tiers.get('code_security') else 'off'}. Exit code {v.exit_code}.")
    lines.append("")
    if light:
        # 3.4.0 round 2 S2: a light run (base outside HARNESS_GATE_BRANCHES) is not fixed by marking it ready.
        lines += ["**Light check: quick checks only. The full checks run on pull requests into the default branch "
                  "and the branches in HARNESS_GATE_BRANCHES.** Checks marked \"not run: light\" did not run; this "
                  "verdict is never a pass.", ""]
    elif v.overall == "DRAFT" or any(r.outcome == "NOT_RUN" for r in v.rows):
        lines += ["**Draft: quick checks only. Full checks run when marked ready for review.** Checks marked \"not run: draft\" did not run; this verdict is never a pass.", ""]
    changes = mode_change_lines(asdict(v))
    if changes:
        # 4.0.0-beta.6: a rollout mode this pull request loosens, before "Blocks soon" (also on a pass).
        lines += ["**Rollout changes in this pull request:**", ""] + [f"- {mdsafe.text(t, 500)}" for t in changes] + [""]
    if v.upcoming_blocks:
        lines += [f"**Blocks soon** (within {FLIP_NOTICE_DAYS} days; change the date in rollout.yml by a reviewed "
                  f"change, or fix the findings first: harness/README.md#rollout-dates):", ""]
        lines += [f"- {_cell(upcoming_text(u))}" for u in v.upcoming_blocks] + [""]
    lines += notices_md(v.rows)
    if v.errors:
        lines += ["**Configuration or result-file errors:**", ""] + [f"- {_cell(e)}" for e in v.errors] + [""]
    if v.rows:
        lines += ["| Check | Result | Mode | Passed/Total | New | Backlog | Owner | Reason |", "|---|---|---|---|---|---|---|---|"]
        for r in v.rows:
            icon = "not run: light" if r.outcome == "NOT_RUN" and r.reason == LIGHT_REASON else ICON.get(r.outcome, r.outcome)
            lines.append(f"| {_cell(r.check_id)} {_cell(r.name)} | {icon} | {_cell(r.mode)} | "
                         f"{r.passed}/{r.total} | {r.new_findings} | {r.backlog_findings} | {_cell(r.owner)} | "
                         f"{_cell(r.reason)}{(': ' + _cell(r.detail)) if r.detail and r.outcome != 'PASS' else ''} |")
        lines.append("")
    lines += _findings_md(v.rows)
    if v.warn_gates:
        lines += ["**Gates in warn mode** (they block on the date shown, 00:00 local time):", ""]
        lines += [f"- {_cell(g['check_id'])}: {_cell(g['mode'])}" + (f", {_cell(g['days_left'])} days left" if g.get('days_left') is not None else "") + f", owner {_cell(g['owner'])}" for g in v.warn_gates] + [""]
    if v.expiring_soon:
        lines += ["**Suppressions expiring within 14 days:**", ""]
        lines += [f"- {_cell(s['id'])} ({_cell(s['check'])} {_cell(s['finding'])}) expires {_cell(s['expires'])} ({_cell(s['days_left'])} days), owner {_cell(s['owner'])}"
                  for s in v.expiring_soon] + [""]
    if v.not_configured:
        lines += [f"**Not running in this repo ({len(v.not_configured)})** (left out of the overall status):", ""]
        lines += not_running_table([asdict(r) for r in v.rows])
    if v.unexpected:
        lines += [f"Result files not expected by checks.yml (ignored): {', '.join(_cell(u) for u in v.unexpected)}", ""]
    lines.append(f"A skip is not a pass. {ERROR_TEXT}: it is never treated as PASS. "
                 "See the Setup and usage guide, harness/docs/USING.md (sections 2 and 5), for how to read this "
                 "report and the response cards.")
    if dashboard_note:
        lines += ["", dashboard_note]
    return "\n".join(lines) + "\n"


def notices_md(rows: list[Row]) -> list[str]:
    """The "Notices" list: each row's NOTICE lines (result.NOTICE_KEY), whatever its outcome, so a
    passing check can still warn (FIX7-1: an agent-added check about to block, a postponed date)."""
    items = [f"- {_cell(r.check_id)}: {_cell(n)}" for r in rows for n in (getattr(r, "notice", None) or [])]
    if not items:
        return []
    return ["**Notices** (shown on every run, also when the check passes):", ""] + items + [""]


def _finding_text(f: dict) -> str:
    where = f.get("file") or ""
    if where and f.get("line"):
        where += f":{f['line']}"
    return (f"{mdsafe.code(where)} " if where else "") + _cell(f.get("message", ""))


def _findings_md(rows: list[Row]) -> list[str]:
    """One list per check that did not pass, from the display-only findings sidecar."""
    out = []
    for r in rows:
        if not r.findings or r.outcome == "PASS":
            continue
        word = {"BLOCK": "blocking", "WARN": "warn only", "ERROR": "could not run, not a pass"}.get(r.outcome, r.outcome)
        out += [f"**{_cell(r.check_id)} findings ({word}):**", ""]
        out += [f"- {_finding_text(f)}" for f in r.findings]
        if r.new_findings + r.backlog_findings > len(r.findings):
            out.append(f"- ... {r.new_findings + r.backlog_findings - len(r.findings)} more; see the {_cell(r.check_id)} job log")
        out.append("")
    return out


# --------------------------------------------------------------------------- per-job status

LEVEL = {"BLOCK": "error", "ERROR": "error", "WARN": "warning", "BASELINE": "notice"}


def _esc_data(s: str) -> str:
    return str(s).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _esc_prop(s: str) -> str:
    return _esc_data(s).replace(":", "%3A").replace(",", "%2C")


def annotation(level: str, message: str, title: str = "", file: str | None = None, line: int | None = None) -> str:
    """A GitHub Actions workflow command (::error / ::warning), escaped."""
    props = []
    if file:
        props.append(f"file={_esc_prop(file)}")
        if line:
            props.append(f"line={int(line)}")
    if title:
        props.append(f"title={_esc_prop(title)}")
    return f"::{level} {','.join(props)}::{_esc_data(message)}" if props else f"::{level}::{_esc_data(message)}"


def job_annotations(js: JobStatus, findings: dict[str, list[dict]], cap: int = 50) -> list[str]:
    """One summary annotation per check that is not green, then its findings, at most `cap` in all.

    BLOCK and ERROR are errors, WARN is a warning. PASS and NOT_CONFIGURED write nothing."""
    out: list[str] = []
    for r in js.rows:
        level = LEVEL.get(r.outcome)
        if not level:
            continue
        what = {"BLOCK": "blocks the verdict", "ERROR": "could not run, not a pass",
                "BASELINE": f"{BASELINE_TEXT} (first run), not a pass",
                "WARN": f"warns only; {r.mode}" + (f", {r.days_left} days left" if r.days_left is not None else "")}[r.outcome]
        out.append(annotation(level, f"{r.check_id} {r.name}: {r.status} {r.reason}, {what}. {r.detail}".strip()[:900],
                              title=f"{r.check_id} {r.outcome}"))
    for r in js.rows:
        level = LEVEL.get(r.outcome)
        if not level or r.outcome in ("ERROR", "BASELINE"):
            continue
        # One annotation per place: GitHub shows only 10 errors and 10 warnings per step, so
        # findings at the same file and line (six production exposure cases failing in one startup check) share one.
        places: dict[tuple, list[str]] = {}
        for f in findings.get(r.check_id, []):
            places.setdefault((f.get("file"), f.get("line")), []).append(str(f.get("message", "")))
        for (file, line), msgs in places.items():
            msg = msgs[0] if len(msgs) == 1 else f"{len(msgs)} findings here: " + "; ".join(msgs)
            out.append(annotation(level, msg[:1500], title=r.check_id, file=file, line=line))
    for e in js.errors:
        out.insert(0, annotation("error", e, title="harness configuration"))
    if len(out) > cap:
        out = out[:cap - 1] + [annotation("warning", f"{len(out) - cap + 1} more annotations not shown; see the job summary")]
    return out


def job_markdown(js: JobStatus, job: str) -> str:
    word = {0: "green", 1: "FAIL: a check would block the verdict", 2: ERROR_TEXT, 3: "CONFIGURATION ERROR"}
    lines = [f"### {_cell(job)}: {word.get(js.exit_code, js.exit_code)}", ""]
    lines += [f"- {_cell(e)}" for e in js.errors]
    if js.rows:
        lines += ["| Check | Result | Mode | Passed/Total | New | Backlog | Reason |", "|---|---|---|---|---|---|---|"]
        for r in js.rows:
            icon = "not run: light" if r.outcome == "NOT_RUN" and r.reason == LIGHT_REASON else ICON.get(r.outcome, r.outcome)
            lines.append(f"| {_cell(r.check_id)} {_cell(r.name)} | {icon} | {_cell(r.mode)} | {r.passed}/{r.total} | "
                         f"{r.new_findings} | {r.backlog_findings} | {_cell(r.reason)}{(': ' + _cell(r.detail)) if r.detail and r.outcome != 'PASS' else ''} |")
        lines.append("")
    lines += _findings_md(js.rows)
    lines.append(f"The \"Final verdict\" check applies the same rules to every check and is the only required check. Harness {harness_version()}.")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- history


def history_record(v: Verdict, extra: dict | None = None) -> dict:
    rec = {
        "workflow": v.workflow, "event": v.event, "run_id": v.run_id, "commit": v.commit, "timestamp": v.generated_at,
        "overall": v.overall, "exit_code": v.exit_code, "harness_version": v.harness_version,
        "checks": [{"check_id": r.check_id, "name": r.name, "outcome": r.outcome, "status": r.status, "reason": r.reason,
                    "owner": r.owner, "new": r.new_findings, "backlog": r.backlog_findings} for r in v.rows],
        "warn_gates": v.warn_gates, "expiring_soon": v.expiring_soon, "not_configured": v.not_configured,
    }
    rec.update(extra or {})
    return rec


def append_history(path: Path, record: dict, keep_days: int = 30, now: datetime | None = None) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    try:
        hist = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
        if not isinstance(hist, list):
            hist = []
    except (OSError, json.JSONDecodeError):
        hist = []
    hist.append(record)
    cutoff = now - timedelta(days=keep_days)

    def ts(r):
        try:
            return datetime.fromisoformat(str(r.get("timestamp", "")).replace("Z", "+00:00"))
        except ValueError:
            return now
    hist = [r for r in hist if ts(r) >= cutoff]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(hist, indent=1, sort_keys=True), encoding="utf-8")
    return hist


def verdict_json(v: Verdict) -> str:
    return json.dumps(asdict(v), indent=2, sort_keys=True, default=str)
