"""Markdown job-summary report and the rolling run history.

The report is written to $GITHUB_STEP_SUMMARY and into the run archive. It holds check ids,
statuses, reasons and counts only: never logs, never secrets.
"""
from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .aggregate import Verdict

ICON = {"PASS": "PASS", "WARN": "WARN", "BLOCK": "**FAIL**", "INFRA": "**INFRA**", "NOT_CONFIGURED": "NOT_CONFIGURED"}


def _cell(s) -> str:
    return str(s if s is not None else "").replace("|", "/").replace("\n", " ")[:300]


def markdown(v: Verdict, dashboard_note: str = "") -> str:
    head = {"PASS": "PASS", "FAIL": "FAIL: blocking findings", "INFRA": "INFRA: a check could not finish (not a pass)",
            "CONFIG_ERROR": "CONFIGURATION ERROR"}[v.overall]
    lines = [f"## Harness verdict ({v.workflow}): {head}", ""]
    lines.append(f"Event `{v.event}`, run `{v.run_id or '-'}`, commit `{(v.commit or '-')[:12]}`, policy date {v.today or '-'} (SAST). "
                 f"Tiers: Secret Protection {'on' if v.tiers.get('secret_protection') else 'off'}, "
                 f"Code Security {'on' if v.tiers.get('code_security') else 'off'}. Exit code {v.exit_code}.")
    lines.append("")
    if v.errors:
        lines += ["**Configuration or result-file errors:**", ""] + [f"- {_cell(e)}" for e in v.errors] + [""]
    if v.rows:
        lines += ["| Check | Result | Mode | Passed/Total | New | Backlog | Owner | Reason |", "|---|---|---|---|---|---|---|---|"]
        for r in v.rows:
            lines.append(f"| {r.check_id} {_cell(r.name)} | {ICON.get(r.outcome, r.outcome)} | {_cell(r.mode)} | "
                         f"{r.passed}/{r.total} | {r.new_findings} | {r.backlog_findings} | {_cell(r.owner)} | "
                         f"{_cell(r.reason)}{(': ' + _cell(r.detail)) if r.detail and r.outcome != 'PASS' else ''} |")
        lines.append("")
    if v.warn_gates:
        lines += ["**Gates in warn mode** (they block on the date shown, 00:00 SAST):", ""]
        lines += [f"- {g['check_id']}: {g['mode']}, {g['days_left']} days left, owner {g['owner']}" for g in v.warn_gates] + [""]
    if v.expiring_soon:
        lines += ["**Suppressions expiring within 14 days:**", ""]
        lines += [f"- {s['id']} ({s['check']} {s['finding']}) expires {s['expires']} ({s['days_left']} days), owner {s['owner']}"
                  for s in v.expiring_soon] + [""]
    if v.not_configured:
        lines += ["**Not configured (left out of the overall status):** " + ", ".join(v.not_configured), ""]
    if v.unexpected:
        lines += [f"Result files not expected by checks.yml (ignored): {', '.join(v.unexpected)}", ""]
    lines.append("A skip is not a pass. INFRA means the check could not finish; it is never treated as PASS. "
                 "See harness/README.md for how to read this report and the response cards.")
    if dashboard_note:
        lines += ["", dashboard_note]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- history


def history_record(v: Verdict, extra: dict | None = None) -> dict:
    rec = {
        "workflow": v.workflow, "event": v.event, "run_id": v.run_id, "commit": v.commit, "timestamp": v.generated_at,
        "overall": v.overall, "exit_code": v.exit_code,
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
