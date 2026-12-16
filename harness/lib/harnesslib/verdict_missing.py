"""A pr-gate run on main whose verdict archive is missing or unreadable still reaches a channel
(3.3.0 fix M15).

The notify job of pr-gate runs on every push to main, also when the verdict job died before it
wrote harness-out/archive/verdict.json (image pull, pip, runner loss, cancellation) or wrote one
that cannot be read. Before this fix the download step failed, every later step was skipped, and
nothing was sent: "Main blocked" kept the previous run's PASS and the main-verdict rule had
nothing to match.

synthetic_for() returns, for that case only, a verdict in the format the aggregator writes, with
one HX-RESULTS row: outcome and status INFRA, reason verdict_missing (no file) or
verdict_unreadable (its sha256 is not the verdict job's seal, not JSON, another workflow's or
run's verdict, rows not in the verdict format). cmd_notify sends it like a real verdict: one INFRA payload (Teams by infra_route) and one
check row with overall INFRA, which "Main blocked" and the main-verdict rule read. It is never a
pass, and it is never made for another workflow or event: a synthetic nightly check row would keep
the nightly missed-run rule quiet.

This module reads the verdict only to decide that it cannot be used. It does not change the result
format (aggregate.py owns it).
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from . import harness_version, paths

WORKFLOW, EVENT = "pr-gate", "push"
CHECK_ID = "HX-RESULTS"
MISSING, UNREADABLE = "verdict_missing", "verdict_unreadable"
OVERALLS = ("PASS", "FAIL", "INFRA", "CONFIG_ERROR", "DRAFT")
ROW_KEYS = ("check_id", "name", "outcome", "status", "reason", "mode", "owner", "new_findings", "backlog_findings")
MAX_BYTES = 20_000_000
# Set by the pr-gate notify step to the verdict job's output verdict-sha256 (empty: no seal written).
SEAL_ENV = "HARNESS_VERDICT_SHA256"


def problem(path: str | None) -> tuple[str, str] | None:
    """(reason, detail) when the verdict at path cannot be used; None when it can."""
    p = Path(path) if path else None
    if p is None or not p.is_file():
        return MISSING, "the verdict job wrote no run archive (archive/verdict.json): it failed or was cancelled before the end"
    try:
        if p.stat().st_size > MAX_BYTES:
            return UNREADABLE, "archive/verdict.json is too large"
        data = p.read_bytes()
        if SEAL_ENV in os.environ:
            seal = os.environ[SEAL_ENV].strip().lower()
            if not seal:
                return UNREADABLE, "the verdict job published no seal for archive/verdict.json"
            if hashlib.sha256(data).hexdigest() != seal:
                return UNREADABLE, "archive/verdict.json is not the file the verdict job sealed (changed after the verdict)"
        v = json.loads(data.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return UNREADABLE, f"archive/verdict.json could not be read ({type(exc).__name__})"
    if not isinstance(v, dict):
        return UNREADABLE, "archive/verdict.json is not a verdict"
    if v.get("workflow") != WORKFLOW:
        return UNREADABLE, "archive/verdict.json is another workflow's verdict"
    # The verdict's run_id is "<run id>-<attempt>" (empty when no result was read at all).
    run_id, got = os.environ.get("GITHUB_RUN_ID"), str(v.get("run_id") or "")
    if run_id and got and got.split("-")[0] != run_id:
        return UNREADABLE, "archive/verdict.json is another run's verdict"
    if v.get("overall") not in OVERALLS:
        return UNREADABLE, "archive/verdict.json has no known overall result"
    rows = v.get("rows")
    if not isinstance(rows, list) or not rows or not all(isinstance(r, dict) and all(k in r for k in ROW_KEYS) for r in rows):
        return UNREADABLE, "archive/verdict.json rows are not in the verdict format"
    return None


def synthetic(reason: str, detail: str) -> dict:
    """A verdict with one HX-RESULTS INFRA row, in the aggregator's format."""
    run_id = os.environ.get("GITHUB_RUN_ID", "local")
    return {
        "workflow": WORKFLOW, "event": EVENT, "run_id": run_id, "commit": os.environ.get("GITHUB_SHA", ""),
        "generated_at": "", "overall": "INFRA", "exit_code": 2, "harness_version": harness_version(),
        "harness_source": paths.source() or "workspace",
        "rows": [{"check_id": CHECK_ID, "name": "Result files readable and unchanged", "outcome": "INFRA", "status": "INFRA",
                  "reason": reason, "detail": f"{detail}. \"Final verdict\" did not finish: treat main as blocked "
                                              "until a run on main passes (ERROR: could not run, not a pass).",
                  "mode": "gate", "owner": "harness", "new_findings": 0, "backlog_findings": 0, "passed": 0, "total": 0}],
        "warn_gates": [], "expiring_soon": [], "not_configured": [],
    }


def synthetic_for(path: str | None, workflow: str, event: str) -> dict | None:
    """The synthetic verdict for a pr-gate push whose verdict is missing or unreadable, else None
    (use the verdict file as before). Only for pr-gate on push: the notify job runs on main pushes only."""
    if workflow != WORKFLOW or event != EVENT:
        return None
    found = problem(path)
    if found is None:
        return None
    reason, detail = found
    print(f"::error title=verdict missing::{detail}; notify sends HX-RESULTS INFRA ({reason})")
    return synthetic(reason, detail)
