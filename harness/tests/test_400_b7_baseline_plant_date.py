"""4.0.0-beta.7: the baseline plant's applied state never carries a stale CodeQL analysis date.

The recording dates the newest CodeQL analysis 15 Dec 2026 and the control's
security.code_scanning_recent row allows 15 days, so a fixed date made the control (and every
sentinel base run) fail from 31 Dec 2026 on.
"""
from __future__ import annotations

import datetime as dt
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PLANT = ROOT / "harness" / "validate" / "plants" / "baseline.py"


def _plant():
    spec = importlib.util.spec_from_file_location("plant_baseline_date", PLANT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_applied_state_has_a_recent_codeql_analysis():
    m = _plant()
    db = m.applied(json.loads(m.RECORDING.read_text()))
    _, analyses = m.split_(db[f"{m.B}/code-scanning/analyses?tool_name=CodeQL&ref=refs/heads/main&per_page=1"])
    assert analyses, "the recording lost its CodeQL analysis"
    when = dt.datetime.fromisoformat(analyses[0]["created_at"].replace("Z", "+00:00"))
    age = (dt.datetime.now(dt.timezone.utc) - when).total_seconds() / 86400
    assert 0 < age < 2
