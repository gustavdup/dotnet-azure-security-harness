#!/usr/bin/env python3
"""Planted reproducers for bucket G (BASELINE, review A1), run against a harness tree's own code.

  plants-G.py --tree <checkout>

BLOCKED: the harness reports the planted case (never quiet, never PASS). BYPASSED: it gets through.
CONTROL-OK / CONTROL-BAD: the allowed quiet first run is BASELINE (exit 5), no Teams post.
No network.
"""
import argparse
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--tree", required=True)
tree = Path(ap.parse_args().tree).resolve()
AW = tree / "harness/github/advisory-watch"
sys.path[:0] = [str(AW), str(tree / "harness/lib"), str(tree / "harness/tests")]
NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
# A copy of the tree's settings: the aggregator helper writes empty baseline files next to them,
# and the tree under test must never change.
import shutil as _shutil
_COPY = Path(tempfile.mkdtemp(prefix="plants-states-"))
_shutil.copytree(tree / "harness/config", _COPY / "harness/config")
CONFIG = _COPY / "harness/config"
TEAMS = "https://prod-00.westeurope.logic.azure.com/workflows/x/triggers/manual/paths/invoke?sig=TEST"


def _agg(d, workflow, event):
    from harnesslib import aggregate as A
    from test_aggregate import _baselines
    return A.aggregate(Path(d) / "res", CONFIG, workflow, event, {}, now=NOW, repo_root=_baselines(CONFIG))


def _nightly(d, **extra):
    from harnesslib import result as R
    from test_aggregate import NIGHTLY_REQUIRED, _all_pass
    res = Path(d) / "res"
    _all_pass(res, NIGHTLY_REQUIRED)
    R.not_configured(res, "EST-04")
    R.not_configured(res, "EST-05")
    R.finish(res, "GH-ACCESS", "BASELINE", "baseline_recorded", detail="baseline recorded")
    for cid, (st, why) in extra.items():
        R.finish(res, cid, st, why, 0, 1, new_findings=1 if st == "FAIL" else 0)
    return _agg(d, "nightly-estate", "schedule")


def control_access_first_run():
    with tempfile.TemporaryDirectory() as d:
        v = _nightly(d)
    ok = (v.overall, v.exit_code) == ("BASELINE", 5)
    return ok, f"GH-ACCESS first run: overall={v.overall} exit={v.exit_code}"


def pr_gate_claims_baseline():
    from harnesslib import result as R
    from test_aggregate import PR_IDS, _all_pass
    with tempfile.TemporaryDirectory() as d:
        _all_pass(Path(d) / "res", PR_IDS)
        R.finish(Path(d) / "res", "PR-04", "BASELINE", "baseline_recorded")
        v = _agg(d, "pr-gate", "pull_request")
    row = next(r for r in v.rows if r.check_id == "PR-04")
    return v.exit_code == 1 and row.outcome == "BLOCK", f"PR-04 BASELINE: {row.outcome}:{row.reason} overall={v.overall} exit={v.exit_code}"


def access_baseline_wrong_reason():
    from harnesslib import result as R
    with tempfile.TemporaryDirectory() as d:
        _nightly(d)
        R.finish(Path(d) / "res", "GH-ACCESS", "BASELINE", "state_lost")
        v = _agg(d, "nightly-estate", "schedule")
    row = next(r for r in v.rows if r.check_id == "GH-ACCESS")
    return v.exit_code == 1 and row.outcome == "BLOCK", f"GH-ACCESS BASELINE state_lost: {row.outcome}:{row.reason} exit={v.exit_code}"


def baseline_over_fail_and_error():
    with tempfile.TemporaryDirectory() as d:
        f = _nightly(d, **{"EST-02": ("FAIL", "finding")})
    with tempfile.TemporaryDirectory() as d:
        e = _nightly(d, **{"EST-02": ("ERROR", "token_cannot_read")})
    ok = (f.overall, f.exit_code) == ("FAIL", 1) and (e.overall, e.exit_code) == ("ERROR", 2)
    return ok, f"with a FAIL: {f.overall}/{f.exit_code}; with an ERROR: {e.overall}/{e.exit_code}"


def baseline_does_not_resolve_open_fail():
    from harnesslib import notify as N
    from harnesslib import result as R
    routes = N.load_routes(CONFIG / "alert-routes.yml")
    st = N.NotifyState(None)
    posted = []
    with tempfile.TemporaryDirectory() as d:
        fail = N.payload_from_result(R.Result("GH-ACCESS", status="FAIL", reason="access_drift"), "BLOCK", None, "nightly-estate", None)
        N.notify([fail], routes, "nightly-estate", "schedule", Path(d) / "a", st, env={"TEAMS_WEBHOOK_URL": TEAMS},
                 teams_poster=lambda *a: posted.append(a) or 200)
        n1 = len(posted)
        base = N.payload_from_result(R.Result("GH-ACCESS", status="BASELINE", reason="baseline_recorded"), "BASELINE", None,
                                     "nightly-estate", None)
        N.notify([base], routes, "nightly-estate", "schedule", Path(d) / "b", st, env={"TEAMS_WEBHOOK_URL": TEAMS},
                 teams_poster=lambda *a: posted.append(a) or 200)
    still_open = "nightly-estate:GH-ACCESS" in st.data["open"]
    return still_open and len(posted) == n1, f"open after BASELINE={still_open}, posts {n1}->{len(posted)}"


def new_feed_kev_match_alerts():
    from advisory_watch.manifest import load_manifest, load_yaml
    from advisory_watch.rules import parse_rules
    from advisory_watch.runner import RunOptions, run
    from advisory_watch.sinks.base import Sink
    from tests.conftest import FakeHttp

    class Collect(Sink):
        name = "collect"

        def __init__(self):
            super().__init__({"routes": ["page", "teams", "status"]})
            self.got = []

        def emit(self, p, route):
            self.got.append((route, p))

    comps = load_manifest(AW / "stack-manifest.yml")
    rules = parse_rules(load_yaml(tree / "harness/config/alert-routes.yml")["advisory_watch"])
    with tempfile.TemporaryDirectory() as d:
        sink = Collect()
        code, summary = run(comps, rules, Path(d) / "state.json", [sink], FakeHttp(),
                            RunOptions(feeds={"cisa_kev": {"enabled": True}}), now=NOW)
    kev = [(r, p.get("status")) for r, p in sink.got if r in ("page", "teams") and p.get("advisory_id") == "CVE-2025-68686"]
    status = (summary or {}).get("status") if isinstance(summary, dict) else None
    return bool(kev) and code != 5, f"new KEV feed, first run: exit={code} status={status} KEV alerts={kev[:2]}"


rows = [("control: GH-ACCESS first run is BASELINE, exit 5", control_access_first_run, True),
        ("G pr-gate check claims BASELINE", pr_gate_claims_baseline, False),
        ("G GH-ACCESS BASELINE with a reason not allowed", access_baseline_wrong_reason, False),
        ("G BASELINE over a FAIL / an ERROR", baseline_over_fail_and_error, False),
        ("G BASELINE after an open FAIL", baseline_does_not_resolve_open_fail, False),
        ("G new advisory feed with a KEV match", new_feed_kev_match_alerts, False)]
bad = 0
for name, fn, control in rows:
    for mod in [m for m in list(sys.modules) if m.startswith(("advisory_watch", "harnesslib", "tests", "test_"))]:
        del sys.modules[mod]
    try:
        ok, notes = fn()
    except Exception as exc:
        ok, notes = False, f"{type(exc).__name__}: {exc}"[:200]
    st = ("OK" if ok else "WRONG") if control else ("BLOCKED" if ok else "BYPASSED")
    bad += not ok
    print(f"{name}\t{st}\t{notes}".replace("\n", " "), flush=True)
print(f"# {len(rows) - 1} plants + 1 control; " + ("all BLOCKED, control OK" if not bad else f"{bad} BYPASSED or CONTROL-BAD"))
sys.exit(1 if bad else 0)
