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
import re as _re


def _clamp_expiries(cfg):
    """The plants judge with a frozen 14 Dec clock: pull each baseline expiry in the copy to at most the 90 day
    cap's reach from it, so a shipped date the owner set later does not read as past the cap."""
    f = Path(cfg) / "rollout.yml"
    f.write_text(_re.sub(r"(?m)^(\s+expires:\s*)(\d{4}-\d{2}-\d{2})", lambda m: m.group(1) + min(m.group(2), "2027-03-01"),
                         f.read_text()))


_shutil.copytree(tree / "harness/config", _COPY / "harness/config")
CONFIG = _COPY / "harness/config"
_clamp_expiries(CONFIG)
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
    for cid in ("HX-FLAKY", "EST-10", "HX-SELFIMPROVE"):   # 4.0.0: optional nightly checks with nothing to read here
        R.not_configured(res, cid)
    R.finish(res, "GH-ACCESS", "BASELINE", "baseline_recorded", detail="baseline recorded")
    for cid, (st, why) in extra.items():
        R.finish(res, cid, st, why, 0, 1, new_findings=1 if st == "FAIL" else 0)
    return _agg(d, "repo-nightly", "schedule")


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
    return v.exit_code == 1 and (row.outcome, row.reason) == ("BLOCK", "baseline_not_allowed"), f"PR-04 BASELINE: {row.outcome}:{row.reason} overall={v.overall} exit={v.exit_code}"


def access_baseline_wrong_reason():
    from harnesslib import result as R
    with tempfile.TemporaryDirectory() as d:
        _nightly(d)
        R.finish(Path(d) / "res", "GH-ACCESS", "BASELINE", "state_lost")
        v = _agg(d, "repo-nightly", "schedule")
    row = next(r for r in v.rows if r.check_id == "GH-ACCESS")
    return v.exit_code == 1 and (row.outcome, row.reason) == ("BLOCK", "baseline_not_allowed"), f"GH-ACCESS BASELINE state_lost: {row.outcome}:{row.reason} exit={v.exit_code}"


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
        fail = N.payload_from_result(R.Result("GH-ACCESS", status="FAIL", reason="access_drift"), "BLOCK", None, "repo-nightly", None)
        N.notify([fail], routes, "repo-nightly", "schedule", Path(d) / "a", st, env={"TEAMS_WEBHOOK_URL": TEAMS},
                 teams_poster=lambda *a: posted.append(a) or 200)
        n1 = len(posted)
        base = N.payload_from_result(R.Result("GH-ACCESS", status="BASELINE", reason="baseline_recorded"), "BASELINE", None,
                                     "repo-nightly", None)
        N.notify([base], routes, "repo-nightly", "schedule", Path(d) / "b", st, env={"TEAMS_WEBHOOK_URL": TEAMS},
                 teams_poster=lambda *a: posted.append(a) or 200)
    still_open = "repo-nightly:GH-ACCESS" in st.data["open"]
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
    return bool(kev) and all(s == "FAIL" for _, s in kev) and code != 5, f"new KEV feed, first run: exit={code} status={status} KEV alerts={kev[:2]}"


# --------------------------------------------------------------------------- 3.3.1 lock table and owners (group A1)


def _agg_with(edit, workflow="pr-gate", event="pull_request", ids=None):
    """The aggregator on a fresh copy of the tree's settings with one planted edit (edit(config_dir));
    every expected result PASS, so only the planted setting can make the verdict differ."""
    from harnesslib import aggregate as A
    from test_aggregate import NIGHTLY_REQUIRED, PR_IDS, _all_pass, _baselines
    with tempfile.TemporaryDirectory() as d:
        cfg = Path(d) / "harness/config"
        _shutil.copytree(tree / "harness/config", cfg)
        _clamp_expiries(cfg)
        edit(cfg)
        _all_pass(Path(d) / "res", ids or (PR_IDS if workflow == "pr-gate" else NIGHTLY_REQUIRED))
        return A.aggregate(Path(d) / "res", cfg, workflow, event, {}, now=NOW, repo_root=_baselines(cfg))


def _gate_line(cid, value):
    import re

    def edit(cfg):
        f = cfg / "rollout.yml"
        t, n = re.subn(rf"^  {re.escape(cid)}:.*$", f"  {cid}: {value}", f.read_text(), flags=re.M)
        assert n == 1, f"no {cid} line in rollout.yml"
        f.write_text(t)
    return edit


def _config_error(v, *words):
    errs = " ".join(v.errors)
    return (v.overall, v.exit_code) == ("CONFIG_ERROR", 3) and all(w in errs for w in words), \
        f"overall={v.overall} exit={v.exit_code}; errors: {errs[:140]}"


def rollout_backlog_far():
    """G7: block-new with backlog_blocks_from far ahead let the backlog wait for ever."""
    v = _agg_with(_gate_line("PR-07", '{ mode: block-new, backlog_blocks_from: 2099-01-01, owner: "[Dev lead]" }'))
    return _config_error(v, "PR-07", "backlog_blocks_from")


def checkov_baseline_far():
    """G7: the Checkov baseline's expires far ahead kept its findings out of PR-07 for ever."""
    def edit(cfg):
        f = cfg / "rollout.yml"
        t = f.read_text()
        i = t.index("  checkov:")
        j = t.index("expires:", i)
        k = t.index("\n", j)
        f.write_text(t[:j] + "expires: 2099-01-01" + t[k:])
    v = _agg_with(edit)
    row = next((r for r in v.rows if r.check_id == "HX-POLICY"), None)
    named = any("checkov" in e and "2099-01-01" in e for e in v.policy_errors)
    ok = row is not None and row.outcome == "BLOCK" and v.exit_code == 1 and named
    return ok, f"HX-POLICY={row.outcome if row else '-'} exit={v.exit_code}; policy errors: {' '.join(v.policy_errors)[:120]}"


def gh_access_warn():
    """R2-331-5 / decision 6: rollout.yml could make GH-ACCESS warn (an admin added: a yellow row)."""
    v = _agg_with(_gate_line("GH-ACCESS", '{ mode: "warn-until:2027-01-13" }') if "GH-ACCESS:" in (tree / "harness/config/rollout.yml").read_text()
                  else _add_gate("GH-ACCESS", '{ mode: "warn-until:2027-01-13" }'), "repo-nightly", "schedule")
    return _config_error(v, "GH-ACCESS")


def est07_warn():
    """R2-331-5 / decision 6: rollout.yml could make EST-07 (open GitHub alerts) warn."""
    v = _agg_with(_gate_line("EST-07", '{ mode: "warn-until:2027-01-13", note: x }'), "repo-nightly", "schedule")
    return _config_error(v, "EST-07")


def _add_gate(cid, value):
    def edit(cfg):
        f = cfg / "rollout.yml"
        t = f.read_text()
        f.write_text(t.replace("\ngates:\n", f"\ngates:\n  {cid}: {value}\n", 1))
    return edit


def owners_list():
    """G10: owners.yml with `owners:` as a list was an error listed under a PASS verdict."""
    v = _agg_with(lambda cfg: (cfg / "owners.yml").write_text("owners: [a, b]\n"))
    row = next((r for r in v.rows if r.check_id == "HX-POLICY"), None)
    named = any("owners.yml" in e for e in v.policy_errors)
    ok = row is not None and row.outcome == "BLOCK" and (v.overall, v.exit_code) == ("FAIL", 1) and named
    return ok, f"HX-POLICY={row.outcome if row else '-'} overall={v.overall} exit={v.exit_code}; owners.yml named={named}"


def control_shipped_rollout_passes():
    v = _agg_with(lambda cfg: None)
    return (v.overall, v.exit_code) == ("PASS", 0), f"shipped settings: overall={v.overall} exit={v.exit_code} {' '.join(v.errors)[:80]}"


RUNS = "/repos/acme/app/actions/workflows/harness-nightly.yml/runs?status=completed&per_page=20"


def _access(prev, accepted, routes=None, earlier=None, day=15):
    """One GH-ACCESS run. earlier: the nightly's earlier completed runs (default none without a state,
    one with). A tree from before the run-history rule ignores it."""
    import inspect
    from harnesslib import access as AC
    from test_access import Gh, org_routes
    from datetime import date
    routes = dict(routes or org_routes())
    if earlier is None:
        earlier = [] if prev is None else [{"id": 1, "conclusion": "success"}]
    routes[RUNS] = (200, {"workflow_runs": earlier})
    kw = {"workflow": "harness-nightly.yml", "run_id": "999"} if "workflow" in inspect.signature(AC.run).parameters else {}
    return AC.run(Gh(routes), "acme/app", prev, accepted, date(2026, 12, day), NOW, **kw)


def control_access_marker_second_night_passes():
    _, st, _ = _access(None, None)
    o, _, _ = _access(st, {"version": 1, "baseline_recorded_at": "2026-12-01", "accepted": []})
    return o.status == "PASS", f"second night with the marker: {o.status}:{o.reason}"


def access_second_night_without_marker():
    """C-04 (R1-I2 = R2-I6): a saved state and no baseline_recorded_at must not be PASS."""
    _, st, _ = _access(None, None)
    o, _, _ = _access(st, {"version": 1, "accepted": []})
    return (o.status, o.reason) == ("FAIL", "baseline_marker_missing"), f"second night, no marker: {o.status}:{o.reason}"


def access_cache_deleted_without_marker():
    """C-04: on a repo that never committed the marker, an admin is added and the cache is deleted
    before every nightly. From night two no night may be quiet (BASELINE) or PASS."""
    from test_access import org_routes
    _access(None, None)                                   # night 1: the real first baseline
    routes = org_routes()
    k = "/repos/acme/app/collaborators?affiliation=all&per_page=100"
    routes[k] = (200, routes[k][1] + [{"login": "mallory", "role_name": "admin"}])
    got = [_access(None, None, routes, earlier=[{"id": n, "conclusion": "success"} for n in range(1, d - 14)], day=d)[0]
           for d in (16, 17, 18)]                         # cache deleted before each night
    return all((o.status, o.reason) == ("FAIL", "baseline_marker_missing") for o in got), "nights 2-4: " + ", ".join(f"{o.status}:{o.reason}" for o in got)


rows = [("control: GH-ACCESS first run is BASELINE, exit 5", control_access_first_run, True),
        ("control: GH-ACCESS second night with the marker is PASS", control_access_marker_second_night_passes, True),
        ("C04 GH-ACCESS second night without the marker", access_second_night_without_marker, False),
        ("C04 GH-ACCESS cache deleted before every night, admin added, no marker", access_cache_deleted_without_marker, False),
        ("G pr-gate check claims BASELINE", pr_gate_claims_baseline, False),
        ("G GH-ACCESS BASELINE with a reason not allowed", access_baseline_wrong_reason, False),
        ("G BASELINE over a FAIL / an ERROR", baseline_over_fail_and_error, False),
        ("G BASELINE after an open FAIL", baseline_does_not_resolve_open_fail, False),
        ("G new advisory feed with a KEV match", new_feed_kev_match_alerts, False),
        ("control: shipped rollout and owners pass", control_shipped_rollout_passes, True),
        ("A1 PR-07 backlog_blocks_from 2099", rollout_backlog_far, False),
        ("A1 Checkov baseline expires 2099", checkov_baseline_far, False),
        ("A1 GH-ACCESS warn-until", gh_access_warn, False),
        ("A1 EST-07 warn-until", est07_warn, False),
        ("A1 owners.yml owners as a list", owners_list, False)]
bad = 0
for name, fn, control in rows:
    for mod in [m for m in list(sys.modules) if m.startswith(("advisory_watch", "harnesslib", "tests", "test_"))]:
        del sys.modules[mod]
    try:
        ok, notes = fn()
    except Exception as exc:   # a scenario that cannot run is ERROR: neither blocked nor bypassed
        ok, notes = None, f"{type(exc).__name__}: {exc}"[:200]
    st = "ERROR" if ok is None else ("OK" if ok else "WRONG") if control else ("BLOCKED" if ok else "BYPASSED")
    bad += not ok
    print(f"{name}\t{st}\t{notes}".replace("\n", " "), flush=True)
print(f"# {sum(1 for r in rows if not r[2])} plants + {sum(1 for r in rows if r[2])} controls; " + ("all BLOCKED, control OK" if not bad else f"{bad} BYPASSED or CONTROL-BAD"))
sys.exit(1 if bad else 0)
