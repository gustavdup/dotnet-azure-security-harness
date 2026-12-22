"""3.3.0 fix G (review A1): BASELINE, the quiet state of a first-run record.

GH-ACCESS baseline_recorded and the advisory watch's new-feed baseline_absorbed are BASELINE: no
Teams post, the scheduled job stays green (verdict exit 5, never 0), shown as "baseline recorded",
never PASS, and never over a FAIL or an ERROR. Any other check (a pr-gate check above all) claiming
BASELINE blocks."""
from pathlib import Path

import yaml

from harnesslib import __main__ as cli
from harnesslib import aggregate as A
from harnesslib import notify as N
from harnesslib import report
from harnesslib import result as R
from test_aggregate import NIGHTLY_REQUIRED, PR_IDS, _all_pass, run

REPO = Path(__file__).resolve().parents[2]
TEAMS = "https://prod-00.westeurope.logic.azure.com/workflows/x/triggers/manual/paths/invoke?sig=TEST"


def _nightly(tmp_path, config_dir, **extra):
    _all_pass(tmp_path / "res", NIGHTLY_REQUIRED)
    R.not_configured(tmp_path / "res", "EST-04")
    R.not_configured(tmp_path / "res", "EST-05")
    R.not_configured(tmp_path / "res", "HX-FLAKY")   # 4.0.0: optional, no test results in this repo
    R.not_configured(tmp_path / "res", "EST-10")     # 4.0.0: optional, no startup smoke hosts
    R.not_configured(tmp_path / "res", "HX-SELFIMPROVE")   # 4.0.0 (FX1): optional, self-improvement off
    R.finish(tmp_path / "res", "GH-ACCESS", "BASELINE", "baseline_recorded", detail="baseline recorded for collaborator")
    for cid, (st, why) in extra.items():
        R.finish(tmp_path / "res", cid.replace("_", "-"), st, why, 0, 1, new_findings=1 if st == "FAIL" else 0)
    return run(tmp_path, config_dir, workflow="repo-nightly", event="schedule")


def test_gh_access_first_run_is_baseline_never_pass(tmp_path, config_dir):
    v = _nightly(tmp_path, config_dir)
    row = next(r for r in v.rows if r.check_id == "GH-ACCESS")
    assert (row.outcome, row.reason) == ("BASELINE", "baseline_recorded")
    assert (v.overall, v.exit_code) == ("BASELINE", A.EXIT_BASELINE) and A.EXIT_BASELINE not in (0, 1, 2, 3, 4)
    md = report.markdown(v)
    assert "BASELINE: baseline recorded (a first run, not a pass)" in md


def test_baseline_never_hides_an_error_or_a_fail(tmp_path, config_dir):
    v = _nightly(tmp_path, config_dir, EST_02=("ERROR", "token_cannot_read"))
    assert (v.overall, v.exit_code) == ("ERROR", 2)
    v = _nightly(tmp_path, config_dir, EST_02=("FAIL", "finding"))
    assert v.overall == "FAIL" and v.exit_code == 1


def test_baseline_from_a_check_or_reason_not_allowed_blocks(tmp_path, config_dir):
    _all_pass(tmp_path / "res", PR_IDS)
    R.finish(tmp_path / "res", "PR-04", "BASELINE", "baseline_recorded")   # a pr-gate check claiming BASELINE
    v = run(tmp_path, config_dir)
    row = next(r for r in v.rows if r.check_id == "PR-04")
    assert (row.outcome, row.reason) == ("BLOCK", "baseline_not_allowed") and v.exit_code == 1
    v = _nightly(tmp_path / "x", config_dir)
    R.finish(tmp_path / "x" / "res", "GH-ACCESS", "BASELINE", "state_lost")   # a lost state is never quiet
    v = run(tmp_path / "x", config_dir, workflow="repo-nightly", event="schedule")
    assert next(r for r in v.rows if r.check_id == "GH-ACCESS").outcome == "BLOCK" and v.exit_code == 1


def test_baseline_payload_goes_to_summary_never_teams(tmp_path, config_dir, monkeypatch):
    v = _nightly(tmp_path, config_dir)
    monkeypatch.setattr(cli, "FINDINGS", tmp_path / "findings")
    pays = cli._verdict_payloads(A.json.loads(v.to_json()), "repo-nightly")
    p = next(x for x in pays if x["check_id"] == "GH-ACCESS")
    assert p["status"] == "BASELINE" and p["severity"] == "info" and "baseline recorded" in p["title"] and not p["page"]
    routes = N.load_routes(config_dir / "alert-routes.yml")
    for wf, ev in (("repo-nightly", "schedule"), ("pr-gate", "push"), ("pr-gate", "pull_request")):
        assert N.route_for(p, routes, wf, ev) == "summary"


def test_baseline_never_resolves_an_open_alert_and_posts_nothing(tmp_path, config_dir):
    routes = N.load_routes(config_dir / "alert-routes.yml")
    st = N.NotifyState(None)
    posted = []
    fail = N.payload_from_result(R.Result("GH-ACCESS", status="FAIL", reason="access_drift"), "BLOCK", None, "repo-nightly", None)
    N.notify([fail], routes, "repo-nightly", "schedule", tmp_path / "a", st, env={"TEAMS_WEBHOOK_URL": TEAMS},
             teams_poster=lambda *a: posted.append(a) or 200)
    assert len(posted) == 1 and "repo-nightly:GH-ACCESS" in st.data["open"]
    base = N.payload_from_result(R.Result("GH-ACCESS", status="BASELINE", reason="baseline_recorded"), "BASELINE", None,
                                 "repo-nightly", None)
    run_ = N.notify([base], routes, "repo-nightly", "schedule", tmp_path / "b", st, env={"TEAMS_WEBHOOK_URL": TEAMS},
                    teams_poster=lambda *a: posted.append(a) or 200)
    assert len(posted) == 1                                   # no post, no [RESOLVED]
    assert "repo-nightly:GH-ACCESS" in st.data["open"]      # the FAIL stays open
    env = run_.envelopes[0]
    assert env["RecordType"] == "result" and env["state"] == "" and env["route"] == "summary" and env["status"] == "BASELINE"



def test_scheduled_workflows_accept_exit_5_and_pr_gate_does_not():
    nightly = (REPO / ".github/workflows/repo-nightly.yml").read_text()
    assert '[ "${VERDICT_EXIT:-3}" != "0" ] && [ "${VERDICT_EXIT:-3}" != "5" ]' in nightly
    aw = yaml.safe_load((REPO / ".github/workflows/repo-watch.yml").read_text())
    step = next(s for j in aw["jobs"].values() for s in j.get("steps", []) if s.get("name") == "Result")
    assert "0|5) ;;" in step["run"] and '= "5"' not in step["run"]
    gate = (REPO / ".github/workflows/pr-gate.yml").read_text()
    assert 'if [ "${VERDICT_EXIT:-3}" = "0" ]; then echo "result=pass"' in gate
