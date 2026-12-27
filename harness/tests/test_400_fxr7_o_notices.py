"""4.0.0-beta.4 FIX7-1: an advance warning (14 days before a scan hold ends) reaches a person also while the
check passes. (The agent-added dates retired in 4.0.0-beta.7; HX-SELFIMPROVE has no such notice now.) They travel as the result key NOTICE and the report
prints them in its "Notices" list on every run; the weekly backlog report issue lists them too.

End to end: HX-SELFIMPROVE (cmd_health) and EST-07 (estate.github_alerts) write the result, the
aggregator reads it and report.markdown shows the lines with the row still PASS."""
from __future__ import annotations

import os
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

from harnesslib import aggregate as A
from harnesslib import paths, report, result
from harnesslib import policy as P
from harnesslib.selfimprove import backlog_report, health, names

from test_400_b7d_retire import _alert, _est07  # noqa: E402
from test_400_fx1_selfimprove import run, switch_off, world  # noqa: E402,F401 - world is a fixture

HARNESS = Path(__file__).resolve().parents[1]


def _markdown(results_dir: Path, findings_dir: Path, workflow="repo-nightly") -> tuple[A.Verdict, str]:
    v = A.aggregate(results_dir, HARNESS / "config", workflow, "schedule", {}, now=datetime.now(timezone.utc),
                    findings_dir=findings_dir)
    return v, report.markdown(v)


# ---------------------------------------------------------------- the result key


def test_notice_round_trip_and_fallbacks(tmp_path):
    assert result.notice_value([]) == "" and result.notice_value(["", "  "]) == ""
    r = result.finish(tmp_path, "HX-X", "PASS", "ok", passed=1, total=1,
                      notice=result.notice_value(["one; with a semicolon", "two\nlines"]))
    back = result.read(result.path_for(tmp_path, "HX-X"))
    assert result.notices(back) == result.notices(r) == ["one; with a semicolon", "two lines"]
    assert result.notices(result.Result("HX-X", extra={"NOTICE": "plain text"})) == ["plain text"]
    assert result.notices(None) == [] and result.notices(result.Result("HX-X")) == []
    assert len(result.notices(result.Result("HX-X", extra={"NOTICE": result.notice_value([str(i) for i in range(30)])}))) \
        == result.MAX_NOTICES


def test_report_shows_notices_of_a_passing_row():
    row = A.Row(check_id="HX-SELFIMPROVE", name="x", owner="o", card="c", status="PASS", outcome="PASS", reason="ok",
                mode="block", passed=1, total=1, detail="hidden detail", notice=["a hold: in 7 days"])
    v = A.Verdict(workflow="repo-nightly", event="schedule", today="2027-02-10", exit_code=0, overall="PASS", rows=[row])
    md = report.markdown(v)
    assert "**Notices**" in md and "- HX-SELFIMPROVE: a hold: in 7 days" in md
    assert "hidden detail" not in md          # a PASS row's detail stays out of the table
    row.notice = []
    assert "**Notices**" not in report.markdown(v)


# ---------------------------------------------------------------- HX-SELFIMPROVE end to end


def test_cmd_health_writes_no_notice(world, monkeypatch):
    switch_off(world, hours_ago=72)
    _rc, r, _ = run(world, nightly=True)
    assert "NOTICE" not in r.extra and result.notices(r) == []


# ---------------------------------------------------------------- EST-07 end to end


def test_est07_hold_and_warning_reach_the_summary_while_it_passes(tmp_path, monkeypatch):
    from harnesslib import scanholds
    holds = scanholds.Windows(scanholds.load_central(HARNESS / "config"), central=True)
    o = _est07([_alert(1), _alert(2)], datetime(2027, 2, 10, tzinfo=timezone.utc), holds)
    assert o.status == "PASS"
    assert any("in 7 days (2027-02-17) its 2 open" in n for n in o.notice)
    assert any(n.startswith("held until 2027-02-17") for n in o.notice)
    monkeypatch.delenv("GITHUB_RUN_ID", raising=False)
    result.finish(tmp_path / "results", "EST-07", **o.finish_kwargs())
    v, md = _markdown(tmp_path / "results", tmp_path / "findings")
    assert next(x for x in v.rows if x.check_id == "EST-07").outcome == "PASS"
    assert "- EST-07: new code scanning language: in 7 days (2027-02-17) its 2 open" in md
    # After the date the alerts fail EST-07 as for any scan; no hold is announced any more.
    o = _est07([_alert(1)], datetime(2027, 2, 17, 1, tzinfo=timezone.utc), holds)
    assert o.status == "FAIL" and o.notice == []


# ---------------------------------------------------------------- FIX7-5: the dates the AI roles are given


def test_the_prompts_give_no_literal_date_and_keep_an_earlier_attempts_added_date():
    """4.0.0-beta.7 (the beta group): the beta route replaced the agent-added dates; no prompt carries a date."""
    from harnesslib.selfimprove import roles
    f = {"repo": "acme/app", "target_repo": "acme/app", "category": "new-gate", "risk": "high",
         "allowed_paths": "harness/beta/**", "attempt": "2", "beta_rules": roles.beta_rules(["harness/beta/**"])}
    review = " ".join(roles.instructions("review", f).split())
    assert "or the day before" not in review and "keeps its added date" in review
    plan = " ".join(roles.instructions("plan", f).split())
    assert "the day the code step writes the file" in plan and "harness/beta/checks.d/<ID>.yml" in plan
    for role in ("plan", "code", "review"):
        text = roles.instructions(role, f)
        assert "$" not in text and "window_added" not in text and not __import__("re").search(r"\d{4}-\d{2}-\d{2}", text)
