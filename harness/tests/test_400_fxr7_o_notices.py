"""4.0.0-beta.4 FIX7-1: the D14 advance warning (14 days before an agent-added date) and every stretched
date reach a person also while the check passes. They travel as the result key NOTICE and the report
prints them in its "Notices" list on every run; the weekly backlog report issue lists them too.

End to end: HX-SELFIMPROVE (cmd_health) and EST-07 (estate.github_alerts) write the result, the
aggregator reads it and report.markdown shows the lines with the row still PASS."""
from __future__ import annotations

import os
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

from harnesslib import agentadded as AA
from harnesslib import aggregate as A
from harnesslib import paths, report, result
from harnesslib import policy as P
from harnesslib.selfimprove import backlog_report, health, names

from test_400_b4_agent_added import _alert, _est07, chk, reg  # noqa: E402
from test_400_fx1_selfimprove import run, switch_off, world  # noqa: E402,F401 - world is a fixture

HARNESS = Path(__file__).resolve().parents[1]


def _today() -> date:
    # The date health.agent_added_notes uses (the policy date of the harness's rollout.yml).
    return P.today_local(P.load_rollout(paths.setting("rollout.yml")).offset_hours)


def _registry(today: date) -> AA.AgentAdded:
    soon = today + timedelta(days=7)
    return reg(checks=[chk("PR-98", added=soon - timedelta(days=56), until=soon),
                       chk("PR-97", added=today - timedelta(days=1), until=today + timedelta(days=200),
                           owner="[Security owner]")])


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
                mode="block", passed=1, total=1, detail="hidden detail", notice=["agent-added check PR-98: in 7 days"])
    v = A.Verdict(workflow="repo-nightly", event="schedule", today="2027-02-10", exit_code=0, overall="PASS", rows=[row])
    md = report.markdown(v)
    assert "**Notices**" in md and "- HX-SELFIMPROVE: agent-added check PR-98: in 7 days" in md
    assert "hidden detail" not in md          # a PASS row's detail stays out of the table
    row.notice = []
    assert "**Notices**" not in report.markdown(v)


# ---------------------------------------------------------------- HX-SELFIMPROVE end to end


@pytest.mark.parametrize("on", [True, False])
def test_cmd_health_notes_reach_the_nightly_summary(world, monkeypatch, on):
    today = _today()
    monkeypatch.setattr(AA, "load_central", lambda *a, **k: _registry(today))
    if on:
        from harnesslib import agentsmd
        agentsmd.write(paths.home(), world.tmp)
        monkeypatch.setenv(names.VAR_SWITCH, "on")
    else:
        switch_off(world, hours_ago=72)
    rc, r, _ = run(world, nightly=True)
    assert rc == 0 and r.status == ("PASS" if on else "NOT_RUN"), r
    lines = result.notices(r)
    assert len(lines) == 2
    assert any("PR-98" in x and "in 7 days" in x for x in lines)
    assert any("PR-97" in x and "stretched" in x and "[Security owner]" in x for x in lines)
    v, md = _markdown(world.tmp / "results", world.tmp / "findings")
    row = next(x for x in v.rows if x.check_id == health.CHECK_ID)
    assert row.outcome == ("PASS" if on else "NOT_CONFIGURED")
    notices = md.split("**Notices**", 1)[1].split("\n\n", 2)[1]
    assert f"- {health.CHECK_ID}: agent-added check PR-98: in 7 days" in notices
    assert "backlog date stretched to" in notices and "Security owner" in notices


def test_cmd_health_without_agent_added_entries_writes_no_notice(world, monkeypatch):
    monkeypatch.setattr(AA, "load_central", lambda *a, **k: reg())
    switch_off(world, hours_ago=72)
    _rc, r, _ = run(world, nightly=True)
    assert "NOTICE" not in r.extra and result.notices(r) == []


# ---------------------------------------------------------------- EST-07 end to end


def test_est07_hold_and_warning_reach_the_summary_while_it_passes(tmp_path, monkeypatch):
    o = _est07([_alert(1), _alert(2)], datetime(2027, 2, 10, tzinfo=timezone.utc), AA.load_central())
    assert o.status == "PASS"
    assert any("in 7 days (2027-02-17) its 2 open" in n for n in o.notice)
    assert any(n.startswith("held until 2027-02-17") for n in o.notice)
    monkeypatch.delenv("GITHUB_RUN_ID", raising=False)
    result.finish(tmp_path / "results", "EST-07", **o.finish_kwargs())
    v, md = _markdown(tmp_path / "results", tmp_path / "findings")
    assert next(x for x in v.rows if x.check_id == "EST-07").outcome == "PASS"
    assert "- EST-07: agent-added code scanning job: in 7 days (2027-02-17) its 2 open" in md
    # After the date the alerts fail EST-07 as for any scan; no hold is announced any more.
    o = _est07([_alert(1)], datetime(2027, 2, 17, 1, tzinfo=timezone.utc), AA.load_central())
    assert o.status == "FAIL" and o.notice == []


# ---------------------------------------------------------------- the weekly backlog report issue


def test_backlog_report_lists_agent_added_dates(tmp_path, monkeypatch):
    today = date(2027, 1, 20)
    monkeypatch.setattr(AA, "load_central", lambda *a, **k: _registry(today))
    rep = backlog_report.build(today, settings_dir=tmp_path, central_dir=HARNESS / "config")
    lines = rep.sections["Agent-added checks: blocking soon or postponed"]
    assert any("PR-98" in x and "in 7 days" in x for x in lines)
    assert any("PR-97" in x and "stretched" in x for x in lines)
    assert "## Agent-added checks: blocking soon or postponed" in rep.markdown()


def test_backlog_report_names_an_unreadable_registry(tmp_path, monkeypatch):
    def broken(*a, **k):
        raise P.PolicyError("bad entry")
    monkeypatch.setattr(AA, "load_central", broken)
    rep = backlog_report.build(date(2027, 1, 20), settings_dir=tmp_path, central_dir=HARNESS / "config")
    assert "agent-added.yml: bad entry" in rep.problems


@pytest.mark.parametrize("central", ["1", "0"])
def test_an_agent_added_scan_is_a_notice_in_the_harness_repo_only(monkeypatch, tmp_path, central):
    """A code scanning job an agent added is a workflow of the harness repo (D13): a product repo's nightly
    and backlog report never announce it (its EST-07 does not hold or count those alerts)."""
    today = date(2027, 2, 10)
    monkeypatch.setenv("HARNESS_CENTRAL", central)
    scan = {"workflow": ".github/workflows/x.yml", "languages": ["ruby"], "added": "2026-12-23", "backlog_blocks_from": "2027-02-17"}
    monkeypatch.setattr(AA, "load_central", lambda *a, **k: reg(scans=[scan], checks=[chk("PR-98")]))
    notes = health.agent_added_notes(today)
    assert any("PR-98" in n for n in notes)
    assert any("x.yml" in n for n in notes) is (central == "1")
    lines = backlog_report.build(today, settings_dir=tmp_path, central_dir=HARNESS / "config").sections[
        "Agent-added checks: blocking soon or postponed"]
    assert any("x.yml" in n for n in lines) is (central == "1") and any("PR-98" in n for n in lines)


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
