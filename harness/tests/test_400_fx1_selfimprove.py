"""4.0.0 FX1: HX-SELFIMPROVE runs in the repo nightly, switched on or off. Off: any self-improvement
activity since it went off fails (activity_while_off, one finding each); nothing seen is NOT_RUN
self_improve_off (not configured, never a pass). Synthetic repo acme/app on the fake GitHub."""
from __future__ import annotations

import os
import sys
from datetime import date
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
import si_c1_world as W  # noqa: E402

from harnesslib import aggregate, result  # noqa: E402
from harnesslib import policy as P  # noqa: E402
from harnesslib.selfimprove import cli, controller, health, names  # noqa: E402

NIGHTLY = ROOT / ".github" / "workflows" / "repo-nightly.yml"


@pytest.fixture
def world(monkeypatch, tmp_path):
    w = W.World()
    w.fake.path = tmp_path / "state.json"
    (tmp_path / ".harness").mkdir()
    (tmp_path / ".harness" / "self-improve.yml").write_text(
        "enabled: true\nprovider: fake\ndata: {approved_by: lead, approved_on: '2026-12-01'}\n")
    monkeypatch.chdir(tmp_path)
    for k, v in {"HARNESS_SI_FAKEGH": str(w.fake.path), "GITHUB_REPOSITORY": W.REPO,
                 "HARNESS_RESULTS_DIR": str(tmp_path / "results"), "HARNESS_FINDINGS_DIR": str(tmp_path / "findings")}.items():
        monkeypatch.setenv(k, v)
    for k in ("GITHUB_ACTIONS", names.VAR_SWITCH, names.VAR_APP_ID, names.SECRET_APP_PRIVATE_KEY):
        monkeypatch.delenv(k, raising=False)
    w.tmp = tmp_path
    return w


def switch_off(w, hours_ago: float | None = None):
    """The switch variable is off; it was last changed `hours_ago` (None: no time known)."""
    w.switch("off")
    if hours_ago is not None:
        from harnesslib.selfimprove import ghfacts
        from datetime import timedelta
        at = ghfacts.parse_time(w.fake.now()) - timedelta(hours=hours_ago)
        w.r.setdefault("variable_times", {})[names.VAR_SWITCH] = ghfacts.iso(at)


def run(w, nightly=True):
    w.fake.save()
    rc = health.cmd_health(SimpleNamespace(nightly=nightly))
    r = result.read(result.path_for(w.tmp / "results", health.CHECK_ID))
    return rc, r, result.read_findings(w.tmp / "findings", health.CHECK_ID)


def later(w, hours: float):
    w.fake.tick(int(hours * 3600))


# ------------------------------------------------------------------ off: activity is a finding


def test_off_and_quiet_is_not_configured_never_a_pass(world):
    switch_off(world, hours_ago=72)
    rc, r, found = run(world)
    assert rc == 0 and r.status == "NOT_RUN" and r.reason == health.OFF_REASON and r.not_configured
    assert "self-improvement is off" in r.detail and not found
    # The aggregate shows it as not running (optional check), never as a pass and never as a block.
    reg = P.load_registry(HARNESS / "config" / "checks.yml")
    c = reg.find(health.CHECK_ID)
    outcome, reason = aggregate._classify(r, c, None, date(2026, 12, 22), {})   # a NOT_RUN never reads the gate
    assert (outcome, reason) == ("NOT_CONFIGURED", health.OFF_REASON)


def test_off_with_an_agent_pull_request_opened_fails(world):
    n = world.task_issue()
    later(world, 30)
    switch_off(world, hours_ago=1)
    later(world, 0.5)
    pr = world.agent_pr(n)
    rc, r, found = run(world)
    assert rc == 1 and r.status == "FAIL" and r.reason == "activity_while_off"
    assert f"agent pull request #{pr} opened" in r.detail
    assert [f["rule"] for f in found] == ["HX-SELFIMPROVE:activity_while_off"]


def test_off_with_a_commit_pushed_to_an_old_agent_pull_request_fails(world):
    n = world.task_issue()
    pr = world.agent_pr(n)
    later(world, 48)
    switch_off(world, hours_ago=30)
    world.r["pulls"][str(pr)]["commits"] = [{"sha": "a" * 40, "commit": {"committer": {"date": world.fake.now()}}}]
    rc, r, _ = run(world)
    assert rc == 1 and r.reason == "activity_while_off" and "commit pushed" in r.detail


def test_off_with_an_si_label_by_a_harness_identity_fails(world, monkeypatch):
    n = world.task_issue()
    later(world, 30)
    switch_off(world, hours_ago=2)
    monkeypatch.setenv("HARNESS_SI_WRITER_LOGINS", "harness-app[bot]")
    world.label(n, names.LABEL_WORKING, by="harness-app[bot]")
    rc, r, _ = run(world)
    assert rc == 1 and r.reason == "activity_while_off" and f"label {names.LABEL_WORKING} added by harness-app[bot]" in r.detail


def test_off_with_a_task_issue_opened_by_the_harness_fails(world):
    switch_off(world, hours_ago=5)
    n = world.task_issue("repo-config")
    rc, r, _ = run(world)
    assert rc == 1 and f"task issue #{n} opened" in r.detail


def test_off_with_task_work_recorded_fails(world):
    n = world.task_issue()
    later(world, 30)
    controller.decide(world.step(), n)          # a start while on ...
    switch_off(world, hours_ago=48)             # ... but the variable says off since before it
    rc, r, _ = run(world)
    assert rc == 1 and r.reason == "activity_while_off" and "recorded" in r.detail


def test_work_before_the_switch_went_off_is_not_activity_while_off(world):
    n = world.task_issue()
    controller.decide(world.step(), n)
    world.label(n, names.LABEL_WORKING, by=W.HARNESS)
    world.agent_pr(n)
    later(world, 1)
    switch_off(world, hours_ago=0.5)            # switched off after the work, inside the 24-hour window
    rc, r, _ = run(world)
    assert rc == 0 and r.status == "NOT_RUN" and r.reason == health.OFF_REASON


def test_a_persons_labels_and_finding_issues_are_not_harness_activity(world):
    n = world.task_issue()
    later(world, 30)
    switch_off(world, hours_ago=3)
    world.label(n, names.LABEL_SNOOZE, by="lead")            # a person snoozes a suggestion
    i = world.as_(W.HARNESS).request("POST", f"/repos/{W.REPO}/issues", {"title": "A finding", "body": "x"})
    world.label(int(i["number"]), names.LABEL_FINDING, by=W.HARNESS)   # finding issues have their own switch
    rc, r, _ = run(world)
    assert rc == 0 and r.reason == health.OFF_REASON


def test_off_still_fails_on_a_merge_by_a_harness_identity(world):
    n = world.task_issue()
    pr = world.agent_pr(n)
    world.r["pulls"][str(pr)].update(merged=True, merged_by={"login": "harness-app[bot]", "type": "Bot"})
    world.r["issues"][str(pr)]["state"] = "closed"
    later(world, 72)
    switch_off(world, hours_ago=48)
    rc, r, found = run(world)
    assert rc == 1 and r.reason == "merge_by_harness" and found


# ------------------------------------------------------------------ on, in the nightly


def test_on_in_the_nightly_needs_no_self_improvement_credentials(world):
    from harnesslib import agentsmd, paths
    agentsmd.write(paths.home(), world.tmp)
    os.environ[names.VAR_SWITCH] = "on"
    try:
        rc, r, _ = run(world, nightly=True)
        assert rc == 0 and r.status == "PASS"
        rc, r, _ = run(world, nightly=False)        # the self-improvement run checks them
        assert rc == 1 and r.reason == "credentials_missing"
    finally:
        os.environ.pop(names.VAR_SWITCH, None)


def test_the_nightly_flag_is_on_the_health_command():
    import argparse
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd")
    cli.register_self_improve(sub)
    assert ap.parse_args(["self-improve", "health", "--nightly"]).nightly is True
    assert ap.parse_args(["self-improve", "health"]).nightly is False


# ------------------------------------------------------------------ the registry and the nightly


def test_registered_in_the_nightly_optional_with_how_to_turn_it_on():
    reg = P.load_registry(HARNESS / "config" / "checks.yml")
    assert reg.workflow_of(health.CHECK_ID) == "repo-nightly"
    c = reg.find(health.CHECK_ID)
    assert c.optional and c.turn_on and health.CHECK_ID in P.LOCKED
    assert health.OFF_REASON in result.NOT_CONFIGURED_REASONS
    hints = yaml.safe_load((HARNESS / "config" / "fix-hints.yml").read_text())["reasons"]
    for reason in ("activity_while_off", "merge_by_harness", health.OFF_REASON):
        assert f"{health.CHECK_ID}:{reason}" in hints


def test_the_nightly_runs_it_every_night_with_issues_read():
    wf = yaml.safe_load(NIGHTLY.read_text())
    est = wf["jobs"]["estate"]
    assert est["permissions"]["issues"] == "read"
    steps = [s for s in est["steps"] if "self-improve health" in str(s.get("run", ""))]
    assert len(steps) == 1
    s = steps[0]
    assert s["run"].strip() == "python -m harnesslib self-improve health --nightly"
    assert s["if"] == "always()" and "continue-on-error" not in s
    assert s["env"]["GH_API_TOKEN"] == "${{ github.token }}"
    names_ = [x.get("name", "") for x in est["steps"]]
    assert names_.index(s["name"]) < names_.index("Aggregate")


# ------------------------------------------------------------------ a repo that never set anything up


def test_a_repo_with_no_settings_and_no_switch_is_off_not_an_error(monkeypatch, tmp_path):
    w = W.World()
    del w.r["variables"][names.VAR_SWITCH]          # never set: GitHub answers 404
    w.fake.path = tmp_path / "state.json"
    monkeypatch.chdir(tmp_path)                       # no .harness/ at all: no settings, no ignores file
    for k, v in {"HARNESS_SI_FAKEGH": str(w.fake.path), "GITHUB_REPOSITORY": W.REPO,
                 "HARNESS_RESULTS_DIR": str(tmp_path / "results"), "HARNESS_FINDINGS_DIR": str(tmp_path / "findings")}.items():
        monkeypatch.setenv(k, v)
    for k in ("GITHUB_ACTIONS", names.VAR_SWITCH, "HARNESS_SETTINGS_DIR"):
        monkeypatch.delenv(k, raising=False)
    w.tmp = tmp_path
    rc, r, found = run(w)
    assert rc == 0 and r.status == "NOT_RUN" and r.reason == health.OFF_REASON and not found


# ------------------------------------------------------------------ a team's own agent work is not the harness's


def _team_copilot_pr(w, body: str) -> int:
    pr = w.as_("Copilot").request("POST", f"/repos/{W.REPO}/pulls", {
        "title": "Add a feature", "head": "copilot/add-a-feature", "base": "main", "draft": True, "body": body})
    return int(pr["number"])


def test_a_teams_own_copilot_pull_request_is_not_activity_while_off(world):
    switch_off(world, hours_ago=5)
    world.r["variables"][names.VAR_AGENT_LOGINS] = "Copilot"
    i = world.as_("lead").request("POST", f"/repos/{W.REPO}/issues", {"title": "A feature", "body": "please"})
    _team_copilot_pr(world, f"Fixes #{i['number']}")
    rc, r, _ = run(world)
    assert rc == 0 and r.reason == health.OFF_REASON


def test_a_copilot_pull_request_for_a_harness_task_is_activity_while_off(world):
    n = world.task_issue()
    later(world, 30)
    switch_off(world, hours_ago=5)
    pr = _team_copilot_pr(world, f"Working on #{n}")    # a session assigned before the switch went off
    rc, r, _ = run(world)
    assert rc == 1 and r.reason == "activity_while_off" and f"agent pull request #{pr} opened" in r.detail


def test_a_teams_copilot_pull_request_merged_by_a_bot_is_not_a_merge_by_the_harness(world):
    i = world.as_("lead").request("POST", f"/repos/{W.REPO}/issues", {"title": "A feature", "body": "please"})
    pr = _team_copilot_pr(world, f"Fixes #{i['number']}")
    world.r["pulls"][str(pr)].update(merged=True, merged_by={"login": "merge-queue[bot]", "type": "Bot"})
    world.r["issues"][str(pr)]["state"] = "closed"
    later(world, 72)
    switch_off(world, hours_ago=48)
    rc, r, _ = run(world)
    assert rc == 0 and r.reason == health.OFF_REASON


def test_an_unreadable_switch_variable_watches_the_full_window():
    from datetime import datetime, timedelta, timezone
    from harnesslib.selfimprove import gh as ghmod

    class Refuses:
        def request(self, *a, **k):
            raise ghmod.GitHubError(403, "Resource not accessible by integration", "/x")
    now = datetime(2026, 12, 22, 1, 0, tzinfo=timezone.utc)
    assert health.watch_since(Refuses(), W.REPO, now) == now - timedelta(hours=health.ACTIVITY_WINDOW_HOURS + 2)
