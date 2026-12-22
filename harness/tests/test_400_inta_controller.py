"""4.0.0 integration (INT-A): C1 follow-ups. Public controller.stop_task (the runner's refused patch gets
the full handoff), no reopen cooldown after a snooze or a pending dismissal, the harness repo's gate.yml
counts as the gate, HX-SELFIMPROVE needs no Copilot token in an organization's repo, and the status row
carries stops_7d and last_run (the newest scheduled run, else when the switch was set)."""
from __future__ import annotations

import json
import sys
from datetime import timedelta
from pathlib import Path

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
sys.path.insert(0, str(HARNESS / "validate" / "plants" / "fakegh"))
import si_c1_world as W  # noqa: E402
from handlers import c1_actions  # noqa: E402

from harnesslib.selfimprove import controller, dedupe, ghfacts, health, model, names  # noqa: E402
from harnesslib.selfimprove.engines import runner  # noqa: E402


def test_stop_task_hands_the_task_to_a_person(monkeypatch):
    w = W.World()
    n = w.task_issue("dependency-fix")
    assert controller.decide(w.step(), n)["start"] == "yes"
    rows = controller.stop_task(w.fake, W.REPO, n, "protected_path", ["touches .github/workflows/x.yml"],
                                settings=W.settings(), env=w.env)
    assert names.LABEL_NEEDS_HUMAN in w.labels(n) and names.LABEL_WORKING not in w.labels(n)
    assert any("harness-si:c1 kind=stop" in c and "reason=protected_path" in c for c in w.comments(n))
    assert {r["stage"] for r in rows} >= {"stop", "handoff"}
    assert w.step().facts(n).task.stop_reason == "protected_path"


def test_the_runner_refusal_uses_the_controller_handoff(monkeypatch):
    w = W.World()
    n = w.task_issue("dependency-fix")
    controller.decide(w.step(), n)
    for k, v in w.env.items():
        monkeypatch.setenv(k, v)
    notes: list = []
    runner.stop_task(w.fake, W.REPO, n, "check_weakened", ["a test file deleted"], notes, W.settings())
    assert notes == [] and names.LABEL_NEEDS_HUMAN in w.labels(n)
    assert w.step().facts(n).task.stop_reason == "check_weakened"


def test_stop_task_refuses_an_issue_that_is_not_a_task():
    w = W.World()
    i = w.as_("dev").request("POST", f"/repos/{W.REPO}/issues", {"title": "a person's issue", "body": "x"})
    try:
        controller.stop_task(w.fake, W.REPO, int(i["number"]), "protected_path", [], settings=W.settings(), env=w.env)
    except ValueError as exc:
        assert "not a harness task" in str(exc)
    else:
        raise AssertionError("expected a refusal")


def _closed_not_planned(w, label=None):
    identity = f"test:cool:{w.r['next_number']}"
    n = w.task_issue("missing-test", identity=identity)
    if label:
        w.label(n, label)
    w.as_(W.HARNESS).request("PATCH", f"/repos/{W.REPO}/issues/{n}", {"state": "closed", "state_reason": "not_planned"})
    return model.fingerprint("missing-test", W.REPO, identity)


def test_no_reopen_cooldown_after_a_snooze_or_a_pending_dismissal():
    w = W.World()
    now = ghfacts.parse_time(w.fake.now()) + timedelta(hours=1)
    assert dedupe.in_cooldown(w.fake, W.REPO, _closed_not_planned(w), 30, now)
    assert not dedupe.in_cooldown(w.fake, W.REPO, _closed_not_planned(w, names.LABEL_SNOOZE), 30, now)
    assert not dedupe.in_cooldown(w.fake, W.REPO, _closed_not_planned(w, names.LABEL_WONTFIX), 30, now)


def test_the_harness_repo_gate_counts_as_the_gate():
    assert ghfacts.is_gate_run({"path": ".github/workflows/gate.yml"})
    assert ghfacts.is_gate_run({"path": ".github/workflows/pr-gate.yml@refs/heads/main"})
    assert not ghfacts.is_gate_run({"path": ".github/workflows/codeql.yml"})


def test_an_organization_repo_needs_no_copilot_token(tmp_path):
    s = W.settings(provider="copilot")
    assert names.SECRET_COPILOT_TOKEN in health.credentials(s, {})
    assert names.SECRET_COPILOT_TOKEN not in health.credentials(s, {}, org=True)
    ev = tmp_path / "event.json"
    ev.write_text(json.dumps({"repository": {"owner": {"type": "Organization"}}}))
    assert health.owner_type({"GITHUB_EVENT_PATH": str(ev)}) == "Organization"
    assert health.owner_type({health.OWNER_TYPE_ENV: "User", "GITHUB_EVENT_PATH": str(ev)}) == "User"
    w = W.World()
    w.r["owner"] = {"login": "acme", "type": "Organization"}
    assert health.owner_type({}, w.fake, W.REPO) == "Organization"


def test_health_does_not_ask_an_organization_for_the_copilot_token(tmp_path):
    ev = tmp_path / "event.json"
    ev.write_text(json.dumps({"repository": {"owner": {"type": "Organization"}}}))
    w = W.World()
    s = health.gather(dict(w.env, GITHUB_EVENT_PATH=str(ev)), W.settings(provider="copilot"), client=w.fake)
    assert s["organization"] is True and names.SECRET_COPILOT_TOKEN not in s["credentials"]


def test_status_row_counts_stops_this_week_and_the_last_scheduled_run():
    w = W.World()
    n = w.task_issue("dependency-fix")
    controller.decide(w.step(), n)
    controller.stop_task(w.fake, W.REPO, n, "limit_budget", [], settings=W.settings(), env=w.env)
    run = c1_actions.add_run(w.fake, W.REPO, "a" * 40, "main", "success", path=".github/workflows/self-improve.yml",
                             event="schedule")
    c1_actions.add_run(w.fake, W.REPO, "b" * 40, "main", "success", path=".github/workflows/self-improve.yml",
                       event="issues")                       # not the weekly run
    s = health.gather(w.env, W.settings(), client=w.fake)
    assert s["stops_7d"] == 1
    assert s["last_run"] == run["updated_at"]
    row = health.status_row(s, {})
    assert row["stops_7d"] == 1 and row["last_run"] == run["updated_at"]


def test_last_run_falls_back_to_when_the_switch_was_set():
    w = W.World()
    assert health.last_run(w.fake, W.REPO) == ""       # no run and the fake keeps no variable time
    w.r.setdefault("variable_times", {})[names.VAR_SWITCH] = "2026-12-01T00:00:00Z"
    assert health.last_run(w.fake, W.REPO) == "2026-12-01T00:00:00Z"


def test_status_text_is_public():
    assert callable(health.text) and not hasattr(health, "_text")
