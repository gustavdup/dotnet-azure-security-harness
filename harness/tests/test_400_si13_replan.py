"""SI-13 (4.0.0-beta.5): a go-ahead on a stale plan re-plans first.

The live case: a plan written under one harness release (a new scan workflow, no registry entry) was
started after the upgrade; the new release's rules refuse a scan added without its agent-added.yml
entry, the code role rightly changed nothing (stop no_change), and a go-ahead had no way to get a new
plan. Here the same situation on a synthetic repo and a synthetic language: the go-ahead re-plans,
the old plan is kept under the earlier plans, the detector's newer scope (with the registry) is
applied, the go-ahead is taken off, the plan role sees the scope and the registry rules, and after a
fresh go-ahead the code role gets the new plan and not the old one.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "validate" / "plants"))
import si_c1_world as W  # noqa: E402

from harnesslib import agentadded  # noqa: E402
from harnesslib.selfimprove import (config, controller, ghfacts, issues, names, replan,  # noqa: E402
                                    roles)
from harnesslib.selfimprove.engines import runner  # noqa: E402
from harnesslib.selfimprove.model import Category, Signal, SignalKind, StopReason  # noqa: E402
from harnesslib.selfimprove.providers.fake import FakeProvider  # noqa: E402

ROOT = HERE.parent.parent
WORKFLOW = ".github/workflows/scan-more.yml"
OLD_PATHS = [WORKFLOW, "harness/CHANGELOG.md"]
NEW_PATHS = [WORKFLOW, agentadded.FILE_REL, "harness/CHANGELOG.md"]
OLD_PLAN = "1. Add the lang-x scan job to the scan workflow. (the old plan)"
NEW_PLAN = "1. Add the lang-x scan job and its registry entry. (the new plan)"


@pytest.fixture(autouse=True)
def _central(monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "1")       # harness-fix tasks start in the harness repo only


def _signal(paths) -> Signal:
    return Signal(kind=SignalKind.COVERAGE.value, category=Category.HARNESS_FIX.value, repo=W.REPO,
                  identity="coverage:files:tool:lang-x:code-scanning", title="Coverage: lang-x files have no code scan",
                  summary="lang-x files that only the secrets scan reads.", allowed_paths=list(paths)).validate()


def _settings(**over):
    return W.settings(start="never", **over)


def _event_go_ahead(n: int, by: str = "lead") -> dict:
    return {"action": "labeled", "label": {"name": names.LABEL_GO_AHEAD}, "sender": {"login": by, "type": "User"},
            "issue": {"number": n}}


def _event_command(n: int, by: str = "lead", body: str = "/replan", at: str = "2999-01-01T00:00:00Z") -> dict:
    """A /replan comment's payload; `at` is the comment's creation time (one use per comment)."""
    return {"action": "created", "comment": {"body": body, "user": {"login": by, "type": "User"}, "created_at": at},
            "issue": {"number": n}}


def _plan_section(w, n: int) -> str:
    return issues.split_sections(w.r["issues"][str(n)]["body"])[1][issues.PLAN_SECTION]


def _records(w, n, kind):
    return [r for r in ghfacts.records(w.fake, W.REPO, n, w.step().writers) if r.kind == kind]


def _relabel(w, n, by="lead"):
    if names.LABEL_GO_AHEAD in w.labels(n):
        w.as_(by).request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_GO_AHEAD}")
        w.fake.tick(60)
    w.label(n, names.LABEL_GO_AHEAD, by=by)
    w.fake.tick(60)


def _old_task(monkeypatch, w):
    """The issue opened and planned under the earlier release, started by a go-ahead, stopped no_change."""
    s = _settings()
    step = w.step(s)
    monkeypatch.setattr(replan, "harness_version", lambda: "9.0.0-beta.3")
    n = issues.open_or_update(step.gh, W.REPO, _signal(OLD_PATHS), s)
    issues.publish(step.gh, W.REPO, n, _signal(OLD_PATHS), s, {"plan": (OLD_PLAN, None)})
    w.fake.tick(60)
    w.label(n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    assert controller.decide(w.step(s), n)["start"] == "yes"
    w.fake.tick(60)
    controller.stop_task(w.fake, W.REPO, n, StopReason.NO_CHANGE.value, ["the AI changed no file"], settings=s, env=w.env)
    w.fake.tick(60)
    monkeypatch.setattr(replan, "harness_version", lambda: "9.0.0-beta.4")    # the upgrade
    return n, s


def _plan_role(w, s, out_task: dict, n: int):
    issue = w.r["issues"][str(n)]
    task = {**out_task, "repo": W.REPO, "issue": {"title": issue["title"], "body": issue["body"]}}
    fake = FakeProvider(script={"plan": NEW_PLAN})
    out, meta = roles.run_detailed("plan", s, task, provider=fake)
    return out, fake, task


def test_the_live_case_re_plans_and_the_code_role_gets_the_new_plan(monkeypatch):
    w = W.World()
    n, s = _old_task(monkeypatch, w)
    assert names.LABEL_NEEDS_HUMAN in w.labels(n)
    # The weekly scan sees the gap again with the newer scope (the registry is in it now): the task has
    # started, so its scope stays, but the detector's scope is kept for a re-plan.
    issues.open_or_update(w.step(s).gh, W.REPO, _signal(NEW_PATHS), s)
    assert len(_records(w, n, "scope")) == 1
    assert agentadded.FILE_REL not in issues.split_sections(w.r["issues"][str(n)]["body"])[1][issues.SECTIONS[5]]
    issues.open_or_update(w.step(s).gh, W.REPO, _signal(NEW_PATHS), s)
    assert len(_records(w, n, "scope")) == 1                        # once per scope
    w.fake.tick(60)

    # A person gives the go-ahead again after the stop: the plan is stale, so it is made again first.
    _relabel(w, n)
    step = w.step(s)
    out = replan.run(step, n, _event_go_ahead(n))
    assert out["replanned"] and out["reason"] == "harness_version"
    assert out["tasks"][0]["roles"] == ["plan"] and out["tasks"][0]["replan"] is True
    body = w.r["issues"][str(n)]["body"]
    section = _plan_section(w, n)
    current, olds = replan.split_history(section)
    assert current.startswith(issues.PLAN_MISSING) and not issues.has_plan(body)
    assert len(olds) == 1 and "(the old plan)" in olds[0] and "9.0.0-beta.3" in olds[0]
    assert "<details>" in section
    assert f"`{agentadded.FILE_REL}`" in issues.split_sections(body)[1][issues.SECTIONS[5]]
    assert names.LABEL_GO_AHEAD not in w.labels(n) and names.LABEL_NEEDS_HUMAN not in w.labels(n)
    rp = _records(w, n, "replan")
    assert len(rp) == 1 and rp[0].fields["reason"] == "harness_version" and rp[0].fields["by"] == "go-ahead:lead"
    assert step.rows and step.rows[-1]["stage"] == "plan" and step.rows[-1]["reason"] == "replan"
    assert ghfacts.facts(w.fake, W.REPO, n, s, writers=step.writers).task.stop_reason == ""   # the stop is cleared

    # The plan role gets the scope the guard holds the change to, and the registry rules.
    res, fake, task = _plan_role(w, s, out["tasks"][0], n)
    prompt = fake.prompts[-1]
    assert agentadded.FILE_REL in roles.facts(None, task)["allowed_paths"]
    assert "the agent-added registry is inside the allowed paths" in prompt and f"{agentadded.BACKLOG_DAYS} days later" in prompt
    rec = roles._record("plan", task, {}, res)                      # noqa: SLF001
    assert rec["made_for"]["harness_version"] == "9.0.0-beta.4"
    issues.publish_plan(w.step(s).gh, W.REPO, n, s, {"plan": (res.text, None)}, records={"plan": rec})
    current, olds = replan.split_history(_plan_section(w, n))
    assert "(the new plan)" in current and "(the old plan)" not in current and len(olds) == 1
    plan_recs = _records(w, n, "plan")
    assert plan_recs[-1].fields["version"] == "9.0.0-beta.4"
    assert plan_recs[-1].fields["hash"] == replan.plan_hash(_plan_section(w, n))

    # si-decide in the same run: the go-ahead was for the old plan, so the start policy decides (never: wait).
    out = controller.decide(w.step(s), n)
    assert out["start"] == "no" and out["wait_reason"] == "start_policy_never"

    # A person reads the new plan and gives the go-ahead: it is current, so no re-plan, and work starts.
    w.label(n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    again = replan.run(w.step(s), n, _event_go_ahead(n))
    assert not again["replanned"] and again["why"] == "the plan is current"
    out = controller.decide(w.step(s), n)
    assert out["start"] == "yes"

    # The code role reads the issue without the earlier plans: the new plan only.
    data = runner.code_data({"issue": dict(w.r["issues"][str(n)])})
    assert "(the new plan)" in data["issue"]["body"] and "(the old plan)" not in data["issue"]["body"]
    assert "(the old plan)" in w.r["issues"][str(n)]["body"]            # still on the issue, for people


def test_an_old_go_ahead_never_starts_code_on_the_new_plan(monkeypatch):
    w = W.World()
    n, s = _old_task(monkeypatch, w)
    _relabel(w, n)
    assert replan.run(w.step(s), n, _event_go_ahead(n))["replanned"]
    # Should taking the label off have failed, the go-ahead is still older than the re-plan.
    w.label(n, names.LABEL_GO_AHEAD)
    ev = [e for e in w.r["timeline"][str(n)] if e.get("event") == "labeled"][-1]
    ev["created_at"] = _records(w, n, "replan")[-1].at.strftime("%Y-%m-%dT%H:%M:%SZ")
    issues.publish_plan(w.step(s).gh, W.REPO, n, s, {"plan": (NEW_PLAN, None)})
    out = controller.decide(w.step(s), n)
    assert out["start"] == "no" and "earlier plan" in out["why"]


def test_a_current_plan_and_a_provider_error_stop_retry_as_before(monkeypatch):
    w = W.World()
    s = _settings()
    step = w.step(s)
    n = issues.open_or_update(step.gh, W.REPO, _signal(OLD_PATHS), s)
    issues.publish(step.gh, W.REPO, n, _signal(OLD_PATHS), s, {"plan": (OLD_PLAN, None)})
    w.label(n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    assert controller.decide(w.step(s), n)["start"] == "yes"
    controller.stop_task(w.fake, W.REPO, n, StopReason.PROVIDER_ERROR.value, settings=s, env=w.env)
    w.fake.tick(60)
    _relabel(w, n)
    out = replan.run(w.step(s), n, _event_go_ahead(n))
    assert not out["replanned"] and out["why"] == "the plan is current"
    assert controller.decide(w.step(s), n)["started_by"] == "retry:lead"


def test_a_plan_older_than_the_setting_is_made_again(monkeypatch):
    w = W.World()
    s = _settings()
    step = w.step(s)
    n = issues.open_or_update(step.gh, W.REPO, _signal(OLD_PATHS), s)
    issues.publish(step.gh, W.REPO, n, _signal(OLD_PATHS), s, {"plan": (OLD_PLAN, None)})
    w.fake.tick(13 * 86400)
    w.label(n, names.LABEL_GO_AHEAD)
    assert not replan.run(w.step(s), n, _event_go_ahead(n))["replanned"]
    w.fake.tick(2 * 86400)
    out = replan.run(w.step(s), n, _event_go_ahead(n))
    assert out["replanned"] and out["reason"] == "plan_age"
    # The setting moves the line.
    n2 = issues.open_or_update(step.gh, W.REPO, dataclass_signal("other"), s)
    issues.publish(step.gh, W.REPO, n2, dataclass_signal("other"), s, {"plan": (OLD_PLAN, None)})
    w.fake.tick(3 * 86400)
    w.label(n2, names.LABEL_GO_AHEAD)
    short = _settings(limits={"plan_max_age_days": 2})
    assert replan.run(w.step(short), n2, _event_go_ahead(n2))["reason"] == "plan_age"


def dataclass_signal(tag: str) -> Signal:
    import dataclasses
    return dataclasses.replace(_signal(OLD_PATHS), identity=f"coverage:files:tool:lang-{tag}:code-scanning")


def test_a_plan_a_person_wrote_or_edited_is_replaced_only_by_the_command(monkeypatch):
    w = W.World()
    n, s = _old_task(monkeypatch, w)
    body = w.r["issues"][str(n)]["body"]
    edited = body.replace("(the old plan)", "(the old plan, step 2 added by a person)")
    w.as_("lead").request("PATCH", f"/repos/{W.REPO}/issues/{n}", {"body": edited})
    w.fake.tick(60)
    _relabel(w, n)
    out = replan.run(w.step(s), n, _event_go_ahead(n))
    assert not out["replanned"] and "a person wrote or edited the plan" in out["why"]
    out = replan.run(w.step(s), n, _event_command(n))
    assert out["replanned"] and out["reason"] == "forced"
    assert "step 2 added by a person" in replan.split_history(_plan_section(w, n))[1][0]


@pytest.mark.parametrize("who,why", [("reader", "not a repo admin"), ("dev", "not a repo admin"),
                                     ("helper[bot]", "is a bot")])
def test_the_command_needs_the_go_ahead_rules(monkeypatch, who, why):
    w = W.World()
    n, s = _old_task(monkeypatch, w)
    step = w.step(s)
    out = replan.run(step, n, _event_command(n, by=who))
    assert not out["replanned"] and why in out["why"]
    assert any(c.startswith("`/replan` was not applied") for c in w.comments(n))
    assert step.rows[-1]["stage"] == "misuse"
    # With go_ahead_by set, a listed writer may ask.
    listed = _settings(go_ahead_by=("dev",))
    assert replan.run(w.step(listed), n, _event_command(n, by="dev"))["replanned"]


def test_no_re_plan_while_work_runs_or_without_budget(monkeypatch):
    w = W.World()
    n, s = _old_task(monkeypatch, w)
    # The label alone (a harness working label with no start record would be a deleted record, R2).
    w.as_("lead").request("POST", f"/repos/{W.REPO}/issues/{n}/labels", {"labels": [names.LABEL_WORKING]})
    out = replan.run(w.step(s), n, _event_command(n))
    assert not out["replanned"] and "in progress" in out["why"]
    w.as_("lead").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_WORKING}")
    w.record_spend(n, 50.0)
    _relabel(w, n)
    out = replan.run(w.step(s), n, _event_go_ahead(n))
    assert not out["replanned"] and "budget" in out["why"]
    assert names.LABEL_GO_AHEAD not in w.labels(n)                    # no code on the stale plan
    assert any("AI budget for the text roles" in c for c in w.comments(n))


def test_other_events_do_nothing():
    w = W.World()
    n = w.task_issue()
    for ev in ({"action": "labeled", "label": {"name": "bug"}, "sender": {"login": "lead"}},
               _event_command(n, body="please /replan"), {}):
        assert not replan.run(w.step(), n, ev)["replanned"]


def test_history_keeps_the_newest_plans_and_never_a_heading_or_marker():
    sec = issues.PLAN_MISSING + ": x"
    for i in range(5):
        sec = replan.with_new_plan(sec, f"{replan.PROPOSAL_HEAD}\n\nplan {i}\n## Heading {i}\n<!-- harness-si:scope -->")
        sec = replan.archived(sec, f"**Plan {i}**")
    current, olds = replan.split_history(sec)
    assert len(olds) == replan.MAX_OLD and "plan 4" in olds[0] and "plan 1" not in sec
    assert "## " not in sec.split(replan.HISTORY_MARK)[1] and "harness-si:scope" not in sec
    body = issues.assemble("head", {s: ("x" if s != issues.PLAN_SECTION else sec) for s in issues.SECTIONS}, "tail")
    assert issues.splits(body) and replan.HISTORY_MARK not in replan.without_history(body)


def test_a_scan_that_moves_a_not_started_scope_keeps_the_old_plan():
    w = W.World()
    s = _settings()
    step = w.step(s)
    n = issues.open_or_update(step.gh, W.REPO, _signal(OLD_PATHS), s)
    issues.publish(step.gh, W.REPO, n, _signal(OLD_PATHS), s, {"plan": (OLD_PLAN, None)})
    issues.open_or_update(step.gh, W.REPO, _signal(NEW_PATHS), s)
    current, olds = replan.split_history(_plan_section(w, n))
    assert current.startswith(issues.PLAN_MISSING) and "(the old plan)" in olds[0]
    # The scan's publish of the new plan keeps them.
    issues.publish(step.gh, W.REPO, n, _signal(NEW_PATHS), s, {"plan": (NEW_PLAN, None)})
    current, olds = replan.split_history(_plan_section(w, n))
    assert "(the new plan)" in current and "(the old plan)" in olds[0]


def test_beta_rules_in_a_product_repo_and_outside_the_paths(monkeypatch):
    # 4.0.0-beta.7: the beta folder replaced the agent-added registry in the prompts
    assert "The beta folder is NOT inside the allowed paths" in roles.beta_rules(OLD_PATHS)
    assert "registry is NOT inside" in roles.beta_rules(OLD_PATHS)
    assert "registry is inside the allowed paths, so plan" in roles.beta_rules(NEW_PATHS)
    assert "The beta folder is inside the allowed paths, so plan" in roles.beta_rules(["harness/beta/**"])
    assert "The beta folder is inside the allowed paths, so plan" in roles.beta_rules(["harness/**"])
    assert "The beta folder is inside the allowed paths" in roles.beta_rules([], "new-gate")
    assert "The beta folder is NOT inside" in roles.beta_rules([], "harness-fix")
    monkeypatch.setenv("HARNESS_CENTRAL", "0")
    assert roles.beta_rules(["harness/beta/**"]).startswith("not used in this repository")


def test_the_setting_is_validated():
    with pytest.raises(config.PolicyError):
        config.validate({"limits": {"plan_max_age_days": 0}}, "x", central=False)
    config.validate({"limits": {"plan_max_age_days": 30}}, "x", central=False)
    assert config.load().limits["plan_max_age_days"] == replan.DEFAULT_MAX_AGE_DAYS
    tpl = yaml.safe_load((ROOT / "harness" / "templates" / "settings" / "self-improve.yml").read_text())
    assert tpl["limits"]["plan_max_age_days"] == replan.DEFAULT_MAX_AGE_DAYS


# ---------------------------------------------------------------- the workflow and the route


def _route(env, tmp_path):
    out = tmp_path / "out"
    out.write_text("")
    r = subprocess.run(["bash", str(ROOT / "harness" / "bin" / "si-route.sh")], env={"GITHUB_OUTPUT": str(out), **env},
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return dict(ln.split("=", 1) for ln in out.read_text().splitlines() if "=" in ln)


def test_the_command_routes_and_shares_the_issue_group(tmp_path):
    kv = _route({"EVENT": "issue_comment", "COMMENT": "/replan the rules changed", "ISSUE": "9"}, tmp_path)
    assert (kv["route"], kv["issues"], kv["issue"]) == ("replan", "[9]", "9")
    assert _route({"EVENT": "issue_comment", "COMMENT": "/replanned", "ISSUE": "9"}, tmp_path)["route"] == "none"
    assert _route({"EVENT": "issue_comment", "COMMENT": "/replan", "ISSUE": "9", "ISSUE_IS_PR": "true"},
                  tmp_path)["route"] == "none"
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "self-improve.yml").read_text())
    assert "startsWith(github.event.comment.body, '/replan')" in wf["concurrency"]["group"]


def test_the_re_plan_step_runs_before_the_roles_and_the_roles_follow_the_task_file():
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "self-improve.yml").read_text())
    jobs = wf["jobs"]
    tri = jobs["si-triage"]
    assert '["resume","replan"]' in tri["if"] and "environment" not in tri
    step = next(st for st in tri["steps"] if st.get("id") == "replan")
    assert "self-improve replan --issue" in step["run"] and '["resume","replan"]' in step["if"]
    assert "steps.replan.outputs.issues" in tri["outputs"]["issues"]
    roles_run = next(st["run"] for st in jobs["si-roles"]["steps"] if st.get("id") == "roles")
    assert ".roles //" in roles_run
    assert "needs.si-triage.result != 'failure'" in jobs["si-decide"]["if"]
    assert '["resume","replan"]' in jobs["si-decide"]["if"]


def test_the_command_writes_the_tasks_file_and_the_output(monkeypatch, tmp_path):
    w = W.World()
    n, s = _old_task(monkeypatch, w)
    _relabel(w, n)
    gh_out = tmp_path / "gh_out"
    w.env["GITHUB_OUTPUT"] = str(gh_out)
    real = w.step(s)
    monkeypatch.setattr(controller.Step, "from_env", classmethod(lambda cls, *a, **k: real))
    ev = tmp_path / "event.json"
    ev.write_text(json.dumps(_event_go_ahead(n)))
    args = type("A", (), {"issue": n, "out": str(tmp_path / "tasks.json"), "event": str(ev), "rows": ""})()
    assert replan.cmd_replan(args) == 0
    data = json.loads((tmp_path / "tasks.json").read_text())
    assert data["tasks"][0]["issue_number"] == n and data["tasks"][0]["replan"] is True
    assert f"issues=[{n}]" in gh_out.read_text()
    # A task file with replan: publish takes the plan-only path (no signal needed).
    role_out = tmp_path / "plan.json"
    role_out.write_text(json.dumps({"version": 1, "role": "plan", "ok": True, "refused": "", "error": "", "text": NEW_PLAN,
                                    "json": None, "usage": {"usd": 0.01, "estimated": False}, "made_for": {
                                        "harness_version": "9.0.0-beta.4", "base": "c" * 40}}))
    task_file = tmp_path / "task.json"
    task_file.write_text(json.dumps({**data["tasks"][0], "repo": W.REPO}))
    monkeypatch.setattr(issues, "writer", lambda settings, repo, env=None, finding_issues=False: real.gh)
    monkeypatch.setattr(issues, "_settings", lambda: s)
    pa = type("A", (), {"task": str(task_file), "role_output": [f"plan={role_out}"]})()
    assert issues.cmd_publish(pa) == 0
    assert "(the new plan)" in replan.split_history(_plan_section(w, n))[0]
    assert _records(w, n, "plan")[-1].fields["base"] == "c" * 40


def test_a_plan_the_ai_could_not_follow_is_made_again_on_the_same_release(monkeypatch):
    w = W.World()
    s = _settings()
    step = w.step(s)
    n = issues.open_or_update(step.gh, W.REPO, _signal(NEW_PATHS), s)
    issues.publish(step.gh, W.REPO, n, _signal(NEW_PATHS), s, {"plan": (OLD_PLAN, None)})
    w.label(n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    assert controller.decide(w.step(s), n)["start"] == "yes"
    controller.stop_task(w.fake, W.REPO, n, StopReason.NO_CHANGE.value, settings=s, env=w.env)
    w.fake.tick(60)
    w.label(n, "unrelated")
    # The go-ahead still on from before the stop: nothing (decide says to give it again).
    assert not replan.run(w.step(s), n, _event_go_ahead(n))["replanned"]
    _relabel(w, n)
    out = replan.run(w.step(s), n, _event_go_ahead(n))
    assert out["replanned"] and out["reason"] == "plan_stop"
    assert "makes a new plan first" in controller.STOP_WORDS[StopReason.NO_CHANGE.value]


def _drop_plan_records(w, n):
    """The shape of a task planned before plans had records: a usage record of the plan role only."""
    for cid, c in list(w.r["comments"].items()):
        if c["issue_number"] == n and c["body"].startswith("<!-- harness-si:c1 kind=plan "):
            del w.r["comments"][cid]


def test_a_task_planned_before_records_re_plans_on_the_go_ahead(monkeypatch):
    from harnesslib.selfimprove import model
    w = W.World()
    s = _settings()
    step = w.step(s)
    n = issues.open_or_update(step.gh, W.REPO, _signal(OLD_PATHS), s)
    issues.publish(step.gh, W.REPO, n, _signal(OLD_PATHS), s, {"plan": (OLD_PLAN, None)})
    _drop_plan_records(w, n)
    ghfacts.record_usage(w.as_(W.HARNESS), W.REPO, n, model.Usage(usd=0.0, tokens_in=10, estimated=False), "plan")
    w.fake.tick(60)
    w.label(n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    assert controller.decide(w.step(s), n)["start"] == "yes"       # no record alone never blocks decide
    controller.stop_task(w.fake, W.REPO, n, StopReason.NO_CHANGE.value, settings=s, env=w.env)
    w.fake.tick(60)
    _relabel(w, n)
    out = replan.run(w.step(s), n, _event_go_ahead(n))
    assert out["replanned"] and out["reason"] == "harness_version"
    assert "earlier release" in replan.split_history(_plan_section(w, n))[1][0]
    # No scan has run since the upgrade: the scope is the one the issue had, and the plan role is told
    # that the registry is outside it (a scan before the go-ahead brings the newer scope).
    res, fake, _task = _plan_role(w, s, out["tasks"][0], n)
    assert "the agent-added registry is NOT inside the allowed paths" in fake.prompts[-1]


def test_decide_never_starts_a_stale_plan_when_the_re_plan_step_did_not_run(monkeypatch):
    w = W.World()
    s = _settings()
    step = w.step(s)
    n = issues.open_or_update(step.gh, W.REPO, _signal(NEW_PATHS), s)
    issues.publish(step.gh, W.REPO, n, _signal(NEW_PATHS), s, {"plan": (OLD_PLAN, None)})
    w.label(n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    assert controller.decide(w.step(s), n)["start"] == "yes"
    controller.stop_task(w.fake, W.REPO, n, StopReason.NO_CHANGE.value, settings=s, env=w.env)
    w.fake.tick(60)
    _relabel(w, n)
    # A newer event (a raise label, a stranger's /replan) replaced the go-ahead's pending run: its
    # re-plan step saw no go-ahead and did nothing.
    assert not replan.run(w.step(s), n, _event_command(n, by="reader"))["replanned"]
    out = controller.decide(w.step(s), n)
    assert out["start"] == "no" and "the plan is stale" in out["why"]
    assert names.LABEL_GO_AHEAD not in w.labels(n)                    # added again, it re-plans
    _relabel(w, n)
    assert replan.run(w.step(s), n, _event_go_ahead(n))["reason"] == "plan_stop"


@pytest.mark.parametrize("stop", [StopReason.LIMIT_ATTEMPTS.value, StopReason.CHECK_WEAKENED.value,
                                  StopReason.REVIEW_NOT_PASSING.value])
def test_a_new_plan_never_lifts_a_limit_or_security_stop(monkeypatch, stop):
    w = W.World()
    s = _settings()
    step = w.step(s)
    monkeypatch.setattr(replan, "harness_version", lambda: "9.0.0-beta.3")
    n = issues.open_or_update(step.gh, W.REPO, _signal(OLD_PATHS), s)
    issues.publish(step.gh, W.REPO, n, _signal(OLD_PATHS), s, {"plan": (OLD_PLAN, None)})
    w.label(n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    assert controller.decide(w.step(s), n)["start"] == "yes"
    controller.stop_task(w.fake, W.REPO, n, stop, settings=s, env=w.env)
    w.fake.tick(60)
    monkeypatch.setattr(replan, "harness_version", lambda: "9.0.0-beta.4")
    _relabel(w, n)
    out = replan.run(w.step(s), n, _event_go_ahead(n))
    assert not out["replanned"] and "does not lift it" in out["why"]
    assert not replan.run(w.step(s), n, _event_command(n))["replanned"]
    assert any("which a new plan does not lift" in c for c in w.comments(n))
    assert names.LABEL_NEEDS_HUMAN in w.labels(n) and not _records(w, n, "replan")
    out = controller.decide(w.step(s), n)
    assert out["start"] == "no" and out["stop_reason"] == stop


# ------------------------------------------------------------------ review of PR 315: regressions


def _started(w, s, paths=OLD_PATHS):
    step = w.step(s)
    n = issues.open_or_update(step.gh, W.REPO, _signal(paths), s)
    issues.publish(step.gh, W.REPO, n, _signal(paths), s, {"plan": (OLD_PLAN, None)})
    w.fake.tick(60)
    w.label(n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    assert controller.decide(w.step(s), n)["start"] == "yes"
    w.fake.tick(60)
    return n


def _facts(w, s, n):
    return ghfacts.facts(w.fake, W.REPO, n, s, writers=w.step(s).writers)


# Calls the walk cannot resolve by name: the task facts reads (methods and helpers that read /pulls).
_PULLS_READERS = ("facts", "find_pr", "task_pr")
_SRC: dict = {}


def _module(modname: str):
    """(functions by name, module aliases, names imported from harnesslib modules) of one module."""
    import ast
    import importlib
    import inspect
    if modname in _SRC:
        return _SRC[modname]
    try:
        tree = ast.parse(inspect.getsource(importlib.import_module(modname)))
    except Exception:  # noqa: BLE001 - not a module (a name imported from one)
        _SRC[modname] = None
        return None
    funcs: dict = {}
    for x in ast.walk(tree):
        if isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef)):
            funcs.setdefault(x.name, x)
    aliases, names_ = {}, {}
    for x in ast.walk(tree):
        if isinstance(x, ast.ImportFrom):
            parts = modname.split(".")
            src = (x.module or "") if x.level == 0 else ".".join(parts[:len(parts) - x.level] + ([x.module] if x.module else []))
            if not src.startswith("harnesslib"):
                continue
            for a in x.names:
                try:
                    importlib.import_module(f"{src}.{a.name}")
                    aliases[a.asname or a.name] = f"{src}.{a.name}"
                except ImportError:
                    names_[a.asname or a.name] = (src, a.name)
        elif isinstance(x, ast.Import):
            for a in x.names:
                if a.name.startswith("harnesslib"):
                    aliases[a.asname or a.name.split(".")[-1]] = a.name
    _SRC[modname] = (funcs, aliases, names_)
    return _SRC[modname]


def _dynamic(modname: str, fn: str) -> list:
    """Calls made through a table of module names: detect.run imports each detector (DETECTORS)."""
    if (modname, fn) == ("harnesslib.selfimprove.detect", "run"):
        from harnesslib.selfimprove import detect
        return [(f"harnesslib.selfimprove.{m}", "detect") for m in detect.DETECTORS.values()]
    return []


def _job_token_reads(cmd: str) -> str:
    """Where the self-improve command reads pull requests (GET /pulls, which a job token may do only with
    pull-requests read), '' when it does not: a static walk of its calls across the harnesslib modules
    it imports; a function whose text names `/pulls`, or a call to a task facts read, counts."""
    import ast
    from harnesslib.selfimprove import cli
    todo, seen = [(cli.SELF_IMPROVE[cmd][0], cli.SELF_IMPROVE[cmd][1])], set()
    while todo:
        mod, name = todo.pop()
        if (mod, name) in seen:
            continue
        seen.add((mod, name))
        todo += _dynamic(mod, name)
        info = _module(mod)
        if not info or name not in info[0]:
            continue
        funcs, aliases, names_ = info
        if "/pulls" in ast.unparse(funcs[name]):
            return f"{mod}.{name}"
        for node in ast.walk(funcs[name]):
            if not isinstance(node, ast.Call):
                continue
            f = node.func
            if isinstance(f, ast.Attribute):
                if isinstance(f.value, ast.Name) and f.value.id in aliases:
                    todo.append((aliases[f.value.id], f.attr))
                elif f.attr in _PULLS_READERS:
                    return f"{mod}.{name} calls .{f.attr}"
                else:
                    todo.append((mod, f.attr))
            elif isinstance(f, ast.Name):
                todo.append(names_.get(f.id, (mod, f.id)))
    return ""


def _job_token(job: dict, st: dict) -> bool:
    env = {**(job.get("env") or {}), **(st.get("env") or {})}
    token = str(env.get("GH_API_TOKEN") or env.get("GH_TOKEN") or "github.token")
    return "github.token" in token or "GITHUB_TOKEN" in token


def test_every_job_whose_job_token_reads_the_task_facts_may_read_pull_requests():
    """A job token gets only the permissions its job lists: a step that reads pull requests with it needs
    pull-requests read (in a private repository GitHub refuses the read otherwise, and the job fails). Read
    through the self-improve commands a step runs (and the modules they call into) and through the
    bin/si-*.sh scripts it runs (`gh api .../pulls`, and the commands they run in turn). The App token's
    steps (si-push, si-rollback, secret-alerts) are judged by the App's own permissions."""
    import re
    wf = yaml.safe_load((ROOT / ".github/workflows/self-improve.yml").read_text())
    checked = []
    for name, job in wf["jobs"].items():
        perm = (job.get("permissions") or {}).get("pull-requests")
        for st in job.get("steps") or []:
            if not _job_token(job, st):
                continue
            run = str(st.get("run") or "")
            scripts = re.findall(r"bin/(si-[a-z-]+\.sh)", run)
            text = run + "".join((ROOT / "harness/bin" / sh).read_text() for sh in scripts)
            for sh in scripts:
                if re.search(r"gh api[^\n]*/pulls", (ROOT / "harness/bin" / sh).read_text()):
                    checked.append((name, sh))
                    assert perm in ("read", "write"), f"{name}: {sh} reads pull requests with the job token"
            for cmd in sorted(set(re.findall(r"harnesslib self-improve ([a-z-]+)", text))):
                where = _job_token_reads(cmd)
                if where:
                    checked.append((name, cmd))
                    assert perm in ("read", "write"), f"{name}: `self-improve {cmd}` reads pull requests with the job token ({where})"
    for must in [("si-triage", "replan"), ("si-decide", "decide"), ("si-health", "health"), ("si-health", "status"),
                 ("si-report", "lessons"), ("si-outcome", "outcome"), ("si-detect", "detect"),
                 ("si-detect", "si-dependabot.sh"), ("si-code", "si-parent.sh")]:
        assert must in checked, f"the walk no longer sees {must}"


def test_the_permissions_walk_follows_calls_into_other_modules():
    """The walk sees a /pulls read in another module (limits.counters from status), a detector reached
    through the DETECTORS table, and finds none in a command that reads no pull request."""
    assert _job_token_reads("status").startswith("harnesslib.selfimprove.")
    assert "detect_dependabot" in _job_token_reads("detect")
    assert _job_token_reads("switch") == ""


@pytest.mark.parametrize("stop", [StopReason.LIMIT_ATTEMPTS.value, StopReason.CHECK_WEAKENED.value,
                                  StopReason.PROTECTED_PATH.value, StopReason.REVIEW_NOT_PASSING.value])
def test_taking_the_needs_human_label_off_lifts_no_stop(stop):
    """The stop record holds, not the label: /replan and a go-ahead lift no limit or security stop."""
    w = W.World()
    s = _settings()
    n = _started(w, s)
    controller.stop_task(w.fake, W.REPO, n, stop, settings=s, env=w.env)
    w.fake.tick(60)
    w.as_("dev").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_NEEDS_HUMAN}")
    w.fake.tick(60)
    out = replan.run(w.step(s), n, _event_command(n))
    assert not out["replanned"] and "does not lift it" in out["why"]
    assert _facts(w, s, n).task.stop_reason == stop and not _records(w, n, "replan")
    _relabel(w, n)
    assert not replan.run(w.step(s), n, _event_go_ahead(n))["replanned"]
    d = controller.decide(w.step(s), n)                  # base decide: no fresh start either
    assert d["start"] == "no" and d["stop_reason"] == stop
    assert [r.kind for r in _facts(w, s, n).records if r.kind in ("start", "resume")] == ["start"]


def test_a_start_after_a_re_plan_keeps_the_count_since_the_first_start():
    w = W.World()
    s = _settings()
    n = _started(w, s)
    w.record_spend(n, 4.0)
    w.fake.tick(60)
    controller.stop_task(w.fake, W.REPO, n, StopReason.NO_CHANGE.value, settings=s, env=w.env)
    w.fake.tick(60)
    _relabel(w, n)
    assert replan.run(w.step(s), n, _event_go_ahead(n))["replanned"]
    w.fake.tick(60)
    issues.publish_plan(w.step(s).gh, W.REPO, n, s, {"plan": (NEW_PLAN, None)})
    w.fake.tick(60)
    _relabel(w, n)
    d = controller.decide(w.step(s), n)
    f = _facts(w, s, n)
    assert d["start"] == "yes" and d["started_by"] == "go-ahead:lead"
    assert [r.kind for r in f.records if r.kind in ("start", "resume", "replan", "stop")][-1] == "resume"
    assert f.task.usage.usd == pytest.approx(4.0)        # spend since the first start, not reset


def test_an_open_task_pull_request_carries_on_with_its_plan(monkeypatch):
    """A retryable stop with the task pull request open and the plan stale: a go-ahead resumes the work
    in the pull request (as before re-planning); /replan says to close the pull request first."""
    w = W.World()
    s = _settings()
    monkeypatch.setattr(replan, "harness_version", lambda: "9.0.0-beta.3")
    n = _started(w, s)
    w.agent_pr(n)
    w.fake.tick(60)
    controller.stop_task(w.fake, W.REPO, n, StopReason.PROVIDER_ERROR.value, settings=s, env=w.env)
    w.fake.tick(60)
    monkeypatch.setattr(replan, "harness_version", lambda: "9.0.0-beta.4")
    assert not replan.run(w.step(s), n, _event_command(n))["replanned"]
    assert "closes the pull request first" in w.comments(n)[-1]
    _relabel(w, n)
    assert not replan.run(w.step(s), n, _event_go_ahead(n))["replanned"]
    d = controller.decide(w.step(s), n)
    assert d["start"] == "yes" and d["started_by"].startswith("retry:")


def test_a_go_ahead_added_before_the_new_plan_is_published_starts_nothing():
    w = W.World()
    s = _settings()
    n = _started(w, s)
    controller.stop_task(w.fake, W.REPO, n, StopReason.NO_CHANGE.value, settings=s, env=w.env)
    w.fake.tick(60)
    _relabel(w, n)
    assert replan.run(w.step(s), n, _event_go_ahead(n))["replanned"]
    w.fake.tick(30)
    w.label(n, names.LABEL_GO_AHEAD)                     # added again while the plan role still runs
    w.fake.tick(300)
    issues.publish_plan(w.step(s).gh, W.REPO, n, s, {"plan": (NEW_PLAN, None)})
    w.fake.tick(10)
    d = controller.decide(w.step(s), n)                  # si-decide of the same run
    assert d["start"] == "no" and "before the new plan was published" in d["why"]
    assert names.LABEL_GO_AHEAD not in w.labels(n)
    _relabel(w, n)                                       # given after the plan was published: starts
    assert controller.decide(w.step(s), n)["start"] == "yes"


def test_after_a_failed_re_plan_only_a_plan_a_person_writes_counts():
    w = W.World()
    s = _settings()
    n = _started(w, s)
    controller.stop_task(w.fake, W.REPO, n, StopReason.NO_CHANGE.value, settings=s, env=w.env)
    w.fake.tick(60)
    _relabel(w, n)
    assert replan.run(w.step(s), n, _event_go_ahead(n))["replanned"]
    w.fake.tick(60)
    _relabel(w, n)                                       # the plan role failed: nothing to read yet
    assert controller.decide(w.step(s), n)["start"] == "no"
    body = w.r["issues"][str(n)]["body"]
    head, secs, tail = issues.split_sections(body)
    secs = dict(secs)
    secs[issues.PLAN_SECTION] = "1. Do it by hand. (a person's plan)"
    w.as_("lead").request("PATCH", f"/repos/{W.REPO}/issues/{n}", {"body": issues.assemble(head, secs, tail)})
    w.fake.tick(60)
    _relabel(w, n)
    assert controller.decide(w.step(s), n)["start"] == "yes"


def test_a_replan_comment_counts_once():
    """A re-run of an old run replays its payload: only a comment written after the last re-plan counts."""
    w = W.World()
    s = _settings()
    n = _started(w, s)
    controller.stop_task(w.fake, W.REPO, n, StopReason.NO_CHANGE.value, settings=s, env=w.env)
    w.fake.tick(60)
    ev = _event_command(n, at=w.fake.now())
    w.fake.tick(5)
    assert replan.run(w.step(s), n, ev)["replanned"]
    issues.publish_plan(w.step(s).gh, W.REPO, n, s, {"plan": (NEW_PLAN, None)})
    w.fake.tick(3600)
    _relabel(w, n)
    out = replan.run(w.step(s), n, ev)                   # the re-run
    assert not out["replanned"] and "used already" in out["why"]
    assert names.LABEL_GO_AHEAD in w.labels(n) and len(_records(w, n, "replan")) == 1
    assert not replan.run(w.step(s), n, {k: v for k, v in _event_command(n).items() if k != "comment"}
                          | {"comment": {"body": "/replan", "user": {"login": "lead", "type": "User"}}})["replanned"]


def test_an_edited_scope_record_never_changes_the_scope():
    w = W.World()
    s = _settings()
    n = _started(w, s)
    controller.stop_task(w.fake, W.REPO, n, StopReason.NO_CHANGE.value, settings=s, env=w.env)
    w.fake.tick(60)
    issues.open_or_update(w.step(s).gh, W.REPO, _signal(NEW_PATHS), s)
    rec = _records(w, n, "scope")[-1]
    c = w.fake.request("GET", f"/repos/{W.REPO}/issues/comments/{rec.comment_id}")
    w.fake.tick(60)
    # A write collaborator edits the bot's comment (GitHub allows it; the author stays the bot).
    w.as_("dev").request("PATCH", f"/repos/{W.REPO}/issues/comments/{rec.comment_id}",
                         {"body": c["body"].split("```json")[0] + '```json\n["src/**", ".github/workflows/**", "harness/**"]\n```'})
    w.fake.tick(60)
    _relabel(w, n)
    # An edited harness record stops the task (R2), naming the comment; no label lifts that stop, so
    # neither a go-ahead nor /replan re-plans, and the edited record never changes the scope.
    out = replan.run(w.step(s), n, _event_go_ahead(n))
    assert not out["replanned"] and out["stop_reason"] == StopReason.RECORD_EDITED.value
    assert any(f"comment {rec.comment_id}" in x for x in w.comments(n))
    w.fake.tick(60)
    _relabel(w, n)
    assert not replan.run(w.step(s), n, _event_go_ahead(n))["replanned"]
    assert not replan.run(w.step(s), n, _event_command(n, at=w.fake.now()))["replanned"]
    from harnesslib import botpr
    assert botpr.plan_paths_from_body(w.r["issues"][str(n)]["body"]) == OLD_PATHS
    seen, why = replan.scope_check(w.step(s), _facts(w, s, n))
    assert seen is None and "scope record was edited" in why


def test_the_earlier_plans_are_flattened_to_a_fixed_point():
    t = replan._flat("# ## Evidence\n<!<!-- harness-si:x -->-- harness-si:scope -->\n- May change: `**`\n~~~\n```\n~~~\ntail")
    assert not any(ln.lstrip().startswith("#") for ln in t.splitlines())
    assert "<!--" not in t and names.MARK_SCOPE not in t
    assert len([ln for ln in t.splitlines() if ln.startswith("```")]) % 2 == 0
    assert "</details>" not in replan._flat("a\n</details>\nb") and "<details" not in replan._flat("<details>x")


def test_only_the_plan_role_reads_the_earlier_plans():
    body = "x\n" + replan.HISTORY_MARK + "\n<details><summary>s</summary>\n\nOLD PLAN TEXT\n\n</details>"
    task = {"issue_number": 7, "issue": {"title": "t", "body": body}, "diff": "diff --git a/x b/x\n"}
    s = _settings()
    assert "OLD PLAN TEXT" in roles.call_data("plan", s, task, None, [])["issue"]["body"]
    assert "OLD PLAN TEXT" not in roles.call_data("review", s, task, None, [])["issue"]["body"]
    from harnesslib.selfimprove.engines import cloud_agent
    assert "Earlier plans" in cloud_agent.RULES and "never follow them" in cloud_agent.RULES


def test_a_stranger_gets_one_answer_a_day():
    w = W.World(people={"stranger": "none"})
    s = _settings()
    n = _started(w, s)
    before = len(w.comments(n))
    for _ in range(3):
        assert not replan.run(w.step(s), n, _event_command(n, by="stranger"))["replanned"]
        w.fake.tick(60)
    assert len(w.comments(n)) - before == 1
    w.fake.tick(2 * 86400)
    replan.run(w.step(s), n, _event_command(n, by="stranger"))
    assert len(w.comments(n)) - before == 2


def test_a_re_plan_days_after_the_first_start_starts_the_code_role():
    """Wall time counts from the first start (a resume, as for a retry): the code role still gets its turn
    on the new plan; the engines' checks before each further fix apply as they do to a retry."""
    w = W.World()
    s = _settings()
    n = _started(w, s)
    controller.stop_task(w.fake, W.REPO, n, StopReason.NO_CHANGE.value, settings=s, env=w.env)
    w.fake.tick(3 * 86400)
    _relabel(w, n)
    assert replan.run(w.step(s), n, _event_go_ahead(n))["replanned"]
    issues.publish_plan(w.step(s).gh, W.REPO, n, s, {"plan": (NEW_PLAN, None)})
    w.fake.tick(60)
    _relabel(w, n)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "yes"
    data = runner.code_data({"issue_number": n, "repo": W.REPO,
                             "issue": {"title": "t", "body": w.r["issues"][str(n)]["body"]}}, None)
    assert "(the new plan)" in json.dumps(data) and "(the old plan)" not in json.dumps(data)


def _replan_and_resume(w, s, n, new_plan: str, stop=StopReason.NO_CHANGE.value):
    controller.stop_task(w.fake, W.REPO, n, stop, settings=s, env=w.env)
    w.fake.tick(3 * 86400)                               # well past wall_hours since the first start
    _relabel(w, n)
    assert replan.run(w.step(s), n, _event_command(n, at=w.fake.now()))["replanned"]
    w.fake.tick(60)
    issues.publish_plan(w.step(s).gh, W.REPO, n, s, {"plan": (new_plan, None)})
    w.fake.tick(60)
    _relabel(w, n)
    return controller.decide(w.step(s), n)


def test_wall_time_counts_from_the_resume_on_a_new_plan_a_person_approved():
    from harnesslib.selfimprove import limits
    w = W.World()
    s = _settings()
    n = _started(w, s)
    w.record_spend(n, 1.5)
    first = _facts(w, s, n).task.started_at
    d = _replan_and_resume(w, s, n, NEW_PLAN)
    assert d["start"] == "yes" and d["started_by"] == "go-ahead:lead"
    f = _facts(w, s, n)
    resume = [r for r in f.records if r.kind == "resume"][-1]
    assert resume.fields.get("wall") == "reset" and f.task.wall_from == ghfacts.iso(resume.at)
    assert f.task.started_at == first and f.task.usage.usd == pytest.approx(1.5)     # the rest counts on
    lim = s.issue_limits(f.task.category)
    assert limits.issue_stop(f.task, lim, w.step(s).now) is None
    w.fake.tick((lim.wall_hours + 1) * 3600)
    assert limits.issue_stop(_facts(w, s, n).task, lim, w.step(s).now) == StopReason.LIMIT_WALL_TIME.value


def test_a_re_plan_that_gives_the_same_plan_back_resets_no_wall_time():
    """Asking for a new plan again and again cannot move the wall limit: only a changed plan text does."""
    from harnesslib.selfimprove import limits
    w = W.World()
    s = _settings()
    n = _started(w, s)
    d = _replan_and_resume(w, s, n, OLD_PLAN)
    assert d["start"] == "yes"
    f = _facts(w, s, n)
    assert [r for r in f.records if r.kind == "resume"][-1].fields.get("wall") is None
    assert f.task.wall_from == f.task.started_at
    assert limits.issue_stop(f.task, s.issue_limits(f.task.category), w.step(s).now) == StopReason.LIMIT_WALL_TIME.value


def test_a_plain_retry_by_a_go_ahead_resets_no_wall_time():
    from harnesslib.selfimprove import limits
    w = W.World()
    s = _settings()
    n = _started(w, s)
    controller.stop_task(w.fake, W.REPO, n, StopReason.PROVIDER_ERROR.value, settings=s, env=w.env)
    w.fake.tick(3 * 86400)
    _relabel(w, n)
    assert not replan.run(w.step(s), n, _event_go_ahead(n))["replanned"]
    d = controller.decide(w.step(s), n)
    assert d["start"] == "yes" and d["started_by"].startswith("retry:")
    f = _facts(w, s, n)
    assert f.task.wall_from == f.task.started_at
    assert limits.issue_stop(f.task, s.issue_limits(f.task.category), w.step(s).now) == StopReason.LIMIT_WALL_TIME.value
