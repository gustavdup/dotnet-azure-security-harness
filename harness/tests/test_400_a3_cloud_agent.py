"""4.0.0 group A3: engine cloud-agent and the Copilot API adapter, against a fake Copilot API
(validate/plants/fakegh/handlers/a3_agents.py). No real GitHub call is made."""
from __future__ import annotations

import dataclasses
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib import botpr
from harnesslib.selfimprove import config, copilotapi, engines, gh, ghfacts, names
from harnesslib.selfimprove.engines import cloud_agent as CA
from harnesslib.selfimprove.model import RoleSpec

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
LIB = HARNESS / "lib"
PLANTS = HARNESS / "validate" / "plants"
sys.path.insert(0, str(PLANTS / "fakegh"))
import fakeapi  # noqa: E402

sys.path.insert(0, str(PLANTS / "fakegh" / "handlers"))
import a3_agents  # noqa: E402

REPO = "acme/app"
SPEC = RoleSpec("code", "copilot", model="auto", effort="high", engine="cloud-agent")
SETTINGS_TEXT = ("enabled: true\nprovider: copilot\ncode_engine: cloud-agent\n"
                 "roles: {code: {model: auto, effort: high}}\n"
                 "data: {approved_by: alice, approved_on: '2026-12-01'}\n")


def settings(tmp_path, text=SETTINGS_TEXT):
    f = tmp_path / "si.yml"
    f.write_text(text)
    return config.load(f)


def world(person="alice", perm="write"):
    f = fakeapi.FakeGitHub.empty(REPO)
    r = f.repo(REPO)
    r["variables"][names.VAR_SWITCH] = "on"
    r["collaborators"][person] = perm
    # A harness task issue (marker, opened by the workflow token).
    issue = f.request("POST", f"/repos/{REPO}/issues", {"title": "Add tests for the parser",
                                                         "body": names.issue_marker("a" * 24) + "\nthe task"})
    f.request("POST", f"/repos/{REPO}/issues/{issue['number']}/labels",
              {"labels": [names.LABEL_TASK, names.category_label("missing-test")]})
    # Started, as decide records it (the agent is asked and its runs approved only for a started task, FR12-4).
    ghfacts.record(f, REPO, issue["number"], "start", "Work starts (policy).", by="policy", engine="cloud-agent")
    return f, issue["number"]


def guarded(f, s, env=None):
    env = {names.VAR_SWITCH: "on"} if env is None else env

    def check():
        config.require_on(env, s, live_value=gh.read_variable(f, REPO, names.VAR_SWITCH))
    return gh.GuardedGitHub(f, check)


def req(n, **kw):
    base = dict(repo=REPO, issue_number=n, category="missing-test", spec=SPEC, instructions="",
                branch="", base_ref="main")
    base.update(kw)
    return engines.EngineRequest(**base)


def open_pr(f, head, body, sha="a" * 40, actor="copilot-swe-agent[bot]", files=(), commits=()):
    pr = f.as_actor(actor).request("POST", f"/repos/{REPO}/pulls",
                                   {"title": "fix", "head": head, "base": "main", "body": body, "draft": True,
                                    "_head_sha": sha})
    p = f.repo(REPO)["pulls"][str(pr["number"])]
    p["files"], p["commits"] = list(files), list(commits)
    return pr["number"]


# ---------------------------------------------------------------- copilotapi


def test_assign_sends_the_documented_request_and_leaves_auto_out():
    f, n = world()
    a = f.as_actor("alice")
    out = copilotapi.assign(a, REPO, n, "auto", "main", "do it <!-- hidden --> now\u200b")
    sent = f.writes("POST")[-1]
    assert sent[0] == "alice" and sent[2] == f"/repos/{REPO}/issues/{n}/assignees"
    assert sent[3]["assignees"] == [copilotapi.AGENT_ASSIGNEE]
    aa = sent[3]["agent_assignment"]
    assert aa == {"target_repo": REPO, "base_branch": "main", "custom_instructions": "do it  now",
                  "custom_agent": copilotapi.AGENT_PROFILE}
    assert "model" not in aa and copilotapi.AGENT_ASSIGNEE in out["assignees"]
    copilotapi.assign(a, REPO, n, "claude-sonnet-4.5", "main", "x", custom_agent="")
    aa = f.writes("POST")[-1][3]["agent_assignment"]
    assert aa["model"] == "claude-sonnet-4.5" and "custom_agent" not in aa


def test_assign_refuses_when_github_leaves_the_agent_out():
    f, n = world()
    f.repo(REPO)["agents"] = {"enabled": False, "assignments": [], "tasks": []}
    with pytest.raises(copilotapi.CopilotApiError, match="not assigned"):
        copilotapi.assign(f.as_actor("alice"), REPO, n, "auto", "main", "x")


def test_instructions_are_capped_and_cleaned():
    text = copilotapi.clean("a" * 20000)
    assert len(text) <= copilotapi.MAX_INSTRUCTIONS and text.endswith("[cut: the issue holds the full text]")
    assert copilotapi.clean("x\x00y\u202ez<!--\nsecret note\n-->") == "xyz"


@pytest.mark.parametrize("actor", ["github-actions[bot]", "harness-app[bot]"])
def test_only_a_persons_token_starts_the_agent(actor):
    f, n = world()
    with pytest.raises(copilotapi.CopilotApiError, match="person"):
        copilotapi.token_user(f.as_actor(actor))
    with pytest.raises(gh.GitHubError) as e:        # and GitHub itself refuses it (C3)
        f.as_actor(actor).request("POST", f"/repos/{REPO}/issues/{n}/assignees", {"assignees": [copilotapi.AGENT_ASSIGNEE]})
    assert e.value.status == 403
    assert copilotapi.token_user(f.as_actor("alice")) == {"login": "alice", "type": "User"}


def test_approve_runs_approves_only_held_runs_of_that_commit():
    f, _ = world()
    held = a3_agents.hold_run(f, REPO, "b" * 40, "copilot/fix")
    other = a3_agents.hold_run(f, REPO, "c" * 40, "copilot/fix")
    assert copilotapi.approve_runs(f.as_actor("alice"), REPO, "b" * 40) == [held["id"]]
    runs = f.repo(REPO)["actions"]["runs"]
    assert runs[str(held["id"])]["status"] == "queued" and runs[str(other["id"])]["conclusion"] == "action_required"
    assert copilotapi.approve_runs(f.as_actor("alice"), REPO, "b" * 40) == []     # nothing held any more


def test_a_refused_approval_raises_and_is_never_reported_approved():
    f, _ = world()
    a3_agents.hold_run(f, REPO, "b" * 40, "copilot/fix")
    f.repo(REPO)["agents"] = {"approve_refused": True}
    with pytest.raises(gh.GitHubError):
        copilotapi.approve_runs(f.as_actor("alice"), REPO, "b" * 40)


def test_session_usage_measured_when_readable_else_estimated():
    f, _ = world()
    f.repo(REPO)["agents"] = {"tasks": [{"id": "t1", "pull_request": {"number": 7}, "usage": {"ai_credits": 150}},
                                        {"id": "t2", "pull_request": {"number": 8}, "usage": {"ai_credits": 999}}]}
    u = copilotapi.session_usage(f, REPO, pr_number=7)
    assert u.usd == pytest.approx(1.5) and not u.estimated
    f.repo(REPO)["agents"]["tasks_unreadable"] = True
    u = copilotapi.session_usage(f, REPO, pr_number=7, sessions=2)
    assert u.estimated and u.usd == pytest.approx(2 * copilotapi.ESTIMATED_USD_PER_SESSION)


# ---------------------------------------------------------------- the engine


def test_engine_reports_effort_not_honoured():
    e = engines.get("cloud-agent")
    assert e.honours(SPEC) == {"model": True, "effort": False}


def test_start_assigns_the_issue_with_the_model_and_the_harness_rules(tmp_path):
    s = settings(tmp_path)
    f, n = world()
    e = CA.CloudAgentEngine(settings=s)
    spec = dataclasses.replace(SPEC, model="gpt-5")
    res = e.start(guarded(f.as_actor("alice"), s), req(n, spec=spec))
    assert res.started and res.pr_number is None and res.honoured == {"model": True, "effort": False}
    assert res.usage.estimated and res.usage.usd == copilotapi.ESTIMATED_USD_PER_SESSION
    assert any("effort high not honoured" in x for x in res.notes)
    assert any("cannot approve" in x for x in res.notes)
    a = f.repo(REPO)["agents"]["assignments"][-1]
    assert a["by"] == "alice" and a["agent_assignment"]["model"] == "gpt-5"
    assert f"Fixes #{n}" in a["agent_assignment"]["custom_instructions"]
    assert "never in the check" in a["agent_assignment"]["custom_instructions"]


def test_start_refuses_a_provider_other_than_copilot(tmp_path):
    f, n = world()
    with pytest.raises(engines.EngineError, match="provider copilot"):
        CA.CloudAgentEngine().start(f, req(n, spec=dataclasses.replace(SPEC, provider="claude")))
    assert not f.writes("POST")[3:]           # the issue, its labels and the start record only


def test_start_refuses_without_data_approval(tmp_path):
    s = settings(tmp_path, "enabled: true\nprovider: copilot\ncode_engine: cloud-agent\n")
    f, n = world()
    before = len(f.writes())
    res = CA.CloudAgentEngine(settings=s).start(guarded(f.as_actor("alice"), s), req(n))
    assert not res.started and res.refused == "data_not_approved" and len(f.writes()) == before


@pytest.mark.parametrize("perm", ["read", "triage", "none"])
def test_start_refuses_a_token_user_without_write_access(tmp_path, perm):
    s = settings(tmp_path)
    f, n = world(perm=perm)
    before = len(f.writes())
    with pytest.raises(engines.EngineError, match="write access"):
        CA.CloudAgentEngine(settings=s).start(guarded(f.as_actor("alice"), s), req(n))
    assert len(f.writes()) == before


def test_switch_off_mid_run_stops_before_the_write(tmp_path):
    s = settings(tmp_path)
    f, n = world()
    f.repo(REPO)["variables"][names.VAR_SWITCH] = "off"
    before = len(f.writes())
    with pytest.raises(config.SwitchedOff):
        CA.CloudAgentEngine(settings=s).start(guarded(f.as_actor("alice"), s), req(n))
    assert len(f.writes()) == before and not f.repo(REPO).get("agents", {}).get("assignments")


def test_start_on_the_controllers_dependency_branch_asks_with_a_comment(tmp_path):
    s = settings(tmp_path)
    f, n = world()
    pr = open_pr(f, names.dependency_fix_branch(41), names.MARK_PR.format(issue=n), actor="github-actions[bot]")
    res = CA.CloudAgentEngine(settings=s).start(guarded(f.as_actor("alice"), s), req(n, pr_number=pr))
    assert res.started and res.branch == "harness-si/dep-41" and res.pr_number == pr
    c = f.writes("POST")[-1]
    assert c[0] == "alice" and c[2] == f"/repos/{REPO}/issues/{pr}/comments" and c[3]["body"].startswith("@copilot ")
    assert not f.repo(REPO).get("agents", {}).get("assignments")


def test_iterate_sends_the_failure_summary_and_never_on_a_persons_branch(tmp_path):
    s = settings(tmp_path)
    f, n = world()
    pr = open_pr(f, "copilot/fix-parser", f"Fixes #{n}", sha="d" * 40)
    spec = dataclasses.replace(SPEC, model="gpt-5")
    res = CA.CloudAgentEngine(settings=s).iterate(guarded(f.as_actor("alice"), s),
                                                  req(n, spec=spec, pr_number=pr, attempt=2,
                                                      instructions="PR-03 FAIL tests_failed: ParserTests.Empty"))
    body = f.writes("POST")[-1][3]["body"]
    assert body.startswith("@copilot ") and "ParserTests.Empty" in body
    assert res.head_sha == "d" * 40 and res.honoured["model"] is False
    assert any("not settable on an @copilot comment" in x for x in res.notes)
    mine = open_pr(f, "feature/my-work", f"Fixes #{n}", actor="bob")
    before = len(f.writes())
    with pytest.raises(engines.EngineError, match="never asked to push"):
        CA.CloudAgentEngine(settings=s).iterate(guarded(f.as_actor("alice"), s), req(n, pr_number=mine))
    assert len(f.writes()) == before
    with pytest.raises(engines.EngineError, match="no agent pull request"):
        CA.CloudAgentEngine(settings=s).iterate(f, req(n))


# ---------------------------------------------------------------- finding the task


def test_linked_issue_and_proven_task():
    f, n = world()
    assert CA.linked_issue({"body": names.MARK_PR.format(issue=5) + "\nFixes #9"}) == 5
    assert CA.linked_issue({"head": {"ref": "copilot/x"}, "body": "Fixes #3 and closes #4"}) is None
    assert CA.linked_issue({"head": {"ref": "copilot/x"}, "body": "see #3"}) is None
    assert CA.linked_issue({"head": {"ref": "fix/x"}, "body": "Fixes #3"}) is None        # copilot/ only
    pr = open_pr(f, "copilot/x", f"Fixes #{n}")
    got0 = f.request("GET", f"/repos/{REPO}/pulls/{pr}")
    assert CA.proven_task(f, REPO, got0)[0] is None                 # not assigned to the agent: not its task
    f.repo(REPO)["issues"][str(n)]["assignees"] = ["copilot-swe-agent[bot]"]
    got = f.request("GET", f"/repos/{REPO}/pulls/{pr}")
    assert CA.proven_task(f, REPO, got)[:2] == (n, "missing-test")
    assert CA.task_pr(f, REPO, n)["number"] == pr
    other = f.request("POST", f"/repos/{REPO}/issues", {"title": "a person's issue", "body": ""})["number"]
    assert CA.proven_task(f, REPO, dict(got, body=f"Fixes #{other}"))[0] is None       # not a harness task


# ---------------------------------------------------------------- approve-runs


def _base(tmp_path):
    base = tmp_path / "base"
    (base / "src").mkdir(parents=True)
    (base / "src" / "Parser.cs").write_text("class Parser {}\n")
    (base / "src" / "Old.cs").write_text("old\n")
    (base / ".git").mkdir()
    return base


def _agent_pr(f, n, sha="e" * 40):
    new = a3_agents.add_blob(f, REPO, "class Parser { int x; }\n")
    files = [{"filename": "src/Parser.cs", "status": "modified", "sha": new},
             {"filename": "src/Old.cs", "status": "removed", "sha": "0" * 40},
             {"filename": "tests/ParserTests.cs", "status": "added", "sha": a3_agents.add_blob(f, REPO, "test\n")}]
    commits = [{"sha": sha, "author": {"login": "copilot-swe-agent[bot]"}}]
    f.repo(REPO)["issues"][str(n)]["assignees"] = ["copilot-swe-agent[bot]"]     # as assign() leaves it
    return open_pr(f, "copilot/fix-parser", f"Fixes #{n}", sha=sha, files=files, commits=commits)


def test_approve_runs_after_the_guard_passes_with_the_head_built_from_blobs(tmp_path, monkeypatch):
    s = settings(tmp_path)
    f, n = world()
    pr = _agent_pr(f, n)
    run = a3_agents.hold_run(f, REPO, "e" * 40, "copilot/fix-parser", pr_number=pr)
    seen = {}

    def judge(facts, base_root, head_root, harness_repo, editable_workflow_kinds=()):
        seen.update(facts=facts, head=(Path(head_root) / "src" / "Parser.cs").read_text(),
                    old=(Path(head_root) / "src" / "Old.cs").exists(), git=(Path(head_root) / ".git").exists(),
                    test=(Path(head_root) / "tests" / "ParserTests.cs").read_text(),
                    base=(Path(base_root) / "src" / "Parser.cs").read_text(), kinds=editable_workflow_kinds)
        return botpr.Verdict(True)
    monkeypatch.setattr(botpr, "judge", judge)
    out = CA.approve(f, guarded(f.as_actor("alice"), s), REPO, pr, "e" * 40, _base(tmp_path), s, harness_repo=False)
    assert out["approved"] and out["runs"] == [run["id"]]
    assert seen["head"] == "class Parser { int x; }\n" and seen["base"] == "class Parser {}\n"
    assert seen["old"] is False and seen["git"] is False and seen["test"] == "test\n"
    fx = seen["facts"]
    assert (fx.task_issue, fx.category, fx.go_ahead) == (n, "missing-test", False)
    assert fx.author_login == "copilot-swe-agent[bot]" and fx.commit_authors == ["copilot-swe-agent[bot]"]
    assert sorted(fx.changed_files) == ["src/Old.cs", "src/Parser.cs", "tests/ParserTests.cs"]
    assert seen["kinds"] == s.agent_editable_workflows
    assert f.writes("POST")[-1][:3] == ["alice", "POST", f"/repos/{REPO}/actions/runs/{run['id']}/approve"]


def test_a_guard_refusal_approves_nothing(tmp_path, monkeypatch):
    s = settings(tmp_path)
    f, n = world()
    pr = _agent_pr(f, n)
    run = a3_agents.hold_run(f, REPO, "e" * 40, "copilot/fix-parser")
    monkeypatch.setattr(botpr, "judge", lambda *a, **k: botpr.Verdict(False, "protected_path", [".github/workflows/x.yml"]))
    before = len(f.writes())
    out = CA.approve(f, guarded(f.as_actor("alice"), s), REPO, pr, "e" * 40, _base(tmp_path), s, False)
    assert not out["approved"] and out["reason"] == "protected_path" and len(f.writes()) == before
    assert f.repo(REPO)["actions"]["runs"][str(run["id"])]["conclusion"] == "action_required"


def test_a_stopped_task_gets_no_run_approval_and_no_agent(tmp_path, monkeypatch):
    """FR12-4: a stop in effect (no start, resume or re-plan after it) holds the agent and its runs, whatever
    the labels say; the guard is never asked."""
    s = settings(tmp_path)
    f, n = world()
    pr = _agent_pr(f, n)
    run = a3_agents.hold_run(f, REPO, "e" * 40, "copilot/fix-parser", pr_number=pr)
    ghfacts.record(f, REPO, n, "stop", "stopped", reason="limit_attempts")
    monkeypatch.setattr(botpr, "judge", lambda *a, **k: (_ for _ in ()).throw(AssertionError("guard asked")))
    out = CA.approve(f, guarded(f.as_actor("alice"), s), REPO, pr, "e" * 40, _base(tmp_path), s, False)
    assert not out["approved"] and out["reason"] == "not_working" and "limit_attempts" in out["notes"][0]
    assert f.repo(REPO)["actions"]["runs"][str(run["id"])]["conclusion"] == "action_required"
    assert CA.task_refusal(f, REPO, n) == "limit_attempts"


@pytest.mark.parametrize("stopped", [False, True])
def test_the_approve_runs_job_token_covers_every_api_path_it_reads(tmp_path, monkeypatch, stopped):
    """Every read approve-runs makes with the job token (the task issue, its comments and timeline for the
    stop check, FR12-4; the pull request and its files for the guard) is one its permissions allow in a
    private repo (review S3)."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import test_400_fxr4_a as T4
    s = settings(tmp_path)
    f, n = world()
    pr = _agent_pr(f, n)
    a3_agents.hold_run(f, REPO, "e" * 40, "copilot/fix-parser", pr_number=pr)
    if stopped:
        ghfacts.record(f, REPO, n, "stop", "stopped", reason="limit_attempts")
    c = f.request("POST", f"/repos/{REPO}/issues/{n}/comments", {"body": "a person's comment"})
    f.repo(REPO)["comments"][str(c["id"])]["updated_at"] = "2999-01-01T00:00:00Z"   # asks GraphQL
    monkeypatch.setattr(botpr, "judge", lambda *a, **k: botpr.Verdict(True))
    seen: list = []
    reader = T4._record(f, seen)
    CA.approve(reader, guarded(f.as_actor("alice"), s), REPO, pr, "e" * 40, _base(tmp_path), s, False)
    assert any(r.endswith("/timeline") for _m, r, _q in seen)
    need = {sc for _m, r, q in seen if (sc := T4._scope(r, q))}
    assert "issues" in need
    assert need <= T4._granted("si-approve-runs"), need - T4._granted("si-approve-runs")


def test_the_guard_not_built_is_never_an_approval(tmp_path, monkeypatch):
    s = settings(tmp_path)
    f, n = world()
    pr = _agent_pr(f, n)
    a3_agents.hold_run(f, REPO, "e" * 40, "copilot/fix-parser")

    def unbuilt(*a, **k):
        raise NotImplementedError("harnesslib.botpr: built by group G1")
    monkeypatch.setattr(botpr, "judge", unbuilt)
    before = len(f.writes())
    with pytest.raises(NotImplementedError):          # the CLI reports exit 4, never a pass
        CA.approve(f, guarded(f.as_actor("alice"), s), REPO, pr, "e" * 40, _base(tmp_path), s, False)
    assert len(f.writes()) == before


@pytest.mark.parametrize("case", ["person_branch", "stale_head", "closed"])
def test_approve_runs_never_for_a_persons_pr_a_stale_head_or_a_closed_pr(tmp_path, monkeypatch, case):
    s = settings(tmp_path)
    f, n = world()
    monkeypatch.setattr(botpr, "judge", lambda *a, **k: botpr.Verdict(True))
    head = "feature/mine" if case == "person_branch" else "copilot/fix"
    pr = open_pr(f, head, f"Fixes #{n}", sha="e" * 40, actor="bob" if case == "person_branch" else "copilot-swe-agent[bot]")
    if case == "closed":
        f.request("PATCH", f"/repos/{REPO}/pulls/{pr}", {"state": "closed"})
    a3_agents.hold_run(f, REPO, "e" * 40, head)
    before = len(f.writes())
    sha = "f" * 40 if case == "stale_head" else "e" * 40
    out = CA.approve(f, guarded(f.as_actor("alice"), s), REPO, pr, sha, _base(tmp_path), s, False)
    assert not out["approved"] and out["reason"] == {"person_branch": "not_agent_pr", "stale_head": "stale_head",
                                                     "closed": "not_open"}[case]
    assert len(f.writes()) == before


def test_head_tree_refuses_paths_that_leave_the_checkout(tmp_path):
    f, _ = world()
    for bad in ("../x", "/etc/passwd", "a/../../x"):
        with pytest.raises(engines.EngineError, match="refusing"):
            CA.head_tree(f, REPO, _base(tmp_path / bad.replace("/", "_")), [{"filename": bad, "status": "added", "sha": "1"}],
                         tmp_path / ("h" + str(abs(hash(bad)))))


# ---------------------------------------------------------------- the commands (subprocess, fake GitHub)


def _run(args, tmp_path, state, extra=None, settings_text=SETTINGS_TEXT):
    repo = tmp_path / "repo"
    (repo / ".harness").mkdir(parents=True, exist_ok=True)
    (repo / ".harness" / "self-improve.yml").write_text(settings_text)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "GITHUB_"))}
    env.update({"PYTHONPATH": str(LIB), "HARNESS_HOME": str(HARNESS), "HARNESS_SI_FAKEGH": str(state),
                "GITHUB_REPOSITORY": REPO, "GITHUB_OUTPUT": str(tmp_path / "gh_out")}, **(extra or {}))
    return subprocess.run([sys.executable, "-m", "harnesslib", "self-improve", *args], env=env, capture_output=True,
                          text=True, cwd=str(repo))


def _state(tmp_path, f, actor="alice"):
    f.state["_actor"] = actor
    p = tmp_path / "state.json"
    p.write_text(json.dumps(f.state))
    return p


def test_cli_assign_off_does_nothing_on_assigns(tmp_path):
    f, n = world()
    state = _state(tmp_path, f)
    p = _run(["assign", "--issue", str(n)], tmp_path, state)
    assert p.returncode == 0 and "self-improvement is off" in p.stdout
    assert not json.loads(state.read_text())["repos"][REPO].get("agents")
    out = tmp_path / "out.json"
    p = _run(["assign", "--issue", str(n), "--out", str(out)], tmp_path, state, {names.VAR_SWITCH: "on"})
    assert p.returncode == 0, p.stderr
    st = json.loads(state.read_text())
    assert st["repos"][REPO]["agents"]["assignments"][0]["issue"] == n
    gh_out = (tmp_path / "gh_out").read_text()
    assert "started=true" in gh_out and "effort_honoured=false" in gh_out and "usage_estimated=true" in gh_out
    data = json.loads(out.read_text())
    assert data["row"]["stage"] == "start" and data["row"]["effort_honoured"] is False
    assert data["row"]["RecordType"] == names.RECORD_EVENT


def test_cli_assign_refuses_a_non_task_issue_and_a_bot_token(tmp_path):
    f, n = world()
    other = f.request("POST", f"/repos/{REPO}/issues", {"title": "someone's issue", "body": ""})["number"]
    state = _state(tmp_path, f)
    p = _run(["assign", "--issue", str(other)], tmp_path, state, {names.VAR_SWITCH: "on"})
    assert p.returncode == 1 and "refused=no_task" in p.stdout
    state = _state(tmp_path, fakeapi.FakeGitHub(json.loads(state.read_text())), actor="github-actions[bot]")
    p = _run(["assign", "--issue", str(n)], tmp_path, state, {names.VAR_SWITCH: "on"})
    assert p.returncode == 2 and "person" in p.stderr
    assert not json.loads(state.read_text())["repos"][REPO].get("agents", {}).get("assignments")


def test_cli_iterate_needs_an_agent_pr(tmp_path):
    f, n = world()
    state = _state(tmp_path, f)
    fail = tmp_path / "failure.md"
    fail.write_text("PR-03 FAIL tests_failed")
    p = _run(["assign", "--issue", str(n), "--failure", str(fail)], tmp_path, state, {names.VAR_SWITCH: "on"})
    assert p.returncode == 2 and "no open agent pull request" in p.stderr
    open_pr(f, "copilot/fix", f"Fixes #{n}")
    state = _state(tmp_path, f)
    p = _run(["assign", "--issue", str(n), "--failure", str(fail)], tmp_path, state, {names.VAR_SWITCH: "on"})
    assert p.returncode == 0, p.stderr
    last = json.loads(state.read_text())["_writes"][-1]
    assert last[0] == "alice" and last[3]["body"].startswith("@copilot ") and "PR-03 FAIL" in last[3]["body"]


def test_cli_approve_runs_refuses_a_persons_pr(tmp_path):
    f, n = world()
    pr = open_pr(f, "feature/mine", f"Fixes #{n}", sha="e" * 40, actor="bob")
    a3_agents.hold_run(f, REPO, "e" * 40, "feature/mine")
    state = _state(tmp_path, f)
    p = _run(["approve-runs", "--pr", str(pr), "--head-sha", "e" * 40, "--base-root", str(_base(tmp_path))],
             tmp_path, state, {names.VAR_SWITCH: "on"})
    assert p.returncode == 1 and "approved=false" in p.stdout and "reason=not_agent_pr" in p.stdout


def test_cli_assign_with_engine_runner_is_a_configuration_error(tmp_path):
    f, n = world()
    state = _state(tmp_path, f)
    p = _run(["assign", "--issue", str(n)], tmp_path, state, {names.VAR_SWITCH: "on"},
             settings_text=SETTINGS_TEXT.replace("cloud-agent", "runner"))
    assert p.returncode == 3 and "not cloud-agent" in p.stderr
    assert not json.loads(state.read_text())["repos"][REPO].get("agents")


# ---------------------------------------------------------------- templates


TPL = HARNESS / "templates" / "copilot"


def test_setup_steps_template_is_a_read_only_job_named_as_github_needs():
    wf = yaml.safe_load((TPL / "copilot-setup-steps.yml").read_text())
    assert list(wf["jobs"]) == ["copilot-setup-steps"]
    job = wf["jobs"]["copilot-setup-steps"]
    assert wf["permissions"] == {"contents": "read"} and job["permissions"] == {"contents": "read"}
    text = (TPL / "copilot-setup-steps.yml").read_text()
    assert "secrets." not in text and "pull_request_target" not in text
    for uses in re.findall(r"uses:\s*(\S+)", text):
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", uses), uses
    assert job["steps"][0]["with"]["persist-credentials"] is False


def test_agent_profile_template_is_the_profile_the_engine_names():
    text = (TPL / "harness-self-improve.agent.md").read_text()
    m = re.match(r"---\n(.*?)\n---\n", text, re.S)
    front = yaml.safe_load(m.group(1))
    assert front["name"] == copilotapi.AGENT_PROFILE and front["description"]
    assert "model" not in front           # documented for IDEs only (C6): the model goes in the assignment call
    assert "never in the check" in text and "Fixes #" in text
