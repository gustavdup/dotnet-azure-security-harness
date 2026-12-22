"""4.0.0 fix group FX-R1a: SI-2, GATE-2 and GATE-8 (one root cause). A workflow token gets 403 from
GET /repos/{repo}/actions/variables/{name} (proven live on a test repo with actions: read), and
actions/create-github-app-token cannot ask for Variables. So:
- in a GitHub Actions job a variable comes from the job's environment (the `vars` context), and the
  job token is never used for it;
- a live read happens only through a token that can read variables (HARNESS_SI_VARS_TOKEN) or,
  outside Actions (the fake); a live read that fails stops every write and is red (exit 2), never "off and
  green";
- the agent logins (go-ahead, manual requests, HX-SELFIMPROVE) come from the job's environment."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from harnesslib.selfimprove import config, controller, goahead, health, issues, names
from harnesslib.selfimprove import gh as ghmod
from harnesslib.selfimprove.engines import cloud_agent

REPO = "o/app"
ROOT = Path(__file__).resolve().parents[2]


class Stub(ghmod.HttpGitHub):
    """api.github.com as the workflow token sees it: 403 on the variables API; records every call."""

    def __init__(self, status: int = 403, value: str = "on"):    # noqa: super() not called: no network
        self.status, self.value, self.calls = status, value, []

    def request(self, method, path, body=None, params=None, headers=None):
        self.calls.append((method, path))
        if "/actions/variables" in path:
            if self.status != 200:
                raise ghmod.GitHubError(self.status, "Resource not accessible by integration", path)
            return {"name": path.rsplit("/", 1)[-1], "value": self.value}
        return {}

    def paginate(self, path, params=None, key=None, max_pages=10):
        self.calls.append(("GET", path))
        return iter(())

    def variable_calls(self):
        return [c for c in self.calls if "/actions/variables" in c[1]]


ACTIONS = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPO}
OFFLINE = {"GITHUB_REPOSITORY": REPO, ghmod.FAKE_ENV: "/nonexistent/state.json"}


def _settings():
    return config.load(None)


# ------------------------------------------------------------------------------- the value source


def test_in_actions_the_value_comes_from_the_job_env_and_the_token_is_never_used():
    gh = Stub()
    assert ghmod.live_variable(gh, REPO, names.VAR_SWITCH, {**ACTIONS, names.VAR_SWITCH: "on"}) == "on"
    with pytest.raises(ghmod.GitHubError):              # not passed by the workflow: unknown, never "unset" (SIGATE2-6)
        ghmod.live_variable(gh, REPO, names.VAR_SWITCH, dict(ACTIONS))
    assert gh.variable_calls() == []


def test_offline_the_fake_is_read_live_and_a_403_raises():
    with pytest.raises(ghmod.GitHubError) as e:
        ghmod.live_variable(Stub(403), REPO, names.VAR_SWITCH, OFFLINE)
    assert e.value.status == 403
    assert ghmod.live_variable(Stub(200, "off"), REPO, names.VAR_SWITCH, OFFLINE) == "off"


def test_a_reader_token_is_used_for_the_live_read(monkeypatch):
    seen = {}

    class Http(Stub):
        def __init__(self, token, read_only=False):
            super().__init__(403)
            seen["token"], seen["read_only"] = token, read_only
    monkeypatch.setattr(ghmod, "HttpGitHub", Http)
    job = Stub()
    env = {**ACTIONS, ghmod.VARS_TOKEN_ENV: "t0ken", names.VAR_SWITCH: "on"}
    with pytest.raises(ghmod.GitHubError):
        ghmod.live_variable(job, REPO, names.VAR_SWITCH, env)
    assert seen == {"token": "t0ken", "read_only": True} and job.variable_calls() == []


def test_in_actions_a_fake_or_stub_client_is_still_read_through():
    class Fake:
        def request(self, method, path, body=None, params=None, headers=None):
            return {"value": "on"}
    assert ghmod.live_variable(Fake(), REPO, names.VAR_SWITCH, dict(ACTIONS)) == "on"


def test_job_variable_prefers_the_env_even_offline():
    gh = Stub(403)
    assert ghmod.job_variable(gh, REPO, names.VAR_AGENT_LOGINS, {**OFFLINE, names.VAR_AGENT_LOGINS: "bot-a"}) == "bot-a"
    assert gh.variable_calls() == []


# ------------------------------------------------------------------------------- unreadable is red


def test_unreadable_is_a_github_error_not_switched_off():
    assert issubclass(ghmod.SwitchUnreadable, ghmod.GitHubError)
    assert not issubclass(ghmod.SwitchUnreadable, config.SwitchedOff)
    with pytest.raises(ghmod.SwitchUnreadable, match="HARNESS_SELF_IMPROVE could not be read live"):
        config.require_on({}, None, live_error=True)
    with pytest.raises(ghmod.SwitchUnreadable, match="HARNESS_FINDING_ISSUES"):
        config.require_finding_issues_on({}, live_error=True)


def test_require_live_on_403_raises_unreadable_and_on_env_passes():
    s = _settings()
    with pytest.raises(ghmod.SwitchUnreadable, match="GitHub 403"):
        config.require_live(Stub(403), REPO, {**OFFLINE, names.VAR_SWITCH: "on"}, None)
    config.require_live(Stub(403), REPO, {**ACTIONS, names.VAR_SWITCH: "on"}, None)      # job env: no API call
    with pytest.raises(config.SwitchedOff):
        config.require_live(Stub(403), REPO, {**ACTIONS, names.VAR_SWITCH: "off"}, s)


def _writer(monkeypatch, gh, env):
    monkeypatch.setattr(ghmod, "client", lambda e=None, *a, **k: gh)
    return issues.writer(_settings(), REPO, env=env, finding_issues=True)


def test_gate8_finding_issues_write_with_an_unreadable_switch_exits_2(monkeypatch, capsys):
    gh = Stub(403)
    w = _writer(monkeypatch, gh, {**OFFLINE, names.VAR_FINDING_ISSUES: "on"})
    rc = issues.run_command("finding-issues", lambda: w.request("POST", f"/repos/{REPO}/issues", {"title": "x"}))
    assert rc == 2 and "could not be read live" in capsys.readouterr().err
    assert ("POST", f"/repos/{REPO}/issues") not in gh.calls                    # nothing written


def test_gate8_in_actions_the_job_env_value_lets_the_write_through(monkeypatch):
    gh = Stub(403)
    w = _writer(monkeypatch, gh, {**ACTIONS, names.VAR_FINDING_ISSUES: "on"})
    assert issues.run_command("finding-issues", lambda: w.request("POST", f"/repos/{REPO}/issues", {"title": "x"})) == 0
    assert ("POST", f"/repos/{REPO}/issues") in gh.calls and gh.variable_calls() == []


def test_gate8_off_in_the_job_env_stops_before_the_write_and_says_off(monkeypatch, capsys):
    gh = Stub(403)
    w = _writer(monkeypatch, gh, {**ACTIONS, names.VAR_FINDING_ISSUES: ""})
    assert issues.run_command("finding-issues", lambda: w.request("POST", f"/repos/{REPO}/issues", {"title": "x"})) == 0
    assert "off" in capsys.readouterr().out and ("POST", f"/repos/{REPO}/issues") not in gh.calls


def test_the_nightly_finding_issues_job_passes_its_switch_from_vars():
    import yaml
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "repo-nightly.yml").read_text())
    job = wf["jobs"]["finding-issues"]
    assert job["env"][names.VAR_FINDING_ISSUES] == "${{ vars.HARNESS_FINDING_ISSUES }}"
    hits = 0
    for s in wf["jobs"]["estate"]["steps"]:
        if "self-improve health" in str(s.get("run", "")) or "self-improve status" in str(s.get("run", "")):
            hits += 1
            assert s["env"][names.VAR_SWITCH] == "${{ vars.HARNESS_SELF_IMPROVE }}", s.get("name")
            assert s["env"][names.VAR_AGENT_LOGINS] == "${{ vars.HARNESS_AGENT_LOGINS }}", s.get("name")
    assert hits == 2


def test_controller_check_switch_unreadable_reaches_the_command_as_exit_2(monkeypatch):
    step = controller.Step(repo=REPO, settings=_settings(), reader=Stub(403), gh=None,
                           env={**OFFLINE, names.VAR_SWITCH: "on"}, now=datetime.now(timezone.utc), writers=frozenset())
    with pytest.raises(ghmod.SwitchUnreadable):
        step.check_switch()
    monkeypatch.setattr(controller, "_decide", lambda st, n, out: st.check_switch())
    with pytest.raises(ghmod.SwitchUnreadable):           # never turned into a quiet "switched off" answer
        controller.decide(step, 5)
    monkeypatch.setattr(controller.Step, "from_env", classmethod(lambda cls, *a, **k: step))
    import argparse
    assert controller.cmd_decide(argparse.Namespace(issue=5, out="")) == controller.EXIT_ERROR


def test_cloud_agent_writer_with_an_unreadable_switch_raises_unreadable(monkeypatch):
    monkeypatch.setattr(ghmod, "client", lambda env=None, token_env=ghmod.TOKEN_ENV, read_only=False: Stub(403))
    _reader, writer = cloud_agent._clients({**OFFLINE, names.VAR_SWITCH: "on"}, REPO, _settings())
    with pytest.raises(ghmod.SwitchUnreadable):
        writer.request("POST", f"/repos/{REPO}/issues/1/comments", {"body": "x"})


# ------------------------------------------------------------------------------- the agent logins (GATE-2)


def test_gate2_go_ahead_agent_logins_come_from_the_step_env(monkeypatch):
    monkeypatch.setenv(names.VAR_AGENT_LOGINS, "copilot-swe-agent, harness-app[bot]")
    gh = Stub(403)
    assert goahead.agent_logins(gh, REPO) == {"copilot-swe-agent", "harness-app[bot]"}
    assert gh.variable_calls() == []


def test_gate2_the_gate_passes_the_agent_logins_to_hx_botpr():
    import yaml
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "pr-gate.yml").read_text())
    for s in wf["jobs"]["policy"]["steps"]:
        if "botpr --base-ref" in str(s.get("run", "")):
            assert s["env"][names.VAR_AGENT_LOGINS] == "${{ vars.HARNESS_AGENT_LOGINS }}", s.get("name")


def test_hx_selfimprove_agent_logins_from_env_never_403(monkeypatch):
    gh = Stub(403)
    assert health._agent_logins(gh, REPO, {**ACTIONS, names.VAR_AGENT_LOGINS: "bot-a bot-b"}) == {"bot-a", "bot-b"}
    assert gh.variable_calls() == []


def test_health_switch_from_the_job_env_in_actions():
    s = health.gather({**ACTIONS, names.VAR_SWITCH: "on"}, _settings(), client=Stub(403))
    assert s["switch_reason"] != "switch_unreadable"


def test_health_switch_unreadable_offline_is_reported_with_the_right_reason():
    s = health.gather({**OFFLINE, names.VAR_SWITCH: "on"}, _settings(), client=Stub(403))
    assert s["switch_reason"] == "switch_unreadable"
    found = health.problems(s, _settings(), {})
    assert any("could not be read live" in p and "actions: read" not in p for p in found)


def test_every_job_that_reads_the_token_date_gets_it_from_vars():
    """health.claude_token reads the date from the job's environment inside Actions."""
    import re
    root = Path(__file__).resolve().parents[2] / ".github" / "workflows"
    for wf in ("repo-nightly.yml", "self-improve.yml"):
        text = (root / wf).read_text()
        for m in re.finditer(r"python -m harnesslib self-improve (health|status)", text):
            block = text[max(0, text.rfind("- name:", 0, m.start())):m.start()]
            assert "HARNESS_SI_CLAUDE_OAUTH_TOKEN_CREATED: ${{ vars.HARNESS_SI_CLAUDE_OAUTH_TOKEN_CREATED }}" in block, (wf, block[:80])
