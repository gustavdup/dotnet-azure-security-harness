"""4.0.0 FXR4-E, SI-5: switching self-improvement off stops a run already in progress.

Live finding (scenario D14): GitHub fixes the `vars` context when a workflow run starts. The push job
of a run started 41 s after the owner switched off still had HARNESS_SELF_IMPROVE=on in every step and
wrote to GitHub. The fix: every job that calls the AI or writes (si-roles, si-code, si-review,
si-push, si-assign) first reads the switch now (`self-improve switch --live`, through the reader
token HARNESS_SI_VARS_TOKEN) and runs its AI call and writes only when that says on; the writer steps
get the token too, so their check before each write reads it now. Without the token the job says so
and how to stop the run (gh run cancel)."""
from __future__ import annotations

import argparse
import dataclasses
from pathlib import Path

import pytest
import yaml

from harnesslib.selfimprove import cli, config, names
from harnesslib.selfimprove import gh as ghmod

REPO = "o/app"
ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github/workflows/self-improve.yml"


class Http(ghmod.HttpGitHub):
    """The reader token's view of api.github.com: the variable as the owner set it now."""
    value = "off"
    status = 200
    seen: list = []

    def __init__(self, token, read_only=False):   # noqa: no network
        self.token, self.read_only = token, read_only

    def request(self, method, path, body=None, params=None, headers=None):
        Http.seen.append((self.token, self.read_only, method, path))
        if Http.status != 200:
            raise ghmod.GitHubError(Http.status, "Bad credentials", path)
        return {"name": path.rsplit("/", 1)[-1], "value": Http.value}


@pytest.fixture
def job(monkeypatch, tmp_path):
    """A GitHub Actions job whose run started with the switch on."""
    for k in ("GITHUB_OUTPUT", "GITHUB_ENV", ghmod.VARS_TOKEN_ENV, ghmod.FAKE_ENV):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_REPOSITORY", REPO)
    monkeypatch.setenv("GITHUB_RUN_ID", "51213000001")
    monkeypatch.setenv(names.VAR_SWITCH, "on")
    out, env = tmp_path / "out", tmp_path / "env"
    out.write_text(""), env.write_text("")
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("GITHUB_ENV", str(env))
    monkeypatch.setattr(cli, "_settings", lambda: dataclasses.replace(config.load(None), enabled=True))
    monkeypatch.setattr(ghmod, "HttpGitHub", Http)
    Http.value, Http.status, Http.seen = "off", 200, []
    return out, env


def _live():
    return cli.cmd_switch(argparse.Namespace(github_output=True, live=True))


def test_switched_off_after_the_run_started_stops_the_job(job, monkeypatch, capsys):
    out, env = job
    monkeypatch.setenv(ghmod.VARS_TOKEN_ENV, "reader")
    assert _live() == 0
    assert "enabled=off" in out.read_text() and "source=live" in out.read_text()
    assert f"{names.VAR_SWITCH}=off" in env.read_text()          # the job's later commands see off too
    assert Http.seen == [("reader", True, "GET", f"/repos/{REPO}/actions/variables/{names.VAR_SWITCH}")]
    assert "this job stops here" in capsys.readouterr().out


def test_still_on_now_goes_on(job, monkeypatch):
    out, env = job
    monkeypatch.setenv(ghmod.VARS_TOKEN_ENV, "reader")
    Http.value = "on"
    assert _live() == 0
    assert "enabled=on" in out.read_text() and env.read_text() == ""


def test_a_failed_live_read_is_red_and_says_nothing_is_written(job, monkeypatch, capsys):
    out, _env = job
    monkeypatch.setenv(ghmod.VARS_TOKEN_ENV, "reader")
    Http.status = 401
    assert _live() == cli.EXIT_ERROR
    assert "enabled=" not in out.read_text()          # the job's AI and write steps never run
    assert "writes nothing" in capsys.readouterr().err


def test_no_reader_token_uses_the_run_start_value_and_says_how_to_stop_the_run(job, capsys):
    out, _env = job
    assert _live() == 0
    assert "enabled=on" in out.read_text() and "source=run-start" in out.read_text()
    text = capsys.readouterr().out
    assert "gh run cancel 51213000001 --repo o/app" in text and ghmod.VARS_TOKEN_ENV in text
    assert Http.seen == []


def test_the_write_check_reads_the_switch_now_with_the_token(job, monkeypatch):
    """Every write of the writer jobs goes through GuardedGitHub, whose check is config.require_live:
    with the token in the step's env it reads the variable now, whatever the run started with."""
    monkeypatch.setenv(ghmod.VARS_TOKEN_ENV, "reader")
    import os
    with pytest.raises(config.SwitchedOff):
        config.require_live(Http("job"), REPO, dict(os.environ), dataclasses.replace(config.load(None), enabled=True))
    writes = []

    class Job(Http):
        def request(self, method, path, body=None, params=None, headers=None):
            writes.append((method, path))
            return {}
    guarded = ghmod.GuardedGitHub(Job("app"), lambda: config.require_live(None, REPO, dict(os.environ),
                                                                         dataclasses.replace(config.load(None), enabled=True)))
    with pytest.raises(config.SwitchedOff):
        guarded.request("POST", f"/repos/{REPO}/git/refs", {"ref": "refs/heads/harness-si/1-x", "sha": "a" * 40})
    assert writes == []


# ------------------------------------------------------------------------------- the workflow wiring


def _wf():
    return yaml.safe_load(WF.read_text())


LIVE_JOBS = {"si-roles": "ai-role.sh", "si-code": "self-improve code", "si-review": "ai-role.sh",
             "si-push": "self-improve push", "si-assign": "self-improve assign"}


@pytest.mark.parametrize("jname", sorted(LIVE_JOBS))
def test_each_ai_or_push_job_reads_the_switch_first_and_gates_its_work_on_it(jname):
    job = _wf()["jobs"][jname]
    steps = job["steps"]
    live = [i for i, s in enumerate(steps) if s.get("id") == "live"]
    assert len(live) == 1, jname
    st = steps[live[0]]
    assert "self-improve switch --live --github-output" in st["run"]
    assert st["env"] == {names.SECRET_VARS_TOKEN: "${{ secrets.HARNESS_SI_VARS_TOKEN }}"}
    work = [i for i, s in enumerate(steps) if LIVE_JOBS[jname] in str(s.get("run", ""))]
    assert work and all(i > live[0] for i in work), jname
    for i in work:
        assert "steps.live.outputs.enabled == 'on'" in str(steps[i].get("if", "")), (jname, steps[i].get("name"))
    # Nothing that can start or write before the live read: no AI step, no App or agent token.
    for s in steps[:live[0]]:
        assert "create-github-app-token" not in str(s.get("uses", "")) and "ai-role" not in str(s.get("run", ""))
    # The reader token never reaches the job env, nor an AI step.
    assert names.SECRET_VARS_TOKEN not in yaml.safe_dump(job.get("env") or {})
    if jname in ("si-roles", "si-code", "si-review"):
        for i in work:
            assert names.SECRET_VARS_TOKEN not in yaml.safe_dump(steps[i].get("env") or {})


def test_si_code_hand_over_does_not_run_when_the_switch_is_off():
    steps = _wf()["jobs"]["si-code"]["steps"]
    hand = [s for s in steps if str(s.get("name", "")).startswith("Hand-over facts")][0]
    parent = [s for s in steps if s.get("id") == "parent"][0]
    for s in (hand, parent):
        assert "steps.live.outputs.enabled == 'on'" in s["if"]


def test_si_push_mints_no_app_token_and_writes_nothing_when_off():
    steps = _wf()["jobs"]["si-push"]["steps"]
    for s in steps:
        if "create-github-app-token" in str(s.get("uses", "")) or "self-improve push" in str(s.get("run", "")):
            assert "steps.live.outputs.enabled == 'on'" in s["if"], s.get("name")
        if "self-improve push" in str(s.get("run", "")):
            assert s["env"][names.SECRET_VARS_TOKEN] == "${{ secrets.HARNESS_SI_VARS_TOKEN }}"


def test_si_roles_result_step_is_not_red_when_the_roles_were_skipped_for_off():
    steps = _wf()["jobs"]["si-roles"]["steps"]
    result = [s for s in steps if s.get("name") == "Result"][0]
    assert "steps.live.outputs.enabled == 'on'" in result["if"]


@pytest.mark.parametrize("cmd", ["self-improve publish", "self-improve apply-review", "self-improve judge",
                                 "self-improve approve-runs"])
def test_writer_steps_read_the_switch_now_before_each_write(cmd):
    jobs = _wf()["jobs"]
    hits = [s for j in jobs.values() for s in j.get("steps") or [] if cmd in str(s.get("run", ""))]
    assert len(hits) == 1
    assert hits[0]["env"][names.SECRET_VARS_TOKEN] == "${{ secrets.HARNESS_SI_VARS_TOKEN }}"


def test_the_secret_is_declared_and_every_caller_passes_it_by_name():
    on = _wf().get("on") or _wf()[True]
    assert on["workflow_call"]["secrets"][names.SECRET_VARS_TOKEN] == {"required": False}
    for f in (ROOT / "harness/templates/caller/self-improve.yml", ROOT / "harness/templates/caller/self-improve-pr.yml",
              ROOT / ".github/workflows/self-improve-pr.yml"):
        text = f.read_text()
        assert f"{names.SECRET_VARS_TOKEN}: ${{{{ secrets.{names.SECRET_VARS_TOKEN} }}}}" in text, f
    assert names.SECRET_VARS_TOKEN == ghmod.VARS_TOKEN_ENV and names.SECRET_VARS_TOKEN in names.SECRETS
