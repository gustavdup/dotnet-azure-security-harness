"""4.0.0-beta.6 SI-off readiness: a team that never switches self-improvement on sees no false alarm
and no noise.

- C1: a team's own workflow that opens pull requests with the job token (author github-actions[bot],
  no harness mark, no harness-si/ branch, no harness-si label) is not self-improvement activity while
  off. The harness App acting while off, and a job-token pull request that carries a harness sign,
  still are.
- C7: `status` and `doctor` show the self-improvement credentials as not needed while off and not
  enabled (no MISSING, no token date reminder).
Synthetic repo acme/app on the fake GitHub."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from test_400_sioff import W, _commit, later, run, world  # noqa: F401  (the fixture)

from harnesslib.selfimprove import ghfacts, health, names


def _team_pr(w, login=W.HARNESS, head="chore/bump-version", body="Bump the version", label=None):
    later(w, 30)
    w.switch("off")
    later(w, 1)
    pr = w.as_(login).request("POST", f"/repos/{W.REPO}/pulls", {
        "title": "Bump version", "head": head, "base": "main", "body": body})
    n = int(pr["number"])
    w.r["pulls"][str(n)]["commits"] = [_commit(w, login)]
    if label:
        w.label(n, label, by=login)
    return n


# ------------------------------------------------------------------ C1


def test_a_teams_own_job_token_pull_request_is_not_activity_while_off(world, monkeypatch):
    monkeypatch.setenv(ghfacts.WRITERS_ENV, W.APP)
    _team_pr(world)
    rc, r, found = run(world)
    assert rc == 0 and r.reason == health.OFF_REASON and not found


def test_a_teams_job_token_pull_request_with_later_pushes_is_not_activity(world, monkeypatch):
    monkeypatch.setenv(ghfacts.WRITERS_ENV, W.APP)
    n = _team_pr(world)
    later(world, 48)
    world.r["pulls"][str(n)]["commits"].append(_commit(world, W.HARNESS))
    rc, r, found = run(world)
    assert rc == 0 and r.reason == health.OFF_REASON and not found


def test_the_harness_app_opening_a_pull_request_while_off_still_fails(world, monkeypatch):
    monkeypatch.setenv(ghfacts.WRITERS_ENV, W.APP)
    n = _team_pr(world, login=W.APP)
    rc, r, _ = run(world)
    assert rc == 1 and r.reason == "activity_while_off" and f"agent pull request #{n} opened" in r.detail


@pytest.mark.parametrize("sign", ["branch", "label", "mark"])
def test_a_job_token_pull_request_with_a_harness_sign_still_fails(world, monkeypatch, sign):
    monkeypatch.setenv(ghfacts.WRITERS_ENV, W.APP)
    if sign == "branch":
        n = _team_pr(world, head=names.task_branch(7, "fix"))
    elif sign == "label":
        n = _team_pr(world, label=names.LABEL_TASK)
    else:
        n = _team_pr(world, head=names.task_branch(7, "fix"), body=names.MARK_PR.format(issue=7))
    rc, r, _ = run(world)
    assert rc == 1 and r.reason == "activity_while_off" and f"agent pull request #{n} opened" in r.detail


def test_a_job_token_pull_request_that_names_a_task_issue_still_fails(world, monkeypatch):
    monkeypatch.setenv(ghfacts.WRITERS_ENV, W.APP)
    t = world.task_issue()
    n = _team_pr(world, body=f"Fixes #{t}")
    rc, r, _ = run(world)
    assert rc == 1 and r.reason == "activity_while_off" and f"agent pull request #{n} opened" in r.detail


# ------------------------------------------------------------------ C7


def test_status_and_doctor_say_not_needed_while_off(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    for k in ("HARNESS_SI_FAKEGH", "GITHUB_REPOSITORY", "GH_API_TOKEN", names.VAR_SWITCH, "HARNESS_SETTINGS_DIR"):
        monkeypatch.delenv(k, raising=False)
    s = health.gather()
    assert s["switch"] == "off" and not s["enabled"]
    out = health.text(s)
    assert "MISSING" not in out and "credentials: not needed while off" in out
    assert health.cmd_status(SimpleNamespace(json=False, out="")) == 0
    assert health.cmd_doctor(SimpleNamespace(live=False)) == 0
    shown = capsys.readouterr().out
    assert "MISSING" not in shown
    assert "Claude subscription token" not in shown and names.VAR_CLAUDE_OAUTH_TOKEN_CREATED not in shown


def test_credentials_still_listed_when_enabled(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    for k in ("HARNESS_SI_FAKEGH", "GITHUB_REPOSITORY", "GH_API_TOKEN", names.VAR_SWITCH, "HARNESS_SETTINGS_DIR"):
        monkeypatch.delenv(k, raising=False)
    (tmp_path / ".harness").mkdir()
    (tmp_path / ".harness" / "self-improve.yml").write_text("enabled: true\n")
    out = health.text(health.gather())
    assert "MISSING" in out
