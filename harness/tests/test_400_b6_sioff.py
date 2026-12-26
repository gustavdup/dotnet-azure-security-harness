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

from datetime import timedelta
from types import SimpleNamespace

import pytest

from test_400_sioff import W, _commit, later, run, world  # noqa: F401  (the fixture)

from harnesslib.selfimprove import ghfacts, health, names
from harnesslib.selfimprove import gh as ghmod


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
    else:      # the mark alone: on a copilot/ branch, which is no sign by itself
        n = _team_pr(world, head="copilot/x", body=names.MARK_PR.format(issue=7))
    rc, r, _ = run(world)
    assert rc == 1 and r.reason == "activity_while_off" and f"agent pull request #{n} opened" in r.detail


def test_the_mark_on_a_plain_branch_is_no_sign(world, monkeypatch):
    """The mark counts only on a harness-si/ or copilot/ branch (ghfacts.pr_issue_number): on the record."""
    monkeypatch.setenv(ghfacts.WRITERS_ENV, W.APP)
    _team_pr(world, head="chore/x", body=names.MARK_PR.format(issue=7))
    rc, r, found = run(world)
    assert rc == 0 and r.reason == health.OFF_REASON and not found


class _IssueReadFails(ghmod._Base):
    """GitHub answers `status` when one issue is read; everything else as the fake answers."""

    def __init__(self, inner, number: int, status: int):
        self.inner, self.number, self.status = inner, number, status

    def now(self):
        return self.inner.now()

    def request(self, method, path, body=None, params=None, headers=None):
        if method == "GET" and path.endswith(f"/issues/{self.number}"):
            raise ghmod.GitHubError(self.status, "planted", path)
        return self.inner.request(method, path, body, params, headers)

    def paginate(self, path, params=None, max_pages=10):
        return self.inner.paginate(path, params, max_pages=max_pages)


@pytest.mark.parametrize("status", [403, 500, 0])
def test_a_named_issue_that_cannot_be_read_is_an_error_not_quiet(world, monkeypatch, status):
    """S4: an unread task issue is never taken as "names no task": HX-SELFIMPROVE ends ERROR."""
    monkeypatch.setenv(ghfacts.WRITERS_ENV, W.APP)
    t = world.task_issue()
    _team_pr(world, body=f"Fixes #{t}")
    real = health._client
    monkeypatch.setattr(health, "_client", lambda env: _IssueReadFails(real(env), t, status))
    rc, r, _ = run(world)
    assert rc == 2 and r.status == "ERROR" and r.reason == "github_unreadable"


def test_a_named_issue_that_does_not_exist_names_no_task(world, monkeypatch):
    monkeypatch.setenv(ghfacts.WRITERS_ENV, W.APP)
    _team_pr(world, body="Bump, see #999")
    rc, r, found = run(world)
    assert rc == 0 and r.reason == health.OFF_REASON and not found


def test_a_named_issue_that_was_deleted_names_no_task(world, monkeypatch):
    """GitHub answers 410 Gone for a deleted issue: like 404, it names no task (no false ERROR)."""
    monkeypatch.setenv(ghfacts.WRITERS_ENV, W.APP)
    t = world.task_issue()
    _team_pr(world, body=f"Follow-up to #{t}")
    real = health._client
    monkeypatch.setattr(health, "_client", lambda env: _IssueReadFails(real(env), t, 410))
    rc, r, found = run(world)
    assert rc == 0 and r.reason == health.OFF_REASON and not found


def test_misuse_still_counts_a_job_token_pull_request_merged_by_the_harness(world, monkeypatch):
    """N4: misuse() keeps the full writer set: a github-actions[bot] pull request on a copilot/ branch,
    no other sign, merged by a harness identity, is merge_by_harness."""
    monkeypatch.setenv(ghfacts.WRITERS_ENV, W.APP)
    pr = world.as_(W.HARNESS).request("POST", f"/repos/{W.REPO}/pulls", {
        "title": "Work", "head": "copilot/work", "base": "main", "body": "work"})["number"]
    world.r["pulls"][str(pr)].update(merged=True, merged_by={"login": W.APP, "type": "Bot"}, merged_at=world.fake.now())
    world.r["issues"][str(pr)]["state"] = "closed"
    later(world, 48)
    world.switch("off")
    world.r["variable_times"] = {names.VAR_SWITCH: ghfacts.iso(ghfacts.parse_time(world.fake.now()) - timedelta(hours=30))}
    rc, r, _ = run(world)
    assert rc == 1 and r.reason == "merge_by_harness" and f"#{pr} was merged by {W.APP}" in r.detail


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


def _off_status(**over) -> dict:
    s = health.gather({})
    s.update(over)
    return s


def test_an_unreadable_switch_keeps_the_full_credentials_output(monkeypatch, tmp_path):
    """S2: a switch that could not be read is not known to be off."""
    monkeypatch.chdir(tmp_path)
    for k in ("HARNESS_SI_FAKEGH", "GITHUB_REPOSITORY", "GH_API_TOKEN", names.VAR_SWITCH, "HARNESS_SETTINGS_DIR"):
        monkeypatch.delenv(k, raising=False)
    s = _off_status(switch_reason="switch_unreadable")
    assert not health.quiet_off(s)
    out = health.text(s)
    assert "MISSING" in out and "not needed while off" not in out and "Claude subscription token" in out


def test_unreadable_settings_keep_the_full_credentials_output_in_setup(tmp_path):
    """S2: setup's report shows the defaults (enabled: false) when the settings file could not be
    fetched; with the switch on that must not read as "not needed while off"."""
    import test_400_z2_setup  # noqa: F401  (puts harness/azure/lib on the path)
    import selfimprove_setup as SIS
    d = tmp_path / "d"
    d.mkdir()
    (d / f"{names.SETTINGS_FILE}.unreadable").write_text("")
    (d / "switch").write_text("on\n")
    text, problems, _c = SIS.report(d, "o/app")
    out = "\n".join(text)
    assert "not needed while off" not in out and "MISSING" in out, out
    assert any("could not be read from the default branch" in p for p in problems)


def test_readable_default_settings_with_the_switch_off_are_quiet_in_setup(tmp_path):
    import test_400_z2_setup  # noqa: F401
    import selfimprove_setup as SIS
    d = tmp_path / "d"
    d.mkdir()
    text, _p, _c = SIS.report(d, "o/app")
    out = "\n".join(text)
    assert "credentials: not needed while off" in out and "MISSING" not in out, out
