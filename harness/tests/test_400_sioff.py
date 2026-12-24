"""4.0.0 SI-off quiet (si-off readiness PR-1): switching self-improvement off leaves nothing broken
or noisy.

- B5: the nightly's job token gets 403 on the variables API, so HX-SELFIMPROVE finds when the switch
  went off from the self-improvement runs (the end of the newest run that saw it on). The first
  nightly after a switch-off does not report the work done while it was on, and harness work after
  that run still fails.
- B5b: a person's pull request that names a task issue, and a person's commit on a leftover agent
  pull request, are not agent activity.
- B6: merge_by_harness looks back MERGE_WINDOW_DAYS only.
- B7: `self-improve doctor` exits 0 while off and not enabled.
- B8: while off, the status and the HX-SELFIMPROVE detail count what is left open; the docs have the
  switch-off checklist.
Synthetic repo acme/app on the fake GitHub."""
from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
import si_c1_world as W  # noqa: E402

from harnesslib import result  # noqa: E402
from harnesslib.selfimprove import controller, ghfacts, health, names  # noqa: E402
from harnesslib.selfimprove import gh as ghmod  # noqa: E402

SI_DOC = HARNESS / "docs" / "SELF-IMPROVEMENT.md"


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
    for k in ("GITHUB_ACTIONS", names.VAR_SWITCH, names.VAR_APP_ID, names.SECRET_APP_PRIVATE_KEY,
              names.VAR_AGENT_LOGINS, ghfacts.WRITERS_ENV):
        monkeypatch.delenv(k, raising=False)
    w.tmp = tmp_path
    return w


class JobToken(ghmod._Base):
    """The nightly's job token: GitHub answers 403 on the variables API, whatever its scopes."""

    def __init__(self, inner):
        self.inner = inner

    def now(self):
        return self.inner.now()

    def request(self, method, path, body=None, params=None, headers=None):
        if "/actions/variables/" in path:
            raise ghmod.GitHubError(403, "Resource not accessible by integration", path)
        return self.inner.request(method, path, body, params, headers)


@pytest.fixture
def job_token(monkeypatch):
    """As the nightly runs it: HARNESS_AGENT_LOGINS from `vars` in the job's environment."""
    monkeypatch.setenv(names.VAR_AGENT_LOGINS, "")
    real = health._client
    monkeypatch.setattr(health, "_client", lambda env: JobToken(real(env)))


def now(w) -> datetime:
    return ghfacts.parse_time(w.fake.now())


def later(w, hours: float):
    w.fake.tick(int(hours * 3600))


SWITCH_OK = [{"name": "si-switch", "conclusion": "success"}]


def si_run(w, conclusion="success", minutes=5, status="completed", wf="self-improve.yml", jobs=None, attempt=1):
    """A self-improvement run created now, ending `minutes` later (skipped: the switch was off). A run
    that succeeded or is in progress has a successful si-switch job unless `jobs` says otherwise."""
    a = w.r.setdefault("actions", {"runs": {}, "jobs": {}})
    rid = w.fake.new_id()
    if jobs is None:
        jobs = SWITCH_OK if conclusion in ("success", "failure", None) else []
    a.setdefault("jobs", {})[str(rid)] = list(jobs)
    start = now(w)
    a["runs"][str(rid)] = {"id": rid, "workflow_id": 99 if wf == "self-improve.yml" else 98,
                           "path": f".github/workflows/{wf}", "event": "workflow_run", "status": status,
                           "conclusion": conclusion, "created_at": ghfacts.iso(start), "run_attempt": attempt,
                           "updated_at": ghfacts.iso(start + timedelta(minutes=minutes))}
    return rid


def off(w):
    """Switched off; the variable's time is never read (the job token gets 403)."""
    w.switch("off")


def run(w, nightly=True):
    w.fake.save()
    rc = health.cmd_health(SimpleNamespace(nightly=nightly))
    r = result.read(result.path_for(w.tmp / "results", health.CHECK_ID))
    return rc, r, result.read_findings(w.tmp / "findings", health.CHECK_ID)


def work_while_on(w) -> int:
    """A run with the switch on: it opens a task, starts it, labels it working and opens the agent
    pull request, all inside the run."""
    si_run(w, minutes=10)
    n = w.task_issue()
    controller.decide(w.step(), n)
    w.label(n, names.LABEL_WORKING, by=W.HARNESS)
    w.agent_pr(n)
    return n


# ------------------------------------------------------------------ B5: the first nightly after switch-off


def test_without_a_switch_time_the_work_done_while_on_fails_as_it_did(world, job_token):
    """The problem being fixed: no variable time and no runs, so the full 26 hours are watched and the
    work done while still on is reported (the first nightly after switch-off FAILed and sent SI-2)."""
    work_while_on(world)
    world.r["actions"]["runs"].clear()
    later(world, 2)
    off(world)
    later(world, 6)
    rc, r, found = run(world)
    assert rc == 1 and r.reason == "activity_while_off" and found


def test_first_nightly_after_switch_off_with_the_job_token_is_quiet(world, job_token):
    work_while_on(world)
    later(world, 2)
    off(world)
    later(world, 6)                      # the nightly: no skipped run yet (a quiet repo)
    rc, r, found = run(world)
    assert rc == 0 and r.status == "NOT_RUN" and r.reason == health.OFF_REASON and not found


def test_first_nightly_after_switch_off_with_skipped_runs_is_quiet(world, job_token):
    work_while_on(world)
    later(world, 2)
    off(world)
    si_run(world, conclusion="skipped", minutes=0)
    later(world, 3)
    si_run(world, conclusion="skipped", minutes=0, wf=health.SI_PR_WORKFLOW)
    later(world, 3)
    rc, r, found = run(world)
    assert rc == 0 and r.reason == health.OFF_REASON and not found


def test_harness_work_after_the_last_run_that_saw_on_still_fails(world, job_token, monkeypatch):
    n = work_while_on(world)
    later(world, 2)
    off(world)
    later(world, 1)
    monkeypatch.setenv(ghfacts.WRITERS_ENV, W.APP)
    world.label(n, names.LABEL_GO_AHEAD, by=W.APP)              # a harness identity, with no run
    later(world, 1)
    rc, r, found = run(world)
    assert rc == 1 and r.reason == "activity_while_off" and found
    assert f"label {names.LABEL_GO_AHEAD} added by {W.APP}" in r.detail
    assert "task issue #" not in r.detail and "agent pull request #" not in r.detail   # the work while on is not


def test_a_task_issue_opened_after_the_last_run_that_saw_on_fails(world, job_token):
    work_while_on(world)
    later(world, 2)
    off(world)
    si_run(world, conclusion="skipped", minutes=0)
    later(world, 1)
    n = world.task_issue("repo-config")
    rc, r, _ = run(world)
    assert rc == 1 and r.reason == "activity_while_off" and f"task issue #{n} opened" in r.detail


@pytest.mark.parametrize("conclusion,status", [("startup_failure", "completed"), ("action_required", "completed"),
                                               ("skipped", "completed"), ("cancelled", "completed"),
                                               (None, "queued"), (None, "waiting"), (None, "pending")])
def test_runs_whose_jobs_never_ran_are_not_a_switch_read(world, job_token, conclusion, status, monkeypatch):
    """Blocked, held, skipped, a pending run replaced in its group (cancelled, no job ran), and a run
    still queued: none read the switch, so none moves the boundary past the harness's label."""
    n = work_while_on(world)
    later(world, 2)
    off(world)
    monkeypatch.setenv(ghfacts.WRITERS_ENV, W.APP)
    world.label(n, names.LABEL_GO_AHEAD, by=W.APP)
    later(world, 1)
    si_run(world, conclusion=conclusion, status=status, minutes=30, jobs=[])  # after the label: still not "on"
    later(world, 1)
    rc, r, _ = run(world)
    assert rc == 1 and r.reason == "activity_while_off" and names.LABEL_GO_AHEAD in r.detail


def test_a_run_cancelled_by_a_person_after_switching_off_saw_on(world, job_token):
    """The docs say: switch off, then `gh run cancel` the run in progress. Its switch job succeeded, so
    what it wrote before the cancel is work done while on, not activity while off."""
    world.switch("on")
    si_run(world, conclusion="cancelled", minutes=20,
           jobs=[{"name": "si-switch", "conclusion": "success"}, {"name": "si-decide", "conclusion": "cancelled"}])
    n = world.task_issue()
    controller.decide(world.step(), n)
    world.label(n, names.LABEL_WORKING, by=W.HARNESS)
    later(world, 2)
    off(world)
    later(world, 6)
    rc, r, found = run(world)
    assert rc == 0 and r.reason == health.OFF_REASON and not found


def test_a_run_whose_switch_job_did_not_succeed_is_not_on(world, job_token, monkeypatch):
    """A caller that dropped its own `if:` on the switch: the run concludes success with every inner
    job skipped. Without a successful si-switch it read nothing, so it does not hide the label."""
    n = work_while_on(world)
    later(world, 2)
    off(world)
    monkeypatch.setenv(ghfacts.WRITERS_ENV, W.APP)
    world.label(n, names.LABEL_GO_AHEAD, by=W.APP)
    later(world, 1)
    si_run(world, conclusion="success", minutes=1, jobs=[{"name": "harness / si-switch", "conclusion": "skipped"}])
    later(world, 1)
    rc, r, _ = run(world)
    assert rc == 1 and r.reason == "activity_while_off" and names.LABEL_GO_AHEAD in r.detail


def test_a_rerun_of_an_old_run_after_switch_off_does_not_move_the_boundary(world, job_token, monkeypatch):
    """Re-running an old run's failed jobs keeps its successful si-switch and moves updated_at past the
    switch-off. Only a first attempt counts, so the label after the switch-off is still reported."""
    n = work_while_on(world)
    old = si_run(world, conclusion="failure", minutes=1)
    later(world, 2)
    off(world)
    monkeypatch.setenv(ghfacts.WRITERS_ENV, W.APP)
    world.label(n, names.LABEL_GO_AHEAD, by=W.APP)
    later(world, 1)
    run_ = world.r["actions"]["runs"][str(old)]
    run_.update(run_attempt=2, conclusion="success", updated_at=world.fake.now())   # the re-run ends now
    later(world, 1)
    rc, r, _ = run(world)
    assert rc == 1 and r.reason == "activity_while_off" and names.LABEL_GO_AHEAD in r.detail


class Runs:
    """A job token with workflow runs only (unit tests of last_on_run_end)."""

    def __init__(self, runs: dict, jobs: dict | None = None):
        self.runs, self.jobs = runs, jobs or {}

    def request(self, method, path, body=None, params=None, headers=None):
        if path.endswith("/jobs"):
            rid = path.rsplit("/", 2)[-2]
            run = next((x for v in self.runs.values() for x in v if str(x["id"]) == rid), {})
            default = SWITCH_OK if run.get("conclusion") in ("success", None) else []
            return {"jobs": self.jobs.get(rid, default)}
        if "/actions/workflows/" not in path:
            raise ghmod.GitHubError(403, "Resource not accessible by integration", path)
        wf = path.rsplit("/", 2)[-2]
        if wf not in self.runs:
            raise ghmod.GitHubError(404, "Not Found", path)
        return {"workflow_runs": self.runs[wf] if (params or {}).get("page", 1) == 1 else []}


T = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)


_IDS = iter(range(1000, 100000))


def _r(created_h, ended_h, conclusion="success", status="completed", rid=None, attempt=1):
    return {"id": rid or next(_IDS), "run_attempt": attempt, "created_at": ghfacts.iso(T + timedelta(hours=created_h)), "updated_at": ghfacts.iso(T + timedelta(hours=ended_h)),
            "conclusion": conclusion, "status": status}


def test_overlapping_runs_take_the_latest_end_and_both_workflows_count():
    since = T - timedelta(hours=26)
    c = Runs({"self-improve.yml": [_r(-1, -0.9), _r(-3, -0.5)], health.SI_PR_WORKFLOW: [_r(-2, -1.5)]})
    assert health.last_on_run_end(c, W.REPO, since, T) == T - timedelta(hours=0.5)
    c = Runs({"self-improve.yml": [_r(-5, -4.9)], health.SI_PR_WORKFLOW: [_r(-2, -1.5)]})
    assert health.last_on_run_end(c, W.REPO, since, T) == T - timedelta(hours=1.5)
    assert health.watch_since(c, W.REPO, T) == T - timedelta(hours=1.5)


def test_a_run_in_progress_counts_as_ending_now_and_no_run_keeps_the_full_window():
    since = T - timedelta(hours=26)
    busy = Runs({"self-improve.yml": [_r(-0.2, -0.1, conclusion=None, status="in_progress")]})
    assert health.last_on_run_end(busy, W.REPO, since, T) == T
    queued = Runs({"self-improve.yml": [_r(-0.2, -0.1, conclusion=None, status="queued"), _r(-3, -2.5)]})
    assert health.last_on_run_end(queued, W.REPO, since, T) == T - timedelta(hours=2.5)
    none = Runs({"self-improve.yml": [_r(-1, -1, conclusion="skipped")]})
    assert health.last_on_run_end(none, W.REPO, since, T) is None
    assert health.watch_since(none, W.REPO, T) == since
    assert health.watch_since(Runs({}), W.REPO, T) == since                  # no caller installed (404)
    old = Runs({"self-improve.yml": [_r(-40, -39)]})                        # before the window
    assert health.watch_since(old, W.REPO, T) == since


def test_a_cancelled_run_counts_only_when_a_job_succeeded():
    since = T - timedelta(hours=26)
    runs = {"self-improve.yml": [_r(-1, -0.5, conclusion="cancelled", rid=7), _r(-3, -2.5, rid=8)]}
    assert health.last_on_run_end(Runs(runs), W.REPO, since, T) == T - timedelta(hours=2.5)
    ran = Runs(runs, jobs={"7": [{"name": "si-switch", "conclusion": "success"}]})
    assert health.last_on_run_end(ran, W.REPO, since, T) == T - timedelta(hours=0.5)


def test_only_a_first_attempt_counts():
    since = T - timedelta(hours=26)
    c = Runs({"self-improve.yml": [_r(-5, -0.1, attempt=2), _r(-3, -2.5)]})
    assert health.last_on_run_end(c, W.REPO, since, T) == T - timedelta(hours=2.5)


def test_a_readable_variable_time_still_wins():
    class Both(Runs):
        def request(self, method, path, body=None, params=None, headers=None):
            if "/actions/variables/" in path:
                return {"value": "off", "updated_at": ghfacts.iso(T - timedelta(hours=3))}
            return super().request(method, path, body, params, headers)
    c = Both({"self-improve.yml": [_r(-1, -0.5)]})
    assert health.watch_since(c, W.REPO, T) == T - timedelta(hours=3)


# ------------------------------------------------------------------ B5b: a person's own work is not agent activity


def test_a_persons_pull_request_that_fixes_a_task_issue_is_not_activity(world):
    n = world.task_issue()
    later(world, 30)
    world.switch("off")
    later(world, 1)
    pr = world.as_("dev").request("POST", f"/repos/{W.REPO}/pulls", {
        "title": "Fix it by hand", "head": "dev/fix-it", "base": "main", "body": f"Fixes #{n}"})
    world.r["pulls"][str(pr["number"])]["commits"] = [_commit(world, "dev", "dev")]
    rc, r, found = run(world)
    assert rc == 0 and r.reason == health.OFF_REASON and not found


@pytest.mark.parametrize("committer,author", [("Copilot", "Copilot"), (W.APP, None), (None, None)])
def test_a_persons_pull_request_with_agent_or_harness_commits_still_is(world, monkeypatch, committer, author):
    """An agent working on a person's token opens the pull request as that person: its commits still
    show the agent, the harness, or no login."""
    monkeypatch.setenv(ghfacts.WRITERS_ENV, W.APP)
    n = world.task_issue()
    later(world, 30)
    world.switch("off")
    later(world, 1)
    pr = world.as_("dev").request("POST", f"/repos/{W.REPO}/pulls", {
        "title": "Fix", "head": "dev/fix-it", "base": "main", "body": f"Fixes #{n}"})
    world.r["pulls"][str(pr["number"])]["commits"] = [_commit(world, "dev", "dev"), _commit(world, committer, author)]
    rc, r, _ = run(world)
    assert rc == 1 and f"agent pull request #{pr['number']} opened" in r.detail


@pytest.mark.parametrize("bot", ["claude[bot]", "devin-ai-integration[bot]", "my-agent"])
def test_a_bot_or_agent_pull_request_with_person_named_commits_is_never_exempt(world, monkeypatch, bot):
    """Only a person's own pull request can be exempt: a bot account (claude[bot], devin) or a login in
    HARNESS_AGENT_LOGINS is not, even when its commits name a person."""
    monkeypatch.setenv(names.VAR_AGENT_LOGINS, "my-agent")
    world.r["variables"][names.VAR_AGENT_LOGINS] = "my-agent"
    n = world.task_issue()
    later(world, 30)
    world.switch("off")
    later(world, 1)
    pr = world.as_(bot).request("POST", f"/repos/{W.REPO}/pulls", {
        "title": "Fix", "head": "fix-it", "base": "main", "body": f"Fixes #{n}"})
    world.r["pulls"][str(pr["number"])]["commits"] = [_commit(world, "dev", "dev")]
    rc, r, _ = run(world)
    assert rc == 1 and f"agent pull request #{pr['number']} opened" in r.detail


def test_an_agent_pull_request_that_names_a_task_issue_still_is(world):
    n = world.task_issue()
    later(world, 30)
    world.switch("off")
    later(world, 1)
    pr = world.as_("Copilot").request("POST", f"/repos/{W.REPO}/pulls", {
        "title": "Work", "head": "copilot/work", "base": "main", "body": f"Fixes #{n}"})
    rc, r, _ = run(world)
    assert rc == 1 and f"agent pull request #{pr['number']} opened" in r.detail


def _commit(w, committer=None, author=None) -> dict:
    c = {"sha": w.sha(), "commit": {"committer": {"date": w.fake.now()}}}
    if committer:
        c["committer"] = {"login": committer, "type": "Bot" if committer.endswith("[bot]") else "User"}
    if author:
        c["author"] = {"login": author, "type": "User"}
    return c


@pytest.mark.parametrize("committer,author,shown", [
    ("dev", "dev", "dev"),                     # a person, or anyone who set a person's e-mail
    ("web-flow", "dev", "dev"),                # an API or web commit naming a person
    ("dev", "Copilot", "dev"),                 # a rebase, or a disguise
    (W.APP, None, W.APP),                      # the harness App pushes
    ("Copilot", "Copilot", "Copilot"),         # the agent pushes
    (None, None, ""),                          # no login to tell
])
def test_every_commit_on_a_leftover_agent_pull_request_is_reported(world, monkeypatch, committer, author, shown):
    """The names on a commit come from its e-mail, which the pusher sets: none exempts it (M1). The
    login shown helps a person who finished it by hand."""
    monkeypatch.setenv(ghfacts.WRITERS_ENV, W.APP)
    n = world.task_issue()
    pr = world.agent_pr(n)
    later(world, 48)
    world.switch("off")
    world.r["variable_times"] = {names.VAR_SWITCH: ghfacts.iso(now(world) - timedelta(hours=30))}
    world.r["pulls"][str(pr)]["commits"] = [_commit(world, committer, author)]
    rc, r, _ = run(world)
    assert rc == 1 and r.reason == "activity_while_off" and "commit pushed" in r.detail
    assert (f"(shown as {shown};" in r.detail) if shown else "shown as" not in r.detail


# ------------------------------------------------------------------ B6: merge_by_harness has a window


def _merged_by_harness(w, days_ago: float) -> int:
    n = w.task_issue()
    pr = w.agent_pr(n)
    w.r["pulls"][str(pr)].update(merged=True, merged_by={"login": W.APP, "type": "Bot"},
                                 merged_at=ghfacts.iso(now(w) + timedelta(days=0)))
    w.r["issues"][str(pr)]["state"] = "closed"
    later(w, days_ago * 24)
    return pr


def test_a_merge_by_the_harness_of_a_persons_copilot_pull_request_is_misuse(world):
    n = world.task_issue()
    pr = world.as_("dev").request("POST", f"/repos/{W.REPO}/pulls", {
        "title": "Fix", "head": "copilot/fix", "base": "main", "body": f"Fixes #{n}"})["number"]
    world.r["pulls"][str(pr)]["commits"] = [_commit(world, "dev", "dev")]
    world.r["pulls"][str(pr)].update(merged=True, merged_by={"login": W.APP, "type": "Bot"}, merged_at=world.fake.now())
    world.r["issues"][str(pr)]["state"] = "closed"
    later(world, 48)
    world.switch("off")
    world.r["variable_times"] = {names.VAR_SWITCH: ghfacts.iso(now(world) - timedelta(hours=30))}
    rc, r, _ = run(world)
    assert rc == 1 and r.reason == "merge_by_harness" and f"#{pr} was merged by {W.APP}" in r.detail


def test_an_old_merge_by_the_harness_is_not_reported_for_ever(world):
    _merged_by_harness(world, health.MERGE_WINDOW_DAYS + 1)
    world.switch("off")
    world.r["variable_times"] = {names.VAR_SWITCH: ghfacts.iso(now(world) - timedelta(days=health.MERGE_WINDOW_DAYS))}
    rc, r, _ = run(world)
    assert rc == 0 and r.reason == health.OFF_REASON


def test_a_merge_by_the_harness_inside_the_window_still_fails(world):
    pr = _merged_by_harness(world, health.MERGE_WINDOW_DAYS - 1)
    world.switch("off")
    world.r["variable_times"] = {names.VAR_SWITCH: ghfacts.iso(now(world) - timedelta(days=health.MERGE_WINDOW_DAYS))}
    rc, r, found = run(world)
    assert rc == 1 and r.reason == "merge_by_harness" and f"#{pr} was merged by {W.APP}" in r.detail and found


# ------------------------------------------------------------------ B7: doctor while off


def test_doctor_exits_0_while_off_and_not_enabled(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    for k in ("HARNESS_SI_FAKEGH", "GITHUB_REPOSITORY", "GH_API_TOKEN", names.VAR_SWITCH, "HARNESS_SETTINGS_DIR"):
        monkeypatch.delenv(k, raising=False)
    s = health.gather()
    assert s["switch"] == "off" and not s["enabled"]
    assert [p for p in health.problems(s, health._settings({}), {}) if not p.endswith("(information)")], \
        "the default settings have problems to report (setup.sh doctor reads these, unchanged)"
    assert health.cmd_doctor(SimpleNamespace(live=False)) == 0
    out = capsys.readouterr().out
    assert "Notes (self-improvement is off and not enabled" in out and "Problems:" not in out


def test_doctor_counts_problems_when_the_switch_cannot_be_read(world, job_token, capsys):
    """A switch read that fails is shown as off but is not known to be off: still exit 1."""
    (world.tmp / ".harness" / "self-improve.yml").write_text("enabled: false\nprovider: fake\n")
    world.fake.save()
    s = health.gather()
    assert s["switch"] == "off" and s["switch_reason"] == "switch_unreadable"
    assert health.cmd_doctor(SimpleNamespace(live=False)) == 1
    assert "Problems:" in capsys.readouterr().out


def test_doctor_still_exits_1_when_enabled_in_the_settings(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    for k in ("HARNESS_SI_FAKEGH", "GITHUB_REPOSITORY", "GH_API_TOKEN", "HARNESS_SETTINGS_DIR"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.delenv(names.VAR_SWITCH, raising=False)
    (tmp_path / ".harness").mkdir()
    (tmp_path / ".harness" / "self-improve.yml").write_text("enabled: true\n")
    assert health.cmd_doctor(SimpleNamespace(live=False)) == 1


# ------------------------------------------------------------------ B8: what is left open while off


def test_off_lists_stranded_tasks_and_open_issues_and_stays_not_run(world, capsys):
    n = world.task_issue()
    world.label(n, names.LABEL_WORKING, by=W.HARNESS)
    world.task_issue("repo-config")
    later(world, 1)
    world.switch("off")
    world.r["variable_times"] = {names.VAR_SWITCH: ghfacts.iso(now(world) - timedelta(minutes=30))}
    rc, r, found = run(world)
    assert rc == 0 and r.status == "NOT_RUN" and r.reason == health.OFF_REASON and not found
    assert f"1 task(s) still labelled {names.LABEL_WORKING}" in r.detail and "2 task issue(s) open" in r.detail
    assert names.LABEL_GO_AHEAD in r.detail
    capsys.readouterr()
    assert health.cmd_status(SimpleNamespace(json=False, out="")) == 0
    out = capsys.readouterr().out
    assert f"note: 1 task(s) still labelled {names.LABEL_WORKING}" in out


def test_no_off_notes_while_on():
    s = {"switch": "on", "tasks": {"open": 3, "working": 2, "waiting": 1, "needs_human": 0}}
    assert health.off_notes(s) == []
    assert health.off_notes({"switch": "off", "tasks": {}}) == []


def test_the_docs_have_the_switch_off_checklist():
    doc = SI_DOC.read_text(encoding="utf-8")
    sec = doc.split("### Switching off", 1)[1].split("\n## ", 1)[0]
    for phrase in (names.LABEL_WORKING, names.LABEL_GO_AHEAD, "never close by themselves while off",
                   "Leftover agent pull requests", "`self-improve doctor` exits 0 while off",
                   "An agent using a person's token looks like that"):
        assert phrase in sec, phrase
    assert "(403)" in doc and "self-improve-pr.yml` that saw the switch" in doc and "only a first attempt counts" in doc
    assert "not before the day after switching off" in sec
    assert f"in the last {health.MERGE_WINDOW_DAYS} days" in doc
    assert chr(0x2014) not in sec and chr(0x2013) not in sec
