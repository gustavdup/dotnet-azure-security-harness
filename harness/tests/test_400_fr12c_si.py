"""Release review 12 (4.0.0-beta.5): the stop record decides, never the labels (FR12-4); a start comment
deleted after a stranded-run recovery is seen (FR12-5); the one reply a day to a refused /replan reads
every page of comments (FR12-10).

FR12-4: a Triage user (no write, not in go_ahead_by) takes harness-needs-human off, puts harness-working on
and reopens the draft task pull request. Before the fix the judge took the stopped task through the AI
review to ready and done. Now every step that moves a task on asks ghfacts.advance_refusal first.
"""
from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "validate" / "plants"))
import si_c1_world as W  # noqa: E402
import c1_actions  # noqa: E402  (on the path once si_c1_world is imported)

from harnesslib.selfimprove import controller, ghfacts, issues, limits, names, replan  # noqa: E402
from harnesslib.selfimprove import gh as ghmod  # noqa: E402
from harnesslib.selfimprove.engines import cloud_agent, runner  # noqa: E402
from harnesslib.selfimprove.model import StopReason, TaskState  # noqa: E402


@pytest.fixture(autouse=True)
def _central(monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "1")


def _facts(w, s, n):
    return ghfacts.facts(w.fake, W.REPO, n, s, writers=w.step(s).writers)


def _kinds(w, s, n):
    return [r.kind for r in _facts(w, s, n).records]


def _green_under_review(w, s):
    n = w.task_issue()
    assert controller.decide(w.step(s), n)["start"] == "yes"
    pr = w.agent_pr(n)
    j = controller.judge(w.step(s), w.gate(pr, "success")["id"])
    w.fake.tick(60)
    assert j["next"] == "review", j
    return n, pr


def _flip(w, n, by="triager"):
    """What a Triage user can do: labels only (and close and reopen the pull request)."""
    t = w.as_(by)
    t.request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_NEEDS_HUMAN}")
    t.request("POST", f"/repos/{W.REPO}/issues/{n}/labels", {"labels": [names.LABEL_WORKING]})
    w.fake.tick(60)


def _limit_stopped():
    """A wall-time limit stop written on a green head (the AI review asked for changes after 25 h)."""
    w = W.World(people={"triager": "triage"})
    s = W.settings()
    n, pr = _green_under_review(w, s)
    w.fake.tick(25 * 3600)
    a = controller.apply_review(w.step(s), n, {"verdict": "changes",
                                               "findings": [{"file": "a.cs", "line": 1, "message": "x"}]})
    assert (a["next"], a["stop_reason"]) == ("stop", StopReason.LIMIT_WALL_TIME.value)
    return w, s, n, pr


def _edited_stopped():
    """A record_edited stop: a write collaborator edited a harness record comment."""
    w = W.World(people={"triager": "triage"})
    s = W.settings()
    n, pr = _green_under_review(w, s)
    att = [r for r in _facts(w, s, n).records if r.kind == "attempt"][-1]
    body = w.fake.request("GET", f"/repos/{W.REPO}/issues/comments/{att.comment_id}")["body"]
    w.fake.tick(5)
    w.as_("dev").request("PATCH", f"/repos/{W.REPO}/issues/comments/{att.comment_id}", {"body": body + " (edited)"})
    w.fake.tick(5)
    b = controller.apply_review(w.step(s), n, {"verdict": "pass", "findings": []})
    assert (b["next"], b["stop_reason"]) == ("stop", StopReason.RECORD_EDITED.value)
    return w, s, n, pr


# ------------------------------------------------------------------ FR12-4: the proof of concept


@pytest.mark.parametrize("make,reason", [(_limit_stopped, StopReason.LIMIT_WALL_TIME.value),
                                         (_edited_stopped, StopReason.RECORD_EDITED.value)])
def test_a_label_flip_and_a_reopen_never_take_a_stopped_task_to_ready_and_done(make, reason):
    w, s, n, pr = make()
    before = _kinds(w, s, n)
    _flip(w, n)
    f = _facts(w, s, n)
    assert f.task.stop_reason == reason
    assert f.task.state == TaskState.NEEDS_HUMAN.value          # the records decide, not the labels
    j = controller.judge(w.step(s), w.gate(pr, "success")["id"])     # the reopened pull request's gate run
    assert j["next"] == "none" and reason in j["why"], j
    a = controller.apply_review(w.step(s), n, {"verdict": "pass", "findings": []})
    assert a["next"] == "none" and reason in a["why"], a
    z = controller.judge(w.step(s), w.gate(pr, "success")["id"])
    assert z["next"] == "none", z
    assert w.draft(pr)
    assert _kinds(w, s, n) == before                             # no attempt, review, ready or done record
    # The refusal writes no comment (a label flip cannot make the bot write on), only a misuse row.
    assert any(r.get("stage") == "misuse" and r.get("reason") == "not_working" for r in j["rows"])


def test_the_review_usage_is_still_recorded_when_the_review_is_refused():
    w, s, n, _pr = _limit_stopped()
    _flip(w, n)
    spent = _facts(w, s, n).task.usage.usd
    raw = {"json": {"verdict": "pass", "findings": []}, "usage": {"usd": 0.5, "estimated": False}}
    a = controller.apply_review(w.step(s), n, raw)
    assert a["next"] == "none"
    assert _facts(w, s, n).task.usage.usd == pytest.approx(spent + 0.5)


def test_the_push_the_code_role_and_the_cloud_agent_refuse_a_stopped_task(monkeypatch):
    w, s, n, pr = _limit_stopped()
    _flip(w, n)
    issue = w.fake.request("GET", f"/repos/{W.REPO}/issues/{n}")
    with pytest.raises(runner.TaskNotWorking):
        runner.require_working(w.fake, W.REPO, n, issue, w.env)
    monkeypatch.setattr(ghmod, "client", lambda env=None, read_only=False, **kw: w.fake)
    with pytest.raises(runner.TaskNotWorking, match="limit_wall_time"):
        runner.code_facts_from_github({}, n, s, env=dict(w.env))
    monkeypatch.setenv(names.VAR_WRITER_LOGINS, W.APP)
    assert cloud_agent.task_refusal(w.fake, W.REPO, n) == StopReason.LIMIT_WALL_TIME.value


def test_the_harness_own_working_label_does_not_lift_a_stop_either():
    """Even with harness-working put on by a harness login, a stop with no start or resume after it stands."""
    w, s, n, pr = _limit_stopped()
    w.as_(W.HARNESS).request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_NEEDS_HUMAN}")
    w.label(n, names.LABEL_WORKING, by=W.HARNESS)
    w.fake.tick(60)
    issue = w.fake.request("GET", f"/repos/{W.REPO}/issues/{n}")
    with pytest.raises(runner.TaskNotWorking):
        runner.require_working(w.fake, W.REPO, n, issue, w.env)
    recs = ghfacts.records(w.fake, W.REPO, n, w.step(s).writers)
    assert ghfacts.advance_refusal(recs, None, [names.LABEL_WORKING], w.step(s).writers) == "limit_wall_time"
    # A harness working label with no start or resume record for it reads as a deleted record: a stop again.
    j = controller.judge(w.step(s), w.gate(pr, "success")["id"])
    assert (j["next"], j["stop_reason"]) == ("stop", StopReason.RECORD_MISSING.value), j
    assert not {"review", "ready", "done"} & set(_kinds(w, s, n)[-2:])


# ------------------------------------------------------------------ FR12-4: the one check


def _rec(kind, minute, **fields):
    return ghfacts.Record(kind, fields, datetime(2026, 12, 1, 0, minute, tzinfo=timezone.utc))


def _labeled(label, login, minute):
    return {"event": "labeled", "label": {"name": label}, "actor": {"login": login},
            "created_at": f"2026-12-01T00:{minute:02d}:00Z"}


H = frozenset({W.HARNESS})


def test_advance_refusal_reads_the_records():
    start, stop = _rec("start", 1, by="policy"), _rec("stop", 2, reason="limit_attempts")
    ev = [_labeled(names.LABEL_WORKING, W.HARNESS, 1)]
    assert ghfacts.advance_refusal([start], ev, [names.LABEL_WORKING], H) == ""
    assert ghfacts.advance_refusal([start, stop], ev, [names.LABEL_WORKING], H) == "limit_attempts"
    # Lifted only by a start, resume or re-plan record after it; a re-plan is no permission to work.
    assert ghfacts.advance_refusal([start, stop, _rec("resume", 3, by="raise:lead")], ev, [], H) == ""
    assert ghfacts.advance_refusal([start, stop, _rec("replan", 3)], ev, [], H) == ghfacts.NOT_STARTED
    assert ghfacts.advance_refusal([], [], [names.LABEL_WORKING], H) == ghfacts.NOT_STARTED
    # harness-working put on by a person: refused, whatever the records say.
    ev2 = ev + [_labeled(names.LABEL_WORKING, "triager", 5)]
    assert ghfacts.advance_refusal([start], ev2, [names.LABEL_WORKING], H) == ghfacts.WORKING_LABEL


def test_the_state_comes_from_the_records_not_the_labels():
    start, stop = _rec("start", 1), _rec("stop", 2, reason="limit_attempts")
    issue = {"state": "open"}
    assert ghfacts._state(issue, [names.LABEL_WORKING], None, [start, stop]) == TaskState.NEEDS_HUMAN.value
    assert ghfacts._state(issue, [], None, [start]) == TaskState.WORKING.value
    assert ghfacts._state(issue, [names.LABEL_WORKING], None, []) == TaskState.WAITING.value
    assert ghfacts._state(issue, [names.LABEL_NEEDS_HUMAN], None, [start]) == TaskState.NEEDS_HUMAN.value


def test_taking_the_working_label_off_never_makes_a_second_start():
    w = W.World(people={"triager": "triage"})
    s = W.settings()
    n = w.task_issue()
    assert controller.decide(w.step(s), n)["start"] == "yes"
    w.fake.tick(60)
    w.as_("triager").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_WORKING}")
    w.fake.tick(60)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "no" and d["why"] == "already started", d
    assert [k for k in _kinds(w, s, n) if k in ("start", "resume")] == ["start"]


def test_the_in_flight_count_reads_the_records_not_the_working_label():
    w = W.World(people={"triager": "triage"})
    s = W.settings()
    n = w.task_issue()
    assert controller.decide(w.step(s), n)["start"] == "yes"
    w.fake.tick(60)
    before = limits.counters(w.fake, W.REPO, w.step(s).now, w.step(s).writers).open_agent_prs
    w.as_("triager").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_WORKING}")
    w.fake.tick(60)
    after = limits.counters(w.fake, W.REPO, w.step(s).now, w.step(s).writers).open_agent_prs
    assert before == after == 1


def test_a_done_task_counts_only_by_its_open_pull_request():
    """A task done since its last start is in flight while its pull request is open, never after."""
    w = W.World()
    s = W.settings()
    n = w.task_issue()
    assert controller.decide(w.step(s), n)["start"] == "yes"
    w.fake.tick(60)
    ghfacts.record(w.as_(W.HARNESS), W.REPO, n, "done", "done", sha="a" * 40)
    w.fake.tick(60)
    assert limits.counters(w.fake, W.REPO, w.step(s).now, w.step(s).writers).open_agent_prs == 0


def test_the_replan_busy_check_reads_the_records():
    w = W.World(people={"triager": "triage"})
    s = W.settings()
    n = w.task_issue()
    assert controller.decide(w.step(s), n)["start"] == "yes"
    w.fake.tick(60)
    w.as_("triager").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_WORKING}")
    w.fake.tick(60)
    ev = {"action": "created", "comment": {"body": "/replan", "user": {"login": "lead", "type": "User"},
                                           "created_at": "2999-01-01T00:00:00Z"}, "issue": {"number": n}}
    out = replan.run(w.step(s), n, ev)
    assert not out["replanned"] and "in progress" in out["why"], out


# ------------------------------------------------------------------ FR12-5: a deleted start after a recovery

SI = ".github/workflows/self-improve.yml"


def _si_run(w):
    run = c1_actions.add_run(w.fake, W.REPO, "f" * 40, "main", None, path=SI, event="issues")
    w.env["GITHUB_RUN_ID"] = str(run["id"])
    return str(run["id"])


def _recovered():
    """Run A starts the task and ends before writing anything; a go-ahead given since makes the next decide
    write the stranded run's stop and a resume (harness-working stays on), then two red attempts."""
    w = W.World(people={"dev2": "write"})
    s = W.settings()
    n = w.task_issue()
    w.label(n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    ra = _si_run(w)
    assert controller.decide(w.step(s), n)["start"] == "yes"
    w.fake.tick(60)
    w.r["actions"]["runs"][ra].update(status="completed", conclusion="failure")
    w.fake.tick(60)
    w.as_("lead").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_GO_AHEAD}")
    w.fake.tick(60)
    w.label(n, names.LABEL_GO_AHEAD, by="lead")
    w.fake.tick(60)
    _si_run(w)
    assert controller.decide(w.step(s), n)["started_by"] == "retry:lead"
    pr = w.agent_pr(n)
    for i in (1, 2):
        _si_run(w)
        j = controller.judge(w.step(s), w.gate(pr, "failure", jobs=[{"name": f"job{i}", "conclusion": "failure"}])["id"])
        assert j["next"] == "fix", j
        w.fake.tick(600)
        w.push(pr)
    return w, s, n, pr


def test_the_recovery_itself_is_not_a_missing_record():
    w, s, n, _pr = _recovered()
    f = _facts(w, s, n)
    assert f.missing == [] and f.task.attempts == 2
    assert ghfacts.start_gap(f.records, f.events, w.step(s).writers)[2] < 0   # the label timeline alone misses it


def test_a_start_deleted_after_a_recovery_is_record_missing_and_counts_keep():
    w, s, n, pr = _recovered()
    start = [r for r in _facts(w, s, n).records if r.kind == "start"][0]
    w.as_("dev2").request("DELETE", f"/repos/{W.REPO}/issues/comments/{start.comment_id}")
    w.fake.tick(60)
    w.label(n, names.LABEL_RAISE_ATTEMPTS, by="dev2")
    w.fake.tick(60)
    f = _facts(w, s, n)
    assert f.missing and "no start record before it" in f.missing[0]
    _si_run(w)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "no" and d["stop_reason"] == StopReason.RECORD_MISSING.value, d
    kinds = _kinds(w, s, n)
    assert "start" not in kinds and kinds[-1] == "stop"         # no fresh start: the counts never reset
    # Acknowledged by that stop: the next run writes no second one, and nothing moves on.
    assert controller.decide(w.step(s), n)["start"] == "no"
    assert _kinds(w, s, n) == kinds
    j = controller.judge(w.step(s), w.gate(pr, "failure", jobs=[{"name": "job3", "conclusion": "failure"}])["id"])
    assert j["next"] == "none", j


def test_orphan_work_ignores_what_may_come_before_a_start():
    assert ghfacts.orphan_work([_rec("usage", 1), _rec("stop", 2, reason="no_plan"), _rec("wait", 3),
                                _rec("replan", 4), _rec("start", 5), _rec("attempt", 6)]) is None
    orphan = ghfacts.orphan_work([_rec("stop", 1, reason="switched_off"), _rec("resume", 2), _rec("attempt", 3)])
    assert orphan is not None and orphan.kind == "resume"


# ------------------------------------------------------------------ FR12-10: one reply a day, every page


class _PagedReader:
    """GitHub's issue comments: oldest first, at most 100 a page, `page` and `per_page` honoured."""

    def __init__(self, comments):
        self.comments = sorted(comments, key=lambda c: c["id"])
        self.pages = 0

    def request(self, method, path, body=None, params=None, headers=None):
        params = params or {}
        page, per = int(params.get("page", 1)), int(params.get("per_page", 30))
        self.pages += 1
        return self.comments[(page - 1) * per:page * per]

    def paginate(self, path, params=None, key=None, max_pages=10):
        return ghmod._Base.paginate(self, path, params, key, max_pages)


def _reader(n_before: int, answered: bool):
    now = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)

    def ts(m):
        return (now - timedelta(minutes=m)).strftime("%Y-%m-%dT%H:%M:%SZ")
    cs = [{"id": i, "user": {"login": "stranger"}, "body": f"comment {i}", "created_at": ts(600 - i)} for i in range(n_before)]
    if answered:
        who = issues.code_span("stranger", 60)
        cs.append({"id": n_before, "user": {"login": W.HARNESS}, "created_at": ts(150),
                   "body": f"`/replan` was not applied for {who}: not listed in go_ahead_by."})
    reader = _PagedReader(cs)
    return SimpleNamespace(reader=reader, repo=W.REPO, writers=frozenset({W.HARNESS}), now=now), reader


def test_the_reply_after_a_hundred_other_comments_is_still_seen():
    step, reader = _reader(150, answered=True)
    assert replan._answered_lately(step, 7, "stranger") is True
    assert reader.pages >= 2


def test_no_reply_yet_is_still_answered():
    step, _reader_ = _reader(150, answered=False)
    assert replan._answered_lately(step, 7, "stranger") is False


# ------------------------------------------------------------------ review of #326: S1, S2 and the closed pull request

import test_400_si13_replan as T  # noqa: E402
from harnesslib.selfimprove import outcomes  # noqa: E402


def test_s1_a_working_label_a_person_put_back_stops_the_task_once_and_a_go_ahead_lifts_it():
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    pr = w.agent_pr(n)
    w.fake.tick(60)
    w.as_("lead").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_WORKING}")
    w.fake.tick(30)
    w.label(n, names.LABEL_WORKING, by="lead")
    w.fake.tick(30)
    w.push(pr)
    j = controller.judge(w.step(s), w.gate(pr, "failure")["id"])
    w.fake.tick(60)
    assert (j["next"], j["stop_reason"]) == ("stop", StopReason.WORKING_LABEL_NOT_HARNESS.value), j
    f = _facts(w, s, n)
    assert f.task.stop_reason == StopReason.WORKING_LABEL_NOT_HARNESS.value
    assert names.LABEL_WORKING not in w.labels(n) and names.LABEL_NEEDS_HUMAN in w.labels(n)
    stop_text = [c for c in w.comments(n) if "kind=stop" in c][-1]
    assert "put on by" in stop_text and "lead" in stop_text
    # Said once: the next run writes nothing more.
    before = len(w.comments(n))
    assert controller.decide(w.step(s), n)["start"] == "no"
    assert len(w.comments(n)) == before
    # A go-ahead given after the stop lifts it the usual way.
    T._relabel(w, n)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "yes" and d["started_by"].startswith("retry:"), d
    assert ghfacts.refusal_of(_facts(w, s, n), w.step(s).writers) == ""


def test_s1_decide_also_stops_on_a_working_label_a_person_put_back():
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    w.as_("lead").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_WORKING}")
    w.fake.tick(30)
    w.label(n, names.LABEL_WORKING, by="lead")
    w.fake.tick(30)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "no" and d["stop_reason"] == StopReason.WORKING_LABEL_NOT_HARNESS.value, d


def test_s2_with_the_working_label_taken_off_the_code_role_and_the_push_agree(monkeypatch):
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    w.agent_pr(n)
    w.fake.tick(60)
    w.as_("lead").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_WORKING}")
    w.fake.tick(30)
    issue = w.fake.request("GET", f"/repos/{W.REPO}/issues/{n}")
    runner.require_working(w.fake, W.REPO, n, issue, w.env)            # the records say working: the push goes on
    monkeypatch.setattr(ghmod, "client", lambda env=None, read_only=False, **kw: w.fake)
    runner.code_facts_from_github({}, n, s, env=dict(w.env))         # and so does the code role
    # A done task: both refuse, the code role before any AI call.
    ghfacts.record(w.as_(W.HARNESS), W.REPO, n, "done", "done", sha="a" * 40)
    w.fake.tick(30)
    with pytest.raises(runner.TaskNotWorking):
        runner.code_facts_from_github({}, n, s, env=dict(w.env))
    with pytest.raises(runner.TaskNotWorking):
        runner.require_working(w.fake, W.REPO, n, w.fake.request("GET", f"/repos/{W.REPO}/issues/{n}"), w.env)


def _done_then_closed():
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    pr = w.agent_pr(n)
    w.fake.tick(60)
    ghfacts.record(w.as_(W.HARNESS), W.REPO, n, "done", "Final verdict green", sha=w.head(pr))
    w.fake.tick(60)
    w.as_("lead").request("PATCH", f"/repos/{W.REPO}/pulls/{pr}", {"state": "closed"})
    w.fake.tick(60)
    assert outcomes._end_attempt(SimpleNamespace(step=w.step(s)), n, pr) is True
    w.fake.tick(60)
    return w, s, n, pr


def test_a_done_task_whose_pull_request_is_closed_unmerged_can_start_again_by_a_go_ahead():
    w, s, n, pr = _done_then_closed()
    f = _facts(w, s, n)
    assert f.task.stop_reason == StopReason.PR_CLOSED.value and f.task.state == TaskState.NEEDS_HUMAN.value
    assert outcomes._end_attempt(SimpleNamespace(step=w.step(s)), n, pr) is False   # once
    assert limits.counters(w.fake, W.REPO, w.step(s).now, w.step(s).writers).open_agent_prs == 0
    T._relabel(w, n)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "yes" and d["started_by"].startswith("retry:"), d


def test_a_done_task_whose_pull_request_is_closed_unmerged_can_be_re_planned():
    w, s, n, _pr = _done_then_closed()
    out = replan.run(w.step(s), n, T._event_command(n, at=w.fake.now()))
    assert out["replanned"], out


def test_a_closed_pull_request_of_a_stopped_or_waiting_task_writes_nothing():
    w = W.World()
    s = T._settings()
    n = w.task_issue()
    pr = w.agent_pr(n)
    w.as_("lead").request("PATCH", f"/repos/{W.REPO}/pulls/{pr}", {"state": "closed"})
    assert outcomes._end_attempt(SimpleNamespace(step=w.step(s)), n, pr) is False
    assert not any("kind=stop" in c for c in w.comments(n))


def test_s1_the_working_label_stop_is_written_once_over_several_gate_runs():
    """Delta review of #326: with the stop in effect (and the person's label put back on again), later gate
    runs refuse with the stop's own reason and write no second stop, so a go-ahead still reads as after it."""
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    pr = w.agent_pr(n)
    w.fake.tick(60)
    w.as_("lead").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_WORKING}")
    w.fake.tick(30)
    w.label(n, names.LABEL_WORKING, by="lead")
    w.fake.tick(30)
    for i in range(2):
        w.push(pr)
        controller.judge(w.step(s), w.gate(pr, "failure")["id"])
        w.fake.tick(60)
        if i == 0:
            w.label(n, names.LABEL_WORKING, by="lead")      # put on again after the stop took it off
            w.fake.tick(30)
    stops = [r for r in _facts(w, s, n).records if r.kind == "stop"]
    assert [r.fields.get("reason") for r in stops] == [StopReason.WORKING_LABEL_NOT_HARNESS.value]
    w.as_("lead").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_WORKING}")
    w.fake.tick(30)
    T._relabel(w, n)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "yes" and d["started_by"].startswith("retry:"), d
