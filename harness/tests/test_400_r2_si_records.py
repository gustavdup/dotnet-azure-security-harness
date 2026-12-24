"""R2 (4.0.0-beta.5): an edited harness record comment is not trusted.

The self-improvement state lives in the harness bot's record comments on the task issue. GitHub lets
anyone with write access edit a comment, and its author stays the bot. Here a write collaborator edits
those comments (the review's proofs of concept w1 to w7) and the harness never lowers a limit or lifts a
stop for it: edited start, resume and re-plan records reset nothing, an edited stop stays a stop, and
the task stops with `record_edited`, naming the comment, and no label lifts that stop. Also: a re-plan because
a person blanked the plan of a started task never resets the wall time (w3, no edit needed).
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "validate" / "plants"))
import si_c1_world as W  # noqa: E402
import test_400_si13_replan as T  # noqa: E402

from harnesslib import botpr  # noqa: E402
from harnesslib.selfimprove import controller, ghfacts, issues, limits, names, outcomes, replan  # noqa: E402
from harnesslib.selfimprove.engines import runner  # noqa: E402
from harnesslib.selfimprove.model import StopReason  # noqa: E402

EDITED = StopReason.RECORD_EDITED.value


@pytest.fixture(autouse=True)
def _central(monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "1")


def _facts(w, s, n):
    return ghfacts.facts(w.fake, W.REPO, n, s, writers=w.step(s).writers)


def _body(w, cid) -> str:
    return w.fake.request("GET", f"/repos/{W.REPO}/issues/comments/{cid}")["body"]


def _edit(w, cid, body: str) -> None:
    """A write collaborator edits a bot comment: the author stays the bot, updated_at moves."""
    w.fake.tick(5)
    w.as_("dev").request("PATCH", f"/repos/{W.REPO}/issues/comments/{cid}", {"body": body})
    w.fake.tick(5)


def _edit_marker(w, cid, change) -> None:
    first, _, rest = _body(w, cid).partition("\n")
    _edit(w, cid, change(first) + "\n" + rest)


def _stopped_days_later(w, s, stop=StopReason.PROVIDER_ERROR.value):
    n = T._started(w, s)
    controller.stop_task(w.fake, W.REPO, n, stop, settings=s, env=w.env)
    w.fake.tick(3 * 86400)
    return n


def _lim(s, f):
    return s.issue_limits(f.task.category)


# ------------------------------------------------------------------ the proofs of concept


def test_w1_wall_reset_added_to_a_retry_record_is_not_trusted():
    w = W.World()
    s = T._settings()
    n = _stopped_days_later(w, s)
    T._relabel(w, n)
    assert controller.decide(w.step(s), n)["started_by"].startswith("retry:")
    resume = [x for x in _facts(w, s, n).records if x.kind == "resume"][-1]
    _edit_marker(w, resume.comment_id, lambda first: first.replace(" -->", " wall=reset -->"))
    f = _facts(w, s, n)
    assert f.task.wall_from == f.task.started_at
    assert limits.issue_stop(f.task, _lim(s, f), w.step(s).now) == StopReason.LIMIT_WALL_TIME.value
    assert f.task.stop_reason == EDITED and [r.comment_id for r in f.edited] == [resume.comment_id]
    # The next step writes the stop, naming the comment, and hands the task to a person.
    d = controller.decide(w.step(s), n)
    assert d["start"] == "no" and d["stop_reason"] == EDITED
    assert names.LABEL_NEEDS_HUMAN in w.labels(n) and names.LABEL_WORKING not in w.labels(n)
    assert any(f"comment {resume.comment_id}" in c and "edited" in c for c in w.comments(n))
    assert _facts(w, s, n).edited == []                      # said once: the stop came after the edit
    assert controller.decide(w.step(s), n)["start"] == "no"
    assert sum(f"comment {resume.comment_id}" in c for c in w.comments(n)) == 1


def test_w2_a_forged_old_hash_on_the_replan_record_resets_no_wall_time():
    w = W.World()
    s = T._settings()
    n = _stopped_days_later(w, s, StopReason.NO_CHANGE.value)
    T._relabel(w, n)
    assert replan.run(w.step(s), n, T._event_command(n, at=w.fake.now()))["replanned"]
    rp = T._records(w, n, "replan")[-1]
    _edit_marker(w, rp.comment_id, lambda first: re.sub(r"old=[0-9a-f]+", "old=0000000000000000", first))
    w.fake.tick(60)
    issues.publish_plan(w.step(s).gh, W.REPO, n, s, {"plan": (T.OLD_PLAN, None)})    # the same plan back
    w.fake.tick(60)
    T._relabel(w, n)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "no" and d["stop_reason"] == EDITED
    # A go-ahead after that stop lifts nothing; no wall reset, the wall limit still due.
    T._relabel(w, n)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "no" and d["stop_reason"] == EDITED
    f = _facts(w, s, n)
    assert all(r.fields.get("wall") is None for r in f.records if r.kind == "resume")
    assert f.task.wall_from == f.task.started_at
    assert limits.issue_stop(f.task, _lim(s, f), w.step(s).now) == StopReason.LIMIT_WALL_TIME.value


@pytest.mark.parametrize("plan", [T.OLD_PLAN, T.NEW_PLAN])
def test_w3_a_re_plan_after_the_plan_was_blanked_resets_no_wall_time(plan):
    """No comment edit here: a person puts the placeholder in the plan section of a started task; the
    go-ahead re-plans with reason no_plan. Whatever plan comes back, the wall time is not reset."""
    w = W.World()
    s = T._settings()
    n = _stopped_days_later(w, s, StopReason.NO_CHANGE.value)
    head, secs, tail = issues.split_sections(w.r["issues"][str(n)]["body"])
    secs = dict(secs)
    secs[issues.PLAN_SECTION] = issues.PLAN_MISSING
    w.as_("dev").request("PATCH", f"/repos/{W.REPO}/issues/{n}", {"body": issues.assemble(head, secs, tail)})
    w.fake.tick(60)
    T._relabel(w, n)
    out = replan.run(w.step(s), n, T._event_go_ahead(n))
    assert out["replanned"] and out["reason"] == "no_plan"
    issues.publish_plan(w.step(s).gh, W.REPO, n, s, {"plan": (plan, None)})
    w.fake.tick(60)
    T._relabel(w, n)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "yes" and d["started_by"] == "go-ahead:lead"
    f = _facts(w, s, n)
    assert [r for r in f.records if r.kind == "resume"][-1].fields.get("wall") is None
    assert limits.issue_stop(f.task, _lim(s, f), w.step(s).now) == StopReason.LIMIT_WALL_TIME.value


def test_w4_policy_start_after_a_replan_gets_no_reset():
    w = W.World()
    s = W.settings(start="always")
    n = T._started(w, T._settings())
    controller.stop_task(w.fake, W.REPO, n, StopReason.NO_CHANGE.value, settings=s, env=w.env)
    w.fake.tick(3 * 86400)
    assert replan.run(w.step(s), n, T._event_command(n, at=w.fake.now()))["replanned"]
    w.fake.tick(60)
    issues.publish_plan(w.step(s).gh, W.REPO, n, s, {"plan": (T.NEW_PLAN, None)})
    w.fake.tick(60)
    controller.decide(w.step(s), n)
    f = _facts(w, s, n)
    assert all(r.fields.get("wall") is None for r in f.records if r.kind == "resume")
    assert limits.issue_stop(f.task, _lim(s, f), w.step(s).now) == StopReason.LIMIT_WALL_TIME.value


def test_w5_a_label_from_someone_without_authority_starts_nothing():
    w = W.World()
    s = T._settings()
    n = _stopped_days_later(w, s, StopReason.NO_CHANGE.value)
    T._relabel(w, n)
    assert replan.run(w.step(s), n, T._event_go_ahead(n))["replanned"]
    issues.publish_plan(w.step(s).gh, W.REPO, n, s, {"plan": (T.NEW_PLAN, None)})
    w.fake.tick(60)
    w.label(n, names.LABEL_GO_AHEAD, by="dev")
    w.fake.tick(60)
    assert controller.decide(w.step(s), n)["start"] == "no"


def test_w6_a_bot_comment_edited_into_a_replan_record_lifts_no_limit_stop():
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    controller.stop_task(w.fake, W.REPO, n, StopReason.LIMIT_ATTEMPTS.value, settings=s, env=w.env)
    w.fake.tick(60)
    w.label(n, names.LABEL_RAISE_BUDGET, by="lead")
    w.fake.tick(10)
    controller.decide(w.step(s), n)            # the harness answers: that raise does not lift this stop
    w.fake.tick(10)
    late = [c for c in w.r["comments"].values() if c["issue_number"] == n
            and str((c.get("user") or {}).get("login", "")) in w.step(s).writers
            and not c["body"].startswith(("<!-- harness-si:c1", names.MARK_STATUS))][-1]
    _edit(w, late["id"], "<!-- harness-si:c1 kind=replan reason=forced by=command:lead -->\nx")
    f = _facts(w, s, n)
    assert f.task.stop_reason == EDITED
    assert controller.decide(w.step(s), n)["stop_reason"] == EDITED
    # The edited comment came after the limit stop: record_edited holds, and no label lifts it.
    assert _facts(w, s, n).task.stop_reason == EDITED
    T._relabel(w, n)
    w.label(n, names.LABEL_RAISE_ATTEMPTS, by="lead")
    w.fake.tick(10)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "no" and d["stop_reason"] == EDITED
    assert not replan.run(w.step(s), n, T._event_command(n, at=w.fake.now()))["replanned"]


def test_the_stop_record_itself_edited_into_another_kind_stays_stopped():
    """Its original effect cannot be read back: the task stops with record_edited and stays stopped until
    a person's go-ahead; that retry still meets the limits the counts show (test below)."""
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    controller.stop_task(w.fake, W.REPO, n, StopReason.LIMIT_ATTEMPTS.value, settings=s, env=w.env)
    w.fake.tick(60)
    stop = [r for r in _facts(w, s, n).records if r.kind == "stop"][-1]
    _edit(w, stop.comment_id, "<!-- harness-si:c1 kind=resume by=raise:lead -->\nx")
    assert controller.decide(w.step(s), n)["stop_reason"] == EDITED
    d = controller.decide(w.step(s), n)
    assert d["start"] == "no" and d["stop_reason"] == EDITED and _facts(w, s, n).task.stop_reason == EDITED


def test_w7_a_usage_record_edited_into_a_start_clears_no_stop_and_zeroes_no_spend():
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    w.record_spend(n, 4.0)
    w.fake.tick(60)
    controller.stop_task(w.fake, W.REPO, n, StopReason.LIMIT_BUDGET.value, settings=s, env=w.env)
    w.fake.tick(60)
    w.record_spend(n, 0.1)
    w.fake.tick(60)
    before = _facts(w, s, n)
    u = [x for x in before.records if x.kind == "usage"][-1]
    _edit(w, u.comment_id, "<!-- harness-si:c1 kind=start by=go-ahead:lead engine=runner -->\nx")
    f = _facts(w, s, n)
    assert f.task.started_at == before.task.started_at
    assert f.task.usage.usd >= 4.0
    assert f.task.stop_reason == EDITED
    controller.decide(w.step(s), n)
    assert _facts(w, s, n).task.stop_reason == EDITED
    w.label(n, names.LABEL_RAISE_BUDGET, by="lead")
    w.fake.tick(10)
    assert controller.decide(w.step(s), n)["start"] == "no"


# ------------------------------------------------------------------ the rule for each kind


@pytest.mark.parametrize("reason", [StopReason.CHECK_WEAKENED.value, StopReason.PROTECTED_PATH.value,
                                    StopReason.OUTSIDE_CATEGORY.value, StopReason.REVIEW_NOT_PASSING.value,
                                    StopReason.LIMIT_REVIEW_ROUNDS.value, StopReason.SAME_FAILURE.value,
                                    StopReason.CONFIRMATION_RED.value, StopReason.SPEND_DAY.value,
                                    StopReason.LIMIT_BUDGET.value, StopReason.PROVIDER_ERROR.value])
def test_an_edited_stop_record_is_lifted_by_no_label(reason):
    """Any edit to a stop comment (even its text only) leaves a record_edited stop that no go-ahead,
    raise label or /replan lifts: the reason it had cannot be read back."""
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    controller.stop_task(w.fake, W.REPO, n, reason, settings=s, env=w.env)
    w.fake.tick(60)
    stop = [r for r in _facts(w, s, n).records if r.kind == "stop"][-1]
    _edit(w, stop.comment_id, _body(w, stop.comment_id) + " (edited)")
    assert controller.decide(w.step(s), n)["stop_reason"] == EDITED
    T._relabel(w, n)
    for label in (names.LABEL_RAISE_ATTEMPTS, names.LABEL_RAISE_BUDGET):
        w.label(n, label, by="lead")
    w.fake.tick(10)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "no" and _facts(w, s, n).task.stop_reason == EDITED
    assert not replan.run(w.step(s), n, T._event_command(n, at=w.fake.now()))["replanned"]


def test_an_edited_resume_never_brings_back_an_older_retryable_stop():
    """start, provider_error stop, retry resume, check_weakened stop; then the resume is edited and the
    check_weakened stop turned into a usage record. The provider_error stop before them never counts
    again: record_edited holds and a go-ahead starts nothing."""
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    controller.stop_task(w.fake, W.REPO, n, StopReason.PROVIDER_ERROR.value, settings=s, env=w.env)
    w.fake.tick(60)
    T._relabel(w, n)
    assert controller.decide(w.step(s), n)["started_by"].startswith("retry:")
    w.fake.tick(60)
    controller.stop_task(w.fake, W.REPO, n, StopReason.CHECK_WEAKENED.value, settings=s, env=w.env)
    w.fake.tick(60)
    f = _facts(w, s, n)
    resume = [r for r in f.records if r.kind == "resume"][-1]
    stop = [r for r in f.records if r.kind == "stop"][-1]
    _edit(w, resume.comment_id, _body(w, resume.comment_id) + " (edited)")
    _edit(w, stop.comment_id, "<!-- harness-si:c1 kind=usage usd=0.0000 estimated=0 role=code attempt=1 -->\nx")
    assert controller.decide(w.step(s), n)["stop_reason"] == EDITED
    T._relabel(w, n)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "no" and _facts(w, s, n).task.stop_reason == EDITED


def test_an_edited_usage_record_stops_the_task_for_good():
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    w.record_spend(n, 1.0)
    w.fake.tick(60)
    u = [x for x in _facts(w, s, n).records if x.kind == "usage"][-1]
    _edit_marker(w, u.comment_id, lambda first: re.sub(r"usd=[0-9.]+", "usd=0.0000", first))
    d = controller.decide(w.step(s), n)
    assert d["start"] == "no" and d["stop_reason"] == EDITED
    assert names.LABEL_NEEDS_HUMAN in w.labels(n)
    T._relabel(w, n)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "no" and d["stop_reason"] == EDITED
    assert sum(f"comment {u.comment_id}" in c for c in w.comments(n)) == 1   # acked: no second stop


def test_the_push_job_pushes_nothing_while_an_edit_is_unacknowledged():
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    rec = [r for r in _facts(w, s, n).records if r.kind == "start"][-1]
    issue = w.fake.request("GET", f"/repos/{W.REPO}/issues/{n}")
    runner.require_working(w.fake, W.REPO, n, issue, w.env)                  # a working task: fine
    _edit_marker(w, rec.comment_id, lambda first: first.replace("by=go-ahead", "by=policy"))
    with pytest.raises(runner.TaskNotWorking, match="edited"):
        runner.require_working(w.fake, W.REPO, n, issue, w.env)


def test_an_edited_start_counts_as_an_automatic_start_and_never_as_policy_for_botpr():
    w = W.World()
    s = W.settings(start="always")
    n = T._started(w, T._settings())
    assert limits.counters(w.fake, W.REPO, w.fake.now(), w.step(s).writers).auto_starts_today == 0
    rec = [r for r in _facts(w, s, n).records if r.kind == "start"][-1]
    _edit_marker(w, rec.comment_id, lambda first: first.replace("by=go-ahead:lead", "by=go-ahead:other"))
    assert limits.counters(w.fake, W.REPO, w.fake.now(), w.step(s).writers).auto_starts_today == 1
    f = _facts(w, s, n)
    assert f.started is not None and f.task.started_by == ghfacts.EDITED_KIND   # still started, count kept
    assert not any(r.kind == "start" and r.fields.get("by") == "policy" and not r.edited for r in f.records)


def test_trusted_keeps_or_drops_each_kind():
    t0 = ghfacts.parse_time("2026-01-01T00:00:00Z")
    later = ghfacts.parse_time("2026-01-02T00:00:00Z")

    def rec(kind, edited=False, **fields):
        return ghfacts.Record(kind, fields, t0, 1, edited, later if edited else t0)
    recs = ghfacts.trusted([rec("start", by="policy"), rec("start", True, by="go-ahead:x"), rec("resume", True, wall="reset"),
                            rec("replan", True), rec("plan", True), rec("ready", True), rec("dependabot", True),
                            rec("usage", True, usd="1"), rec("attempt", True), rec("review", True), rec("done", True),
                            rec("stop", True, reason="provider_error")])
    assert [r.kind for r in recs] == ["start", "edited", "edited", "edited", "edited", "edited", "edited", "usage",
                                      "attempt", "review", "done", "stop"]
    assert recs[-1].fields["reason"] == ghfacts.RECORD_EDITED
    assert len(ghfacts.unacked(recs)) == 11
    acked = ghfacts.trusted(recs + [ghfacts.Record("stop", {"reason": ghfacts.RECORD_EDITED}, later, 9)])
    assert ghfacts.unacked(acked) == []


def test_outcome_records_edited_after_the_harness_wrote_them_do_not_count():
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    w.step(s).gh.request("POST", f"/repos/{W.REPO}/issues/{n}/comments",
                         {"body": outcomes.marker("ask", pr=1) + "\nx"})
    w.fake.tick(60)
    writers = w.step(s).writers
    assert any(k == "ask" for k, _ in outcomes.records(w.fake, W.REPO, n, writers))
    cid = [c for c in w.r["comments"].values() if c["issue_number"] == n and "kind=ask" in c["body"]][-1]["id"]
    _edit(w, cid, outcomes.marker("rollback", pr=1) + "\nx")
    assert outcomes.records(w.fake, W.REPO, n, writers) == []


def test_r5_r8_guards_still_hold():
    """The earlier fixes still hold: an edited scope record never moves the scope (now with the
    record_edited stop first), and a /replan comment counts once."""
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    controller.stop_task(w.fake, W.REPO, n, StopReason.NO_CHANGE.value, settings=s, env=w.env)
    w.fake.tick(60)
    ev = T._event_command(n, at=w.fake.now())
    w.fake.tick(30)
    assert replan.run(w.step(s), n, ev)["replanned"]
    issues.publish_plan(w.step(s).gh, W.REPO, n, s, {"plan": (T.NEW_PLAN, None)})
    w.fake.tick(3600)
    T._relabel(w, n)
    out = replan.run(w.step(s), n, ev)
    assert not out["replanned"] and names.LABEL_GO_AHEAD in w.labels(n)
    assert "harness/**" not in botpr.plan_paths_from_body(w.r["issues"][str(n)]["body"])


# ------------------------------------------------------------------ review 319: hidden, unverified, deleted

MISSING = StopReason.RECORD_MISSING.value
_HIDE = ("mutation($id: ID!) { minimizeComment(input: {subjectId: $id, classifier: OUTDATED}) "
         "{ minimizedComment { isMinimized } } }")


def _delete(w, n, kind, which=slice(None)) -> int:
    """A write collaborator deletes record comments (GitHub keeps no trace of them in the comments API)."""
    recs = [r for r in ghfacts.records(w.fake, W.REPO, n, w.step().writers) if r.kind == kind][which]
    for r in recs:
        w.as_("dev").request("DELETE", f"/repos/{W.REPO}/issues/comments/{r.comment_id}")
    return len(recs)


def test_h1_a_hidden_record_comment_is_not_an_edit():
    """GitHub moves updated_at when a comment is hidden (Triage access, no text change); lastEditedAt
    stays null, so nothing stops."""
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    w.record_spend(n, 0.5)
    w.fake.tick(600)
    u = [r for r in _facts(w, s, n).records if r.kind == "usage"][-1]
    c = w.fake.request("GET", f"/repos/{W.REPO}/issues/comments/{u.comment_id}")
    w.as_("dev").request("POST", "/graphql", {"query": _HIDE, "variables": {"id": c["node_id"]}})
    c = w.fake.request("GET", f"/repos/{W.REPO}/issues/comments/{u.comment_id}")
    assert c["updated_at"] != c["created_at"]
    f = _facts(w, s, n)
    assert f.edited == [] and f.unverified == [] and f.task.stop_reason == ""
    assert controller.decide(w.step(s), n)["stop_reason"] == ""


def test_an_unreadable_edit_time_fails_closed_and_retries(monkeypatch):
    """GraphQL gives no answer: nothing runs and nothing is written (record_unverified); once it answers
    (a hidden comment), work goes on."""
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    w.record_spend(n, 0.5)
    w.fake.tick(600)
    u = [r for r in _facts(w, s, n).records if r.kind == "usage"][-1]
    c = w.fake.request("GET", f"/repos/{W.REPO}/issues/comments/{u.comment_id}")
    w.as_("dev").request("POST", "/graphql", {"query": _HIDE, "variables": {"id": c["node_id"]}})
    monkeypatch.setattr(ghfacts, "_EDITED_Q", "query { nothingTheFakeKnows }")
    before = len(w.comments(n))
    d = controller.decide(w.step(s), n)
    assert d["start"] == "no" and d["stop_reason"] == StopReason.RECORD_UNVERIFIED.value
    assert len(w.comments(n)) == before and names.LABEL_NEEDS_HUMAN not in w.labels(n)
    issue = w.fake.request("GET", f"/repos/{W.REPO}/issues/{n}")
    with pytest.raises(runner.TaskNotWorking):
        runner.require_working(w.fake, W.REPO, n, issue, w.env)
    monkeypatch.undo()
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    assert _facts(w, s, n).task.stop_reason == ""
    runner.require_working(w.fake, W.REPO, n, issue, w.env)


@pytest.mark.parametrize("how", ["figure", "kind"])
def test_e1_an_edited_usage_record_after_a_limit_stop_never_gives_the_budget_back(how):
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    w.record_spend(n, 4.9)
    w.fake.tick(60)
    controller.stop_task(w.fake, W.REPO, n, StopReason.LIMIT_BUDGET.value, settings=s, env=w.env)
    w.fake.tick(60)
    u = [r for r in _facts(w, s, n).records if r.kind == "usage"][-1]
    if how == "figure":
        _edit_marker(w, u.comment_id, lambda first: re.sub(r"usd=[0-9.]+", "usd=0.0000", re.sub(r"cum=[0-9.]+", "cum=0.0000", first)))
    else:
        _edit_marker(w, u.comment_id, lambda first: "<!-- harness-si:c1 kind=wait reason=start_policy_never -->")
    assert controller.decide(w.step(s), n)["stop_reason"] == EDITED
    assert _facts(w, s, n).task.stop_reason == EDITED
    w.label(n, names.LABEL_RAISE_BUDGET, by="lead")
    w.fake.tick(60)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "no" and _facts(w, s, n).task.stop_reason == EDITED


@pytest.mark.parametrize("stop", [StopReason.LIMIT_BUDGET.value, StopReason.PROTECTED_PATH.value,
                                  StopReason.CHECK_WEAKENED.value])
@pytest.mark.parametrize("start", ["never", "always"])
def test_d1_a_deleted_stop_record_is_found_from_the_label_timeline(stop, start):
    w = W.World()
    n = T._started(w, T._settings())
    s = W.settings(start=start)
    w.record_spend(n, 4.0)
    w.fake.tick(60)
    controller.stop_task(w.fake, W.REPO, n, stop, settings=s, env=w.env)
    w.fake.tick(60)
    assert _delete(w, n, "stop") == 1
    w.as_("dev").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_NEEDS_HUMAN}")
    w.fake.tick(60)
    if names.LABEL_GO_AHEAD in w.labels(n):
        w.as_("dev").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_GO_AHEAD}")
    w.label(n, names.LABEL_GO_AHEAD, by="dev")
    w.fake.tick(60)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "no" and d["stop_reason"] == MISSING
    assert names.LABEL_NEEDS_HUMAN in w.labels(n)
    # Acknowledged by its own stop: said once; no go-ahead or raise lifts it.
    T._relabel(w, n)
    w.label(n, names.LABEL_RAISE_BUDGET, by="lead")
    w.fake.tick(60)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "no" and _facts(w, s, n).task.stop_reason == MISSING
    assert sum("no stop record is there" in c for c in w.comments(n)) == 1


def test_d2_deleted_usage_records_lower_no_spend():
    """Each usage record carries the running total (cum=): deleting the older ones lowers nothing."""
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    w.record_spend(n, 2.0)
    w.fake.tick(60)
    w.record_spend(n, 2.9)
    w.fake.tick(60)
    w.record_spend(n, 0.1)
    w.fake.tick(60)
    assert _facts(w, s, n).task.usage.usd == pytest.approx(5.0)
    assert _delete(w, n, "usage", slice(0, 2)) == 2
    assert _facts(w, s, n).task.usage.usd == pytest.approx(5.0)
    today = limits.counters(w.fake, W.REPO, w.fake.now(), w.step(s).writers).spend_today_usd
    assert today == pytest.approx(5.0)


def test_d3_deleted_start_and_stop_records_give_no_fresh_start():
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    w.record_spend(n, 4.9)
    w.fake.tick(60)
    controller.stop_task(w.fake, W.REPO, n, StopReason.LIMIT_BUDGET.value, settings=s, env=w.env)
    w.fake.tick(3 * 86400)
    _delete(w, n, "stop")
    _delete(w, n, "start")
    w.as_("dev").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_NEEDS_HUMAN}")
    w.fake.tick(60)
    T._relabel(w, n)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "no" and d["stop_reason"] == MISSING
    assert not [r for r in _facts(w, s, n).records if r.kind == "start"]


def test_a_deleted_start_alone_is_found_by_the_working_label_count():
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    _delete(w, n, "start")
    f = _facts(w, s, n)
    assert f.task.stop_reason == MISSING and any("gap 1" in x for x in f.missing)
    assert controller.decide(w.step(s), n)["stop_reason"] == MISSING
    assert _facts(w, s, n).missing == []                      # acknowledged (gap=1 on the stop)


def test_a_working_label_a_person_put_on_pushes_nothing():
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    controller.stop_task(w.fake, W.REPO, n, StopReason.PROVIDER_ERROR.value, settings=s, env=w.env)
    w.fake.tick(60)
    _delete(w, n, "stop")
    w.as_("dev").request("POST", f"/repos/{W.REPO}/issues/{n}/labels", {"labels": [names.LABEL_WORKING]})
    issue = w.fake.request("GET", f"/repos/{W.REPO}/issues/{n}")
    with pytest.raises(runner.TaskNotWorking, match="someone other than the harness"):
        runner.require_working(w.fake, W.REPO, n, issue, w.env)


def test_deleted_review_records_lower_no_review_rounds():
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    for rnd in (1, 2):
        ghfacts.record(w.as_(W.HARNESS), W.REPO, n, "review", "r", round=rnd, verdict="changes")
        w.fake.tick(60)
    assert _facts(w, s, n).task.review_rounds == 2
    _delete(w, n, "review", slice(0, 1))
    assert _facts(w, s, n).task.review_rounds == 2


def test_usage_records_carry_the_running_totals():
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    w.record_spend(n, 1.25)
    w.fake.tick(60)
    w.record_spend(n, 0.5)
    u = [r for r in _facts(w, s, n).records if r.kind == "usage"]
    assert [r.fields.get("cum") for r in u][-2:] == ["1.2500", "1.7500"]


# ------------------------------------------------------------------ recheck cc5df42: write order, totals


def test_n1_a_stop_whose_record_write_fails_leaves_no_label_and_no_record_missing(monkeypatch):
    """The stop record is written before the needs-human label: a failure between them never leaves a
    harness label without its record (a false record_missing, which no label lifts)."""
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    real = ghfacts.record

    def failing(gh, repo, issue, kind, *a, **kw):
        if kind == "stop":
            raise RuntimeError("the API failed")
        return real(gh, repo, issue, kind, *a, **kw)
    monkeypatch.setattr(ghfacts, "record", failing)
    with pytest.raises(RuntimeError):
        controller.stop_task(w.fake, W.REPO, n, StopReason.PROVIDER_ERROR.value, settings=s, env=w.env)
    monkeypatch.setattr(ghfacts, "record", real)
    w.fake.tick(300)
    f = _facts(w, s, n)
    assert f.missing == [] and names.LABEL_NEEDS_HUMAN not in w.labels(n)
    # And a label write that fails after the record leaves a plain stop, not a missing record.
    monkeypatch.setattr(controller, "_labels", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("labels failed")))
    with pytest.raises(RuntimeError):
        controller.stop_task(w.fake, W.REPO, n, StopReason.PROVIDER_ERROR.value, settings=s, env=w.env)
    f = _facts(w, s, n)
    assert f.missing == [] and f.task.stop_reason == StopReason.PROVIDER_ERROR.value


def test_n2_a_start_whose_record_write_fails_leaves_no_label_and_starts_later(monkeypatch):
    w = W.World()
    s = T._settings()
    step = w.step(s)
    n = issues.open_or_update(step.gh, W.REPO, T._signal(T.OLD_PATHS), s)
    issues.publish(step.gh, W.REPO, n, T._signal(T.OLD_PATHS), s, {"plan": (T.OLD_PLAN, None)})
    w.fake.tick(60)
    w.label(n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    real = ghfacts.record

    def failing(gh, repo, issue, kind, *a, **kw):
        if kind == "start":
            raise RuntimeError("the API failed")
        return real(gh, repo, issue, kind, *a, **kw)
    monkeypatch.setattr(ghfacts, "record", failing)
    with pytest.raises(RuntimeError):
        controller.decide(w.step(s), n)
    monkeypatch.setattr(ghfacts, "record", real)
    assert names.LABEL_WORKING not in w.labels(n) and _facts(w, s, n).missing == []
    w.fake.tick(300)
    d = controller.decide(w.step(s), n)
    assert d["start"] == "yes" and _facts(w, s, n).missing == []


def test_s2_deleting_every_usage_and_review_comment_lowers_nothing_after_a_stop():
    """Stop and resume records carry the running totals and the review rounds too."""
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    w.record_spend(n, 2.0)
    w.fake.tick(60)
    w.record_spend(n, 2.9)
    w.fake.tick(60)
    for rnd in (1, 2):
        ghfacts.record(w.as_(W.HARNESS), W.REPO, n, "review", "r", round=rnd, verdict="changes")
        w.fake.tick(60)
    controller.stop_task(w.fake, W.REPO, n, StopReason.LIMIT_BUDGET.value, settings=s, env=w.env)
    w.fake.tick(60)
    stop = [r for r in _facts(w, s, n).records if r.kind == "stop"][-1]
    assert stop.fields.get("cum") == "4.9000" and stop.fields.get("round") == "2"
    _delete(w, n, "usage")
    _delete(w, n, "review")
    f = _facts(w, s, n)
    assert f.task.usage.usd == pytest.approx(4.9) and f.task.review_rounds == 2
    assert f.task.stop_reason == StopReason.LIMIT_BUDGET.value and f.missing == []


def test_a_resume_record_carries_the_totals():
    w = W.World()
    s = T._settings()
    n = _stopped_days_later(w, s)
    w.record_spend(n, 1.5)
    w.fake.tick(60)
    T._relabel(w, n)
    assert controller.decide(w.step(s), n)["start"] == "yes"
    resume = [r for r in _facts(w, s, n).records if r.kind == "resume"][-1]
    assert resume.fields.get("cum") == "1.5000" and resume.fields.get("round") == "0"
    _delete(w, n, "usage")
    assert _facts(w, s, n).task.usage.usd == pytest.approx(1.5)


def test_a_person_s_working_label_gets_one_notice_from_the_push_job():
    w = W.World()
    s = T._settings()
    n = T._started(w, s)
    w.as_("lead").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_WORKING}")
    w.fake.tick(30)
    w.label(n, names.LABEL_WORKING, by="lead")
    w.fake.tick(30)
    issue = w.fake.request("GET", f"/repos/{W.REPO}/issues/{n}")
    for _ in range(2):
        with pytest.raises(runner.TaskNotWorking) as exc:
            runner.require_working(w.fake, W.REPO, n, issue, w.env)
        runner._working_label_notice(w.as_(W.HARNESS), W.REPO, n, exc.value)
        w.fake.tick(60)
    notes = [c for c in w.comments(n) if c.startswith(runner.WORKING_NOTICE)]
    assert len(notes) == 1 and "`lead`" in notes[0] and names.LABEL_WORKING in notes[0]
