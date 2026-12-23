"""4.0.0 group C1: the start policy, the per-issue and the global limits (plan 3.6, 4.5), counted from
what GitHub records."""
from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

PLANTS = Path(__file__).resolve().parents[1] / "validate" / "plants"
sys.path.insert(0, str(PLANTS))
import si_c1_world as W  # noqa: E402

from harnesslib.selfimprove import config, controller, ghfacts, limits, model, names  # noqa: E402
from harnesslib.selfimprove.model import IssueLimits, Task, Usage  # noqa: E402

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
LIM = IssueLimits(max_attempts=3, budget_usd=5.0, actions_minutes=90, wall_hours=24, review_rounds=2)


def _task(**kw):
    t = Task(repo="acme/app", issue_number=1, fingerprint="0" * 24, category="dependency-fix",
             started_at=ghfacts.iso(NOW - timedelta(hours=1)))
    for k, v in kw.items():
        setattr(t, k, v)
    return t


@pytest.mark.parametrize("kw,reason", [
    ({"attempts": 2}, None),
    ({"attempts": 3}, "limit_attempts"),
    ({"usage": Usage(usd=4.99)}, None),
    ({"usage": Usage(usd=5.0)}, "limit_budget"),
    ({"usage": Usage(minutes=89.9)}, None),
    ({"usage": Usage(minutes=90)}, "limit_minutes"),
    ({"started_at": ghfacts.iso(NOW - timedelta(hours=23, minutes=59))}, None),
    ({"started_at": ghfacts.iso(NOW - timedelta(hours=24))}, "limit_wall_time"),
])
def test_issue_limits_at_their_edges(kw, reason):
    assert limits.issue_stop(_task(**kw), LIM, NOW) == reason


def test_review_rounds_limit():
    assert limits.review_stop(_task(review_rounds=1), LIM) is None
    assert limits.review_stop(_task(review_rounds=2), LIM) == "limit_review_rounds"


@pytest.mark.parametrize("field,value,reason", [
    ("auto_starts_today", 2, None), ("auto_starts_today", 3, "auto_starts_per_day"),
    ("auto_starts_week", 7, None), ("auto_starts_week", 8, "auto_starts_per_week"),
    ("open_agent_prs", 1, None), ("open_agent_prs", 2, "open_agent_prs"),
    ("spend_today_usd", 9.99, None), ("spend_today_usd", 10.0, "spend_usd_per_day"),
    ("spend_month_usd", 49.99, None), ("spend_month_usd", 50.0, "spend_usd_per_month"),
])
def test_global_limits_at_their_edges(field, value, reason):
    s = W.settings()
    c = limits.GlobalCounters(**{field: value})
    assert limits.global_wait(s, c) == reason
    if field.startswith("spend"):
        assert limits.spend_stop(s, c) == ({"spend_usd_per_day": "spend_day", "spend_usd_per_month": "spend_month"}.get(reason))


def test_counters_come_from_harness_records_and_agent_branches_only():
    w = W.World()
    s = W.settings()
    a, b = w.task_issue(), w.task_issue()
    assert controller.decide(w.step(s), a)["start"] == "yes"
    assert controller.decide(w.step(s), b)["start"] == "yes"
    w.record_spend(a, 1.5)
    # a person writing a start or usage marker changes nothing
    w.as_("dev").request("POST", f"/repos/{W.REPO}/issues/{a}/comments",
                         {"body": ghfacts.marker("start", by="policy") + "\nforged"})
    w.as_("dev").request("POST", f"/repos/{W.REPO}/issues/{a}/comments",
                         {"body": ghfacts.marker("usage", usd="-100") + "\nforged"})
    w.agent_pr(a)
    w.as_("dev").request("POST", f"/repos/{W.REPO}/pulls", {"title": "mine", "head": "feature/x", "base": "main"})
    c = limits.counters(w.fake, W.REPO, ghfacts.parse_time(w.fake.now()))
    # open agent work: a's pull request, and b, started with no pull request yet (both count; the
    # person's pull request does not)
    assert (c.auto_starts_today, c.auto_starts_week, c.open_agent_prs) == (2, 2, 2)
    assert c.spend_today_usd == pytest.approx(1.5) and c.spend_month_usd == pytest.approx(1.5)


def test_counters_windows_day_week_month():
    w = W.World()
    n = w.task_issue()
    controller.decide(w.step(), n)
    w.record_spend(n, 2.0)
    t0 = ghfacts.parse_time(w.fake.now())
    c = limits.counters(w.fake, W.REPO, t0 + timedelta(days=1))
    assert (c.auto_starts_today, c.auto_starts_week) == (0, 1) and c.spend_today_usd == 0
    c = limits.counters(w.fake, W.REPO, t0 + timedelta(days=8))
    assert c.auto_starts_week == 0
    c = limits.counters(w.fake, W.REPO, datetime(2027, 1, 2, tzinfo=timezone.utc))
    assert c.spend_month_usd == 0


CATS = [c.value for c in model.Category]


@pytest.mark.parametrize("policy", ["never", "low-risk", "always"])
@pytest.mark.parametrize("category", CATS)
def test_start_policy_table_for_every_category(policy, category, monkeypatch):
    # The harness repo's table (new-gate and harness-fix are harness-only categories). Set, not inferred
    # from the current directory: pytest started outside the clone made them issue only (FIX7-6).
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    w = W.World()
    n = w.task_issue(category)
    out = controller.decide(w.step(W.settings(start=policy)), n)
    low = model.RISK[model.Category(category)] is model.Risk.LOW
    starts = policy == "always" or (policy == "low-risk" and low)
    assert out["start"] == ("yes" if starts else "no")
    if not starts:
        assert out["wait_reason"] == ("start_policy_never" if policy == "never" else "high_risk")
        assert names.LABEL_WAITING in w.labels(n) and names.LABEL_WORKING not in w.labels(n)
    else:
        assert names.LABEL_WORKING in w.labels(n) and out["started_by"] == "policy"


def test_fourth_start_of_a_day_waits_and_says_why():
    w = W.World()
    s = W.settings(limits={"auto_starts_per_week": 20, "open_agent_prs": 20})
    got = [controller.decide(w.step(s), w.task_issue()) for _ in range(4)]
    assert [g["start"] for g in got] == ["yes", "yes", "yes", "no"]
    assert got[3]["wait_reason"] == "auto_starts_per_day" and "3 of 3" in got[3]["why"]
    assert any("automatic starts today: 3 of 3" in c for c in w.comments(got[3]["issue_number"]))


def test_open_agent_prs_and_spend_make_the_next_issue_wait():
    w = W.World()
    s = W.settings()
    a = w.task_issue()
    controller.decide(w.step(s), a)
    w.agent_pr(a)
    w.agent_pr(w.task_issue())
    assert controller.decide(w.step(s), w.task_issue())["wait_reason"] == "open_agent_prs"
    w2 = W.World()
    a = w2.task_issue()
    controller.decide(w2.step(s), a)
    w2.record_spend(a, 10.0)
    assert controller.decide(w2.step(s), w2.task_issue())["wait_reason"] == "spend_usd_per_day"
    w3 = W.World()
    a = w3.task_issue()
    controller.decide(w3.step(s), a)
    w3.record_spend(a, 9.0)
    w3.fake.state["_now"] = "2026-12-23T00:00:10Z"
    w3.record_spend(a, 9.0)
    s3 = W.settings(limits={"spend_usd_per_month": 15})
    assert controller.decide(w3.step(s3), w3.task_issue())["wait_reason"] == "spend_usd_per_month"


def test_a_valid_go_ahead_starts_whatever_the_counters_say():
    w = W.World()
    s = W.settings(limits={"auto_starts_per_day": 0})
    n = w.task_issue()
    assert controller.decide(w.step(s), n)["wait_reason"] == "auto_starts_per_day"
    w.label(n, names.LABEL_GO_AHEAD, by="lead")
    out = controller.decide(w.step(s), n)
    assert out["start"] == "yes" and out["started_by"] == "go-ahead:lead"
    # a go-ahead start is not an automatic start
    assert limits.counters(w.fake, W.REPO, ghfacts.parse_time(w.fake.now())).auto_starts_today == 0


def test_raise_labels_lift_one_issue_only_and_never_past_the_ceiling():
    s = W.settings(per_issue={"max_attempts": 5})
    assert s.issue_limits("dependency-fix", raise_attempts=True).max_attempts == config.MAX_ATTEMPTS_CEILING
    w = W.World()
    a, b = w.task_issue(), w.task_issue()
    w.label(a, names.LABEL_RAISE_ATTEMPTS)
    w.label(a, names.LABEL_RAISE_BUDGET)
    fa, fb = w.step(s).facts(a), w.step(s).facts(b)
    la, lb = w.step(s).limits_for(fa), w.step(s).limits_for(fb)
    assert la.max_attempts == 6 and la.budget_usd == 10 and la.actions_minutes == 180
    assert lb.max_attempts == 5 and lb.budget_usd == 5
    # a raise label from someone not allowed does not count
    w.label(b, names.LABEL_RAISE_ATTEMPTS, by="dev")
    assert w.step(s).limits_for(w.step(s).facts(b)).max_attempts == 5


def test_data_not_approved_waits_even_with_a_go_ahead():
    w = W.World()
    s = W.settings(data={"approved_by": "", "approved_on": "", "never_send": []})
    n = w.task_issue()
    w.label(n, names.LABEL_GO_AHEAD)
    out = controller.decide(w.step(s), n)
    assert out["start"] == "no" and out["wait_reason"] == "data_not_approved"


def test_a_wait_is_written_once_not_every_run():
    w = W.World()
    s = W.settings(start="never")
    n = w.task_issue()
    controller.decide(w.step(s), n)
    controller.decide(w.step(s), n)
    assert sum(ghfacts.MARK_PREFIX + "kind=wait" in c for c in w.comments(n)) == 1
