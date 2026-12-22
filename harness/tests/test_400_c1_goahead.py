"""4.0.0 group C1: the go-ahead (plan 3.6, A7, A8), the task facts from GitHub records (ghfacts) and
dedupe. Everything is recomputed from facts the agent cannot rewrite: label events with their actor,
the permission API now, the issue's edit history, harness-written records."""
from __future__ import annotations

import sys
from datetime import timedelta
from pathlib import Path

import pytest

PLANTS = Path(__file__).resolve().parents[1] / "validate" / "plants"
sys.path.insert(0, str(PLANTS))
import si_c1_world as W  # noqa: E402

from harnesslib.selfimprove import controller, dedupe, ghfacts, goahead, model, names  # noqa: E402
from harnesslib.selfimprove.gh import GitHubError  # noqa: E402


@pytest.fixture
def w():
    return W.World(people={"bob": "write", "eve": "triage", "copilot-swe": "write"})


def _check(w, n, s=None, label=names.LABEL_GO_AHEAD):
    return goahead.check(w.fake, W.REPO, n, s or W.settings(), label)


def test_admin_go_ahead_counts_when_the_list_is_empty(w):
    n = w.task_issue("repo-config")
    w.label(n, names.LABEL_GO_AHEAD, by="lead")
    assert _check(w, n) == goahead.GoAhead(True, "lead", "")


@pytest.mark.parametrize("by,listed,why", [
    ("dev", (), "not a repo admin"),
    ("bob", ("lead",), "not listed in go_ahead_by"),
    ("eve", ("eve",), "has triage permission"),
    ("renovate[bot]", (), "is a bot"),
    ("copilot-swe", ("copilot-swe",), "agent identity"),
])
def test_go_ahead_that_does_not_count(w, by, listed, why):
    w.r["variables"][names.VAR_AGENT_LOGINS] = "copilot-swe, other-agent"
    n = w.task_issue("repo-config")
    w.label(n, names.LABEL_GO_AHEAD, by=by)
    g = _check(w, n, W.settings(go_ahead_by=listed))
    assert not g.valid and why in g.reason


def test_listed_writer_counts(w):
    n = w.task_issue("repo-config")
    w.label(n, names.LABEL_GO_AHEAD, by="bob")
    assert _check(w, n, W.settings(go_ahead_by=("bob",))).valid


def test_permission_is_read_at_the_moment_of_the_check(w):
    n = w.task_issue("repo-config")
    w.label(n, names.LABEL_GO_AHEAD, by="bob")
    w.r["collaborators"]["bob"] = "read"
    assert not _check(w, n, W.settings(go_ahead_by=("bob",))).valid
    del w.r["collaborators"]["bob"]
    assert "none permission" in _check(w, n, W.settings(go_ahead_by=("bob",))).reason


def test_issue_edited_after_the_go_ahead_does_not_count(w):
    n = w.task_issue("repo-config")
    w.edit_body(n, "dev")                       # before the label: fine
    w.label(n, names.LABEL_GO_AHEAD)
    assert _check(w, n).valid
    w.edit_body(n, W.HARNESS)                   # the harness may edit its own issue
    assert _check(w, n).valid
    w.edit_body(n, "dev")
    g = _check(w, n)
    assert not g.valid and "edited" in g.reason
    # a fresh label after reading it counts again
    w.as_("lead").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_GO_AHEAD}")
    w.label(n, names.LABEL_GO_AHEAD)
    assert _check(w, n).valid


def test_label_removed_or_never_applied(w):
    n = w.task_issue("repo-config")
    assert "not on the issue" in _check(w, n).reason
    w.label(n, names.LABEL_GO_AHEAD)
    w.as_("lead").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{names.LABEL_GO_AHEAD}")
    assert not _check(w, n).valid


def test_unreadable_facts_fail_closed(w, monkeypatch):
    n = w.task_issue("repo-config")
    w.label(n, names.LABEL_GO_AHEAD)

    def boom(*a, **k):
        raise GitHubError(502, "bad gateway", "/graphql")
    monkeypatch.setattr(w.fake, "graphql", boom)
    g = _check(w, n)
    assert not g.valid and "does not count" in g.reason


def test_raise_labels_use_the_same_rule(w):
    n = w.task_issue("repo-config")
    w.label(n, names.LABEL_RAISE_BUDGET, by="dev")
    assert not _check(w, n, label=names.LABEL_RAISE_BUDGET).valid
    with pytest.raises(ValueError):
        _check(w, n, label=names.LABEL_WORKING)


def test_decide_removes_a_go_ahead_that_does_not_count(w):
    n = w.task_issue("repo-config")
    w.label(n, names.LABEL_GO_AHEAD, by="dev")
    out = controller.decide(w.step(), n)
    assert out["start"] == "no" and out["wait_reason"] == "high_risk"
    assert names.LABEL_GO_AHEAD not in w.labels(n)
    assert any("was removed: it does not count" in c for c in w.comments(n))
    assert any(r["stage"] == "misuse" for r in out["rows"])


# ---------------------------------------------------------------- ghfacts


def test_records_only_count_from_harness_identities(w):
    n = w.task_issue()
    ghfacts.record(w.fake, W.REPO, n, "stop", "x", reason="limit_attempts")
    w.as_("dev").request("POST", f"/repos/{W.REPO}/issues/{n}/comments", {"body": ghfacts.marker("start", by="policy")})
    w.as_("copilot[bot]").request("POST", f"/repos/{W.REPO}/issues/{n}/comments", {"body": ghfacts.marker("start", by="policy")})
    recs = ghfacts.records(w.fake, W.REPO, n)
    assert [r.kind for r in recs] == ["stop"]
    extra = ghfacts.writer_logins({ghfacts.WRITERS_ENV: "harness-app[bot], somebody"})
    assert "harness-app[bot]" in extra and "somebody" not in extra


def test_marker_round_trip_and_values_are_safe():
    m = ghfacts.marker("attempt", sha="abc", failure="a b\n-->c", attempt=2)
    kind, fields = ghfacts.parse_marker(m + "\ntext")
    assert kind == "attempt" and fields == {"sha": "abc", "failure": "a-b----c", "attempt": "2"}
    assert "-->c" not in m.split(" -->")[0]
    assert ghfacts.parse_marker("<!-- harness-si:c1 kind=evil -->") is None
    with pytest.raises(ValueError):
        ghfacts.marker("evil")


def test_category_comes_from_a_label_the_harness_applied(w):
    n = w.task_issue("repo-config")
    f = w.step().facts(n)
    assert (f.task.category, f.category_trusted) == ("repo-config", True)
    # a person swaps the category label for a low-risk one: not trusted, never starts on its own
    w.as_("dev").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/si:repo-config")
    w.label(n, "si:dependency-fix", by="dev")
    f = w.step().facts(n)
    assert (f.task.category, f.category_trusted) == ("dependency-fix", False)
    out = controller.decide(w.step(), n)
    assert out["start"] == "no" and out["wait_reason"] == "high_risk"


def test_a_person_written_issue_is_not_a_task(w):
    fp = model.fingerprint("dependency-fix", W.REPO, "x:y")
    i = w.as_("dev").request("POST", f"/repos/{W.REPO}/issues", {"title": "t", "body": names.issue_marker(fp)})
    w.label(i["number"], names.LABEL_TASK, by="dev")
    w.label(i["number"], "si:dependency-fix", by="dev")
    out = controller.decide(w.step(), i["number"])
    assert out["start"] == "no" and "not a self-improvement task" in out["why"]
    assert dedupe.find_open(w.fake, W.REPO, fp) is None


def test_attempts_are_distinct_head_commits_with_a_finished_gate_run(w):
    n = w.task_issue()
    controller.decide(w.step(), n)
    pr = w.agent_pr(n)
    w.gate(pr, "failure", minutes=10)
    w.gate(pr, "failure", minutes=5, run_attempt=2)          # a re-run of the same commit
    from c1_actions import add_run
    add_run(w.fake, W.REPO, w.head(pr), w.r["pulls"][str(pr)]["head"]["ref"], "success",
            path=".github/workflows/codeql.yml", minutes=7)  # not the gate: minutes only
    w.push(pr)
    w.gate(pr, None)                                         # still running: not an attempt
    t = w.step().facts(n).task
    assert t.attempts == 1 and t.pr_number == pr and t.branch.startswith("harness-si/")
    assert t.usage.minutes == pytest.approx(22)
    assert t.state == "working" and t.started_by == "policy"


def test_pull_request_must_be_in_a_reserved_branch_space(w):
    n = w.task_issue()
    pr = w.as_("dev").request("POST", f"/repos/{W.REPO}/pulls", {
        "title": "t", "head": "feature/sneaky", "base": "main", "body": names.MARK_PR.format(issue=n)})
    assert ghfacts.pr_issue_number(pr) is None
    assert w.step().facts(n).pr is None


def test_state_follows_labels_and_the_pull_request(w):
    n = w.task_issue("repo-config")
    assert w.step().facts(n).task.state == "waiting"
    w.label(n, names.LABEL_NEEDS_HUMAN, by=W.HARNESS)
    assert w.step().facts(n).task.state == "needs-human"
    w.as_(W.HARNESS).request("PATCH", f"/repos/{W.REPO}/issues/{n}", {"state": "closed", "state_reason": "not_planned"})
    assert w.step().facts(n).task.state == "closed"
    assert model.Task.from_dict(ghfacts.task(w.fake, W.REPO, n, W.settings()).to_dict()).state == "closed"


# ---------------------------------------------------------------- dedupe


def test_find_open_and_cooldown(w):
    n = w.task_issue(identity="coverage:language:go:code-scanning")
    fp = model.fingerprint("dependency-fix", W.REPO, "coverage:language:go:code-scanning")
    assert dedupe.find_open(w.fake, W.REPO, fp) == n
    now = ghfacts.parse_time(w.fake.now())
    assert not dedupe.in_cooldown(w.fake, W.REPO, fp, 30, now)
    w.as_("lead").request("PATCH", f"/repos/{W.REPO}/issues/{n}", {"state": "closed", "state_reason": "not_planned"})
    assert dedupe.find_open(w.fake, W.REPO, fp) is None
    assert dedupe.in_cooldown(w.fake, W.REPO, fp, 30, now)
    assert not dedupe.in_cooldown(w.fake, W.REPO, fp, 30, now + timedelta(days=31))
    assert not dedupe.in_cooldown(w.fake, W.REPO, fp, 0, now)
    # a snoozed suggestion is not in cooldown: its snooze date decides (Addendum A1)
    w.label(n, names.LABEL_SNOOZE)
    assert not dedupe.in_cooldown(w.fake, W.REPO, fp, 30, now)


def test_closed_as_completed_is_not_a_cooldown(w):
    n = w.task_issue(identity="a:b")
    fp = model.fingerprint("dependency-fix", W.REPO, "a:b")
    w.as_("lead").request("PATCH", f"/repos/{W.REPO}/issues/{n}", {"state": "closed", "state_reason": "completed"})
    assert not dedupe.in_cooldown(w.fake, W.REPO, fp, 30, ghfacts.parse_time(w.fake.now()))


def test_accepted_gaps_match_identity_or_fingerprint_until_they_expire():
    from datetime import date
    s = W.settings(accepted_gaps=({"signal": "coverage:language:go:code-scanning", "owner": "lead", "reason": "r",
                                   "expires": "2027-01-31"},))
    sig = model.Signal(kind="coverage", category="repo-config", repo=W.REPO, identity="coverage:language:go:code-scanning",
                       title="t")
    assert dedupe.accepted(s, sig, date(2027, 1, 31))
    assert dedupe.accepted(s, sig, date(2027, 2, 1)) is None
    s2 = W.settings(accepted_gaps=({"signal": sig.fingerprint, "owner": "lead", "reason": "r", "expires": "2027-01-31"},))
    assert dedupe.accepted(s2, sig, date(2027, 1, 1))
