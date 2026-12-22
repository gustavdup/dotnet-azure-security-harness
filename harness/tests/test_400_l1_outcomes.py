"""4.0.0 group L1: outcomes of agent pull requests (plan 3.11): merged or rejected, the reason label,
changes requested, rollback (GitHub's own revert, cooldown), and the monthly lessons issue.
Everything on the fake GitHub (synthetic repo acme/app); no real call."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

PLANTS = Path(__file__).resolve().parents[1] / "validate" / "plants"
sys.path.insert(0, str(PLANTS))
import si_c1_world as W  # noqa: E402

sys.path.insert(0, str(PLANTS / "fakegh" / "handlers"))
import l1_outcomes as L  # noqa: E402

from harnesslib.selfimprove import controller, dedupe, names, outcomes  # noqa: E402

REPO = W.REPO


@pytest.fixture
def w(monkeypatch):
    world = W.World(people={"bob": "write", "agent-x": "write"})
    world.r["variables"][names.VAR_AGENT_LOGINS] = "agent-x"
    world.settings = W.settings()
    orig = controller.Step.from_env
    monkeypatch.setattr(controller.Step, "from_env",
                        classmethod(lambda cls, *a, **k: orig(env=world.env, settings=world.settings, client=world.fake)))
    return world


def _args(**kw):
    base = dict(pr=0, rows="", month="", dry_run=False, out="")
    base.update(kw)
    return SimpleNamespace(**base)


def _close(w, pr: int, merged: bool) -> None:
    p = w.r["pulls"][str(pr)]
    w.as_("lead").request("PATCH", f"/repos/{REPO}/pulls/{pr}", {"state": "closed"})
    p["closed_at"] = w.fake.now()
    if merged:
        p.update(merged=True, merged_at=w.fake.now(), merged_by={"login": "lead", "type": "User"})


def _harness_comments(w, n: int) -> list[str]:
    return [c["body"] for c in w.r["comments"].values()
            if c["issue_number"] == n and c["user"]["login"] == W.HARNESS]


def _task_pr(w, category="dependency-fix"):
    n = w.task_issue(category)
    return n, w.agent_pr(n)


def _rows(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


# ---------------------------------------------------------------- outcome


def test_merged_is_recorded_once_with_a_row(w, tmp_path, capsys):
    n, pr = _task_pr(w)
    _close(w, pr, merged=True)
    rows = tmp_path / "rows.jsonl"
    assert outcomes.cmd_outcome(_args(pr=pr, rows=str(rows))) == 0
    assert "outcome=merged" in capsys.readouterr().out
    assert outcomes.cmd_outcome(_args(pr=pr, rows=str(rows))) == 0       # a re-run adds nothing
    recs = [c for c in _harness_comments(w, n) if c.startswith(outcomes.MARK_PREFIX)]
    assert len(recs) == 1 and "kind=merged" in recs[0]
    r = _rows(rows)
    assert len(r) == 1 and r[0]["stage"] == "outcome" and r[0]["outcome"] == "merged" and r[0]["pr_number"] == pr
    assert r[0]["issue_number"] == n and r[0]["category"] == "dependency-fix" and r[0]["RecordType"] == names.RECORD_EVENT
    assert not _harness_comments(w, pr)                                   # no reason asked for a merge


def test_a_merge_clears_stale_state_labels_on_the_task(w, capsys):
    """L47 follow-up: a task stopped earlier (harness-needs-human) whose pull request a person then
    merged keeps no state label; an unmerged close leaves them for a person."""
    n, pr = _task_pr(w)
    W_labels = [names.LABEL_NEEDS_HUMAN, names.LABEL_WAITING, names.LABEL_WORKING]
    w.fake.request("POST", f"/repos/{REPO}/issues/{n}/labels", {"labels": W_labels})
    _close(w, pr, merged=True)
    assert outcomes.cmd_outcome(_args(pr=pr)) == 0
    assert "unlabel:" + names.LABEL_NEEDS_HUMAN in capsys.readouterr().out
    left = [lb["name"] for lb in w.fake.request("GET", f"/repos/{REPO}/issues/{n}")["labels"]]
    assert not set(W_labels) & set(left) and names.LABEL_TASK in left
    assert outcomes.cmd_outcome(_args(pr=pr)) == 0                       # idempotent
    n2, pr2 = _task_pr(w)
    w.fake.request("POST", f"/repos/{REPO}/issues/{n2}/labels", {"labels": [names.LABEL_NEEDS_HUMAN]})
    _close(w, pr2, merged=False)
    assert outcomes.cmd_outcome(_args(pr=pr2)) == 0
    assert names.LABEL_NEEDS_HUMAN in [lb["name"] for lb in w.fake.request("GET", f"/repos/{REPO}/issues/{n2}")["labels"]]


def test_closed_unmerged_asks_once_for_a_reason_then_records_it(w, tmp_path):
    n, pr = _task_pr(w)
    _close(w, pr, merged=False)
    rows = tmp_path / "rows.jsonl"
    assert outcomes.cmd_outcome(_args(pr=pr, rows=str(rows))) == 0
    asks = _harness_comments(w, pr)
    assert len(asks) == 1 and "si-reject:wrong-fix" in asks[0] and f"#{n}" in asks[0]
    assert outcomes.cmd_outcome(_args(pr=pr, rows=str(rows))) == 0
    assert len(_harness_comments(w, pr)) == 1                             # asked once
    w.label(pr, names.reject_label("too-big"), by="dev")
    assert outcomes.cmd_outcome(_args(pr=pr, rows=str(rows))) == 0
    assert outcomes.cmd_outcome(_args(pr=pr, rows=str(rows))) == 0
    recs = [c for c in _harness_comments(w, n) if c.startswith(outcomes.MARK_PREFIX)]
    assert [r.split(" ")[2] for r in recs] == ["kind=rejected", "kind=reason"]
    assert "reason=too-big" in recs[1] and "by=dev" in recs[1]
    assert [(r["outcome"], r["reason"]) for r in _rows(rows)] == [("rejected", "closed_unmerged"),
                                                                    ("rejected", "reject:too-big")]


@pytest.mark.parametrize("by", ["renovate[bot]", "agent-x", W.HARNESS])
def test_reason_label_from_a_bot_or_agent_does_not_count(w, by):
    n, pr = _task_pr(w)
    _close(w, pr, merged=False)
    w.label(pr, names.reject_label("not-needed"), by=by)
    assert outcomes.reason_label(w.fake, REPO, pr) == ("", "")
    outcomes.cmd_outcome(_args(pr=pr))
    assert not any("kind=reason" in c for c in _harness_comments(w, n))


def test_last_reason_label_applied_counts(w):
    n, pr = _task_pr(w)
    w.label(pr, names.reject_label("style"), by="dev")
    w.fake.tick(60)
    w.label(pr, names.reject_label("unsafe"), by="bob")
    assert outcomes.reason_label(w.fake, REPO, pr) == ("unsafe", "bob")


def test_changes_requested_by_a_person_is_recorded_per_review(w, tmp_path):
    n, pr = _task_pr(w)
    L.add_review(w.fake, REPO, pr, "dev")
    L.add_review(w.fake, REPO, pr, "renovate[bot]")                     # a bot's review is not a person's verdict
    L.add_review(w.fake, REPO, pr, "dev", state="APPROVED")
    rows = tmp_path / "rows.jsonl"
    assert outcomes.cmd_outcome(_args(pr=pr, rows=str(rows))) == 0
    assert outcomes.cmd_outcome(_args(pr=pr, rows=str(rows))) == 0
    recs = [c for c in _harness_comments(w, n) if "kind=changes" in c]
    assert len(recs) == 1 and "by=dev" in recs[0]
    assert [(r["outcome"], r["reason"]) for r in _rows(rows)] == [("rejected", "changes_requested")]
    assert len(_harness_comments(w, pr)) == 1                             # one ask for a reason
    L.add_review(w.fake, REPO, pr, "bob")
    outcomes.cmd_outcome(_args(pr=pr, rows=str(rows)))
    assert len([c for c in _harness_comments(w, n) if "kind=changes" in c]) == 2
    assert len(_harness_comments(w, pr)) == 1


def test_a_person_pull_request_is_not_judged(w, capsys):
    n = w.task_issue()
    pr = w.as_("dev").request("POST", f"/repos/{REPO}/pulls", {"title": "mine", "head": "feature/x", "base": "main",
                                                              "body": names.MARK_PR.format(issue=n)})["number"]
    _close(w, pr, merged=False)
    assert outcomes.cmd_outcome(_args(pr=pr)) == 0
    assert "outcome=none" in capsys.readouterr().out and not w.fake.writes("POST")[-1][2].endswith("/comments")


def test_agent_branch_on_an_issue_a_person_wrote_is_not_judged(w, capsys):
    n = w.as_("dev").request("POST", f"/repos/{REPO}/issues", {"title": "x", "body": names.issue_marker("a" * 24)})["number"]
    pr = w.agent_pr(n)
    _close(w, pr, merged=False)
    assert outcomes.cmd_outcome(_args(pr=pr)) == 0
    assert "outcome=none" in capsys.readouterr().out and not _harness_comments(w, pr)


def test_switched_off_before_the_write_does_nothing(w, capsys):
    n, pr = _task_pr(w)
    _close(w, pr, merged=True)
    w.switch("off")
    before = len(w.fake.writes())
    assert outcomes.cmd_outcome(_args(pr=pr)) == 0
    assert "self-improvement is off" in capsys.readouterr().out and len(w.fake.writes()) == before


# ---------------------------------------------------------------- rollback


def _merged_with_rollback(w, by="lead"):
    n, pr = _task_pr(w)
    _close(w, pr, merged=True)
    w.as_(W.HARNESS).request("PATCH", f"/repos/{REPO}/issues/{n}", {"state": "closed"})   # Fixes #n closed it
    w.fake.tick(60)
    w.label(pr, names.LABEL_ROLLBACK, by=by)
    return n, pr


def test_rollback_opens_the_revert_and_blocks_the_signal(w, tmp_path, capsys):
    n, pr = _merged_with_rollback(w)
    w.label(pr, names.reject_label("unsafe"), by="lead")
    fp = w.r["issues"][str(n)]["body"].split("fingerprint=")[1][:24]
    assert not dedupe.in_cooldown(w.fake, REPO, fp, 30, w.fake.now())   # closed as completed: no cooldown
    rows = tmp_path / "rows.jsonl"
    assert outcomes.cmd_rollback(_args(pr=pr, rows=str(rows))) == 0
    out = capsys.readouterr().out
    revert = int(out.split("revert=")[1].split()[0])
    rp = w.r["pulls"][str(revert)]
    assert rp["base"]["ref"] == "main" and not rp["draft"] and rp["head"]["ref"].startswith(f"revert-{pr}-")
    body = w.r["issues"][str(revert)]["body"]
    assert f"Reverts #{pr}" in body and "`lead`" in body and "unsafe" in body and "@" not in body
    issue = w.r["issues"][str(n)]
    assert issue["state"] == "closed" and issue["state_reason"] == "not_planned"
    assert dedupe.in_cooldown(w.fake, REPO, fp, 30, w.fake.now())
    assert any(f"kind=rollback pr={pr} revert={revert}" in c for c in _harness_comments(w, n))
    assert [(r["outcome"], r["reason"]) for r in _rows(rows)] == [("rejected", "rollback")]
    # a second run opens no second revert
    count = len(w.r["pulls"])
    assert outcomes.cmd_rollback(_args(pr=pr)) == 0
    assert len(w.r["pulls"]) == count and "already rolled back" in capsys.readouterr().out


def test_rollback_without_a_reason_asks_for_one(w):
    n, pr = _merged_with_rollback(w)
    assert outcomes.cmd_rollback(_args(pr=pr)) == 0
    assert any("si-reject:" in c and "rolled back" in c for c in _harness_comments(w, pr))


@pytest.mark.parametrize("by,listed,why", [
    ("dev", (), "not a repo admin"),
    ("bob", ("lead",), "not listed in go_ahead_by"),
    ("renovate[bot]", (), "is a bot"),
    ("agent-x", ("agent-x",), "agent identity"),
    ("reader", ("reader",), "has read permission"),
])
def test_rollback_label_that_does_not_count_is_removed(w, tmp_path, by, listed, why, capsys):
    import dataclasses
    w.settings = dataclasses.replace(w.settings, go_ahead_by=listed)
    n, pr = _merged_with_rollback(w, by=by)
    rows = tmp_path / "rows.jsonl"
    count = len(w.r["pulls"])
    assert outcomes.cmd_rollback(_args(pr=pr, rows=str(rows))) == 1
    assert why in capsys.readouterr().out
    assert names.LABEL_ROLLBACK not in w.labels(pr) and len(w.r["pulls"]) == count
    assert w.r["issues"][str(n)]["state_reason"] == "completed"
    r = _rows(rows)
    assert len(r) == 1 and r[0]["stage"] == "misuse" and r[0]["outcome"] == "refused" and r[0]["actor"] == by


def test_listed_writer_may_roll_back(w):
    import dataclasses
    w.settings = dataclasses.replace(w.settings, go_ahead_by=("bob",))
    n, pr = _merged_with_rollback(w, by="bob")
    assert outcomes.cmd_rollback(_args(pr=pr)) == 0


def test_rollback_of_an_unmerged_pull_request_is_refused(w):
    n, pr = _task_pr(w)
    w.label(pr, names.LABEL_ROLLBACK, by="lead")
    count = len(w.r["pulls"])
    assert outcomes.cmd_rollback(_args(pr=pr)) == 1
    assert len(w.r["pulls"]) == count and names.LABEL_ROLLBACK not in w.labels(pr)


def test_rollback_without_the_label_does_nothing(w, capsys):
    n, pr = _task_pr(w)
    _close(w, pr, merged=True)
    before = len(w.fake.writes())
    assert outcomes.cmd_rollback(_args(pr=pr)) == 0
    assert "rollback=none" in capsys.readouterr().out and len(w.fake.writes()) == before


def test_revert_github_refuses_is_reported_not_retried(w, tmp_path):
    n, pr = _merged_with_rollback(w)
    w.r["pulls"][str(pr)]["_revert_fails"] = "The revert does not apply cleanly"
    rows = tmp_path / "rows.jsonl"
    count = len(w.r["pulls"])
    assert outcomes.cmd_rollback(_args(pr=pr, rows=str(rows))) == 2
    assert len(w.r["pulls"]) == count
    assert any("could not create the revert" in c for c in _harness_comments(w, pr))
    assert [(r["outcome"], r["reason"]) for r in _rows(rows)] == [("error", "rollback")]
    assert not any("kind=rollback" in c for c in _harness_comments(w, n))


def test_rollback_on_a_person_pull_request_does_nothing(w, capsys):
    pr = w.as_("dev").request("POST", f"/repos/{REPO}/pulls", {"title": "mine", "head": "feature/y", "base": "main",
                                                              "body": "text"})["number"]
    _close(w, pr, merged=True)
    w.label(pr, names.LABEL_ROLLBACK, by="lead")
    count = len(w.r["pulls"])
    assert outcomes.cmd_rollback(_args(pr=pr)) == 0
    assert len(w.r["pulls"]) == count and "rollback=none" in capsys.readouterr().out


# ---------------------------------------------------------------- lessons


def _month_world(w):
    """Five agent pull requests in 2026-11 and one in 2026-12."""
    w.fake.state["_now"] = "2026-11-10T10:00:00Z"
    a, pa = _task_pr(w, "dependency-fix")
    _close(w, pa, merged=True)
    b, pb = _task_pr(w, "dependency-fix")
    _close(w, pb, merged=False)
    w.label(pb, names.reject_label("wrong-fix"), by="dev")
    c, pc = _task_pr(w, "missing-test")
    L.add_review(w.fake, REPO, pc, "dev")
    _close(w, pc, merged=False)
    d, pd = _task_pr(w, "missing-test")
    _close(w, pd, merged=True)
    w.label(pd, names.LABEL_ROLLBACK, by="lead")
    assert outcomes.cmd_rollback(_args(pr=pd)) == 0
    e, pe = _task_pr(w, "repo-config")
    _close(w, pe, merged=False)
    w.label(pe, names.reject_label("wrong-fix"), by="bob")
    w.fake.state["_now"] = "2026-12-02T10:00:00Z"
    f, pf = _task_pr(w, "repo-config")
    _close(w, pf, merged=True)
    return dict(pa=pa, pb=pb, pc=pc, pd=pd, pe=pe, pf=pf)


def test_lessons_counts_reasons_and_proposals(w):
    p = _month_world(w)
    data = outcomes.gather(w.fake, REPO, "2026-11", w.step().writers)
    assert [x["pr"] for x in data["prs"]] == sorted([p["pa"], p["pb"], p["pc"], p["pd"], p["pe"]])
    assert data["categories"]["dependency-fix"] == {"closed": 2, "merged": 1, "rejected": 1, "rolled_back": 0, "changes": 0}
    assert data["categories"]["missing-test"] == {"closed": 2, "merged": 1, "rejected": 1, "rolled_back": 1, "changes": 1}
    assert data["reasons"] == {"wrong-fix": 2, "none": 2}
    title, body = outcomes.render_lessons(data)
    assert body.startswith(names.MARK_LESSONS + "\n" + outcomes.MONTH_MARK.format(month="2026-11"))
    assert title == "Self-improvement lessons 2026-11"
    assert "| dependency-fix | 2 | 1 | 1 | 50% | 0 | 0 |" in body
    assert "| missing-test | 2 | 1 | 1 | 0% | 1 | 1 |" in body
    for key in ("wrong-fix", "none", "rollback", "changes"):
        assert outcomes.PROPOSALS[key] in body
    assert outcomes.PROPOSALS["style"] not in body and chr(0x2014) not in body and "@" not in body


def test_lessons_issue_is_one_per_month_and_kept_current(w, capsys):
    p = _month_world(w)
    assert outcomes.cmd_lessons(_args(month="2026-11")) == 0
    num = int(capsys.readouterr().out.split("issue=")[1].split()[0])
    assert w.r["issues"][str(num)]["user"]["login"] == W.HARNESS
    assert names.LABEL_TASK not in w.labels(num)                          # not a task issue
    assert outcomes.cmd_lessons(_args(month="2026-11")) == 0
    assert "lessons=current" in capsys.readouterr().out
    w.label(p["pa"], names.reject_label("style"), by="dev")                # merged: no reason counted
    w.label(p["pc"], names.reject_label("too-big"), by="dev")
    assert outcomes.cmd_lessons(_args(month="2026-11")) == 0
    assert f"lessons=updated\nissue={num}" in capsys.readouterr().out
    assert outcomes.PROPOSALS["too-big"] in w.r["issues"][str(num)]["body"]
    # a person's copy of the marker is not the harness's issue
    w.as_("dev").request("POST", f"/repos/{REPO}/issues", {"title": "fake", "body": w.r["issues"][str(num)]["body"]})
    assert outcomes.find_lessons(w.fake, REPO, "2026-11", w.step().writers)["number"] == num


def test_lessons_month_without_agent_pull_requests_opens_nothing(w, capsys):
    before = len(w.r["issues"])
    assert outcomes.cmd_lessons(_args(month="2026-10")) == 0
    assert "lessons=none" in capsys.readouterr().out and len(w.r["issues"]) == before


def test_lessons_dry_run_writes_nothing(w, tmp_path, capsys):
    _month_world(w)
    before = len(w.fake.writes())
    out = tmp_path / "lessons.md"
    assert outcomes.cmd_lessons(_args(month="2026-11", dry_run=True, out=str(out))) == 0
    assert len(w.fake.writes()) == before and out.read_text().startswith(names.MARK_LESSONS)
    assert "Self-improvement lessons 2026-11" in capsys.readouterr().out


@pytest.mark.parametrize("bad", ["2026-13", "26-11", "2026/11", ""])
def test_lessons_month_must_be_a_month(w, bad):
    assert outcomes.cmd_lessons(_args(month=bad)) == 2


def test_previous_month():
    assert outcomes.previous_month(datetime(2027, 1, 1, tzinfo=timezone.utc)) == "2026-12"
    assert outcomes.previous_month(datetime(2026, 12, 22, tzinfo=timezone.utc)) == "2026-11"


def test_markers_are_strict():
    m = outcomes.marker("rollback", pr=3, revert=9, by="a b@c", reason="")
    assert m == "<!-- harness-si:outcome kind=rollback pr=3 revert=9 by=a-b@c -->"
    assert outcomes.parse_marker(m + "\ntext") == ("rollback", {"pr": "3", "revert": "9", "by": "a-b@c"})
    assert outcomes.parse_marker("x\n" + m) is None
    with pytest.raises(ValueError):
        outcomes.marker("approve")


def test_revert_body_carries_the_marker_and_a_clean_title(w, capsys):
    n, pr = _merged_with_rollback(w)
    w.r["issues"][str(pr)]["title"] = "Fix for #1, fixes #2 @someone"
    assert outcomes.cmd_rollback(_args(pr=pr)) == 0
    revert = int(capsys.readouterr().out.split("revert=")[1].split()[0])
    i = w.r["issues"][str(revert)]
    assert i["body"].split("\n")[0] == outcomes.REVERT_MARK.format(pr=pr, issue=n)
    assert i["title"].startswith(f"Revert #{pr}: ") and "`#2`" in i["title"] and "`@someone`" in i["title"]


def test_a_crash_is_could_not_run_not_no(w, monkeypatch):
    n, pr = _task_pr(w)
    monkeypatch.setattr(outcomes, "records", lambda *a, **k: (_ for _ in ()).throw(KeyError("boom")))
    assert outcomes.cmd_outcome(_args(pr=pr)) == 2
