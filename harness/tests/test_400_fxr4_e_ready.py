"""4.0.0 FXR4-E: a refused "mark ready" (or "back to draft") call stops the task as ready_refused.

Before: GitHub refusing markPullRequestReadyForReview (an App token without Contents write, no ready
token in the job) raised GitHubError, the command exited 2 before its out file, and the task stayed
harness-working with nobody told (LIVE4-1 part left by group A). Now the task is handed to a person
with GitHub's answer, and the command's answer is next=stop (exit 1, a decision)."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
import si_c1_world as W  # noqa: E402

from harnesslib.selfimprove import controller, ghfacts, names  # noqa: E402
from harnesslib.selfimprove import gh as ghmod  # noqa: E402
from harnesslib.selfimprove.model import StopReason  # noqa: E402

PASS = {"verdict": "pass", "findings": []}


class Refusing:
    def __init__(self, exc=None):
        self.exc = exc or ghmod.GitHubError(403, "Resource not accessible by integration", "/graphql")

    def graphql(self, query, variables=None, headers=None):
        raise self.exc


def _green_task():
    w = W.World()
    n = w.task_issue()
    assert controller.decide(w.step(), n)["start"] == "yes"
    pr = w.agent_pr(n)
    assert controller.judge(w.step(), w.gate(pr, "success")["id"])["next"] == "review"
    return w, n, pr


def test_a_refused_ready_call_stops_the_task_with_githubs_answer():
    w, n, pr = _green_task()
    step = w.step()
    step.ready_gh = Refusing()
    out = controller.apply_review(step, n, PASS)
    assert (out["next"], out["stop_reason"]) == ("stop", StopReason.READY_REFUSED.value)
    assert names.LABEL_NEEDS_HUMAN in w.labels(n) and names.LABEL_WORKING not in w.labels(n)
    stop = ghfacts.last(ghfacts.records(w.fake, W.REPO, n, step.writers), "stop")
    assert stop is not None and stop.fields.get("reason") == "ready_refused"
    text = "\n".join(w.comments(n))
    assert "GitHub refused to mark ready for review pull request" in text and "Resource not accessible" in text
    assert "Contents write" in text
    assert w.draft(pr)                                       # nothing was marked ready
    assert not any(r.kind == "ready" for r in ghfacts.records(w.fake, W.REPO, n, step.writers))


def test_a_refused_draft_call_for_a_pull_request_marked_ready_early_stops_too():
    w = W.World()
    n = w.task_issue()
    controller.decide(w.step(), n)
    pr = w.agent_pr(n, draft=False)                          # a person marked it ready before the harness did
    step = w.step()
    step.ready_gh = Refusing()
    out = controller.judge(step, w.gate(pr, "success")["id"])
    assert (out["next"], out["stop_reason"]) == ("stop", "ready_refused")
    assert names.LABEL_NEEDS_HUMAN in w.labels(n)
    assert any("put back to draft" in c for c in w.comments(n))


def test_an_unreadable_switch_is_still_red_not_a_stop():
    w, n, pr = _green_task()
    step = w.step()
    step.ready_gh = Refusing(ghmod.SwitchUnreadable(0, "HARNESS_SELF_IMPROVE could not be read live", "x"))
    with pytest.raises(ghmod.SwitchUnreadable):
        controller.apply_review(step, n, PASS)


def test_the_reason_has_words_and_is_documented():
    assert StopReason.READY_REFUSED.value in controller.STOP_WORDS
    doc = (HARNESS / "docs" / "SELF-IMPROVEMENT.md").read_text()
    assert "`ready_refused`" in doc and "`no_change`" in doc


def test_fix5_6_a_refused_draft_call_in_the_confirmation_path_stops_the_task():
    """The final gate on the ready pull request was red: back to draft and the run repeated once. A refused
    draft call there stops the task as ready_refused (it was a bare call: exit 2, nobody told)."""
    w, n, pr = _green_task()
    out = controller.apply_review(w.step(), n, PASS)
    assert out["next"] == "confirm" and not w.draft(pr)
    step = w.step()
    step.ready_gh = Refusing()
    out = controller.judge(step, w.gate(pr, "failure")["id"])
    assert (out["next"], out["stop_reason"]) == ("stop", StopReason.READY_REFUSED.value)
    assert names.LABEL_NEEDS_HUMAN in w.labels(n)
    assert any("GitHub refused to put back to draft" in c for c in w.comments(n))
    assert not any(r.kind == "confirm" for r in ghfacts.records(w.fake, W.REPO, n, step.writers))
