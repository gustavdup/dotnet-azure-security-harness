"""4.0.0 FX-R5 group H, FIX5-7: "the default branch moved over the patch's files" and every other "the push
could not go ahead" case stop as push_blocked, not patch_refused: SI-1 (si1-guard-violation) fires on guard
reasons only, so a normal merge while the AI worked no longer sends a security alert. A go-ahead given after
the stop retries, as for no_change."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from harnesslib.selfimprove import controller
from harnesslib.selfimprove.engines import runner
from harnesslib.selfimprove.model import StopReason

HARNESS = Path(__file__).resolve().parents[1]


class Cmp:
    def __init__(self, answer):
        self.answer = answer

    def request(self, method, path, body=None, params=None, headers=None):
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


@pytest.mark.parametrize("answer,words", [
    ({"status": "ahead", "files": [{"filename": "harness/CHANGELOG.md"}]}, "which the patch also changes"),
    ({"status": "diverged", "files": []}, "not a later commit"),
    ({"status": "ahead", "files": [{"filename": f"f{i}"} for i in range(runner.COMPARE_FILES_CAP)]}, "too many"),
])
def test_catch_up_refuses_as_push_blocked(answer, words):
    with pytest.raises(runner.Refusal) as e:
        runner.catch_up(Cmp(answer), "acme/app", "a" * 40, "b" * 40, ["harness/CHANGELOG.md"])
    assert e.value.stop_reason == StopReason.PUSH_BLOCKED.value and words in " ".join(e.value.details)


def test_an_unreadable_compare_is_push_blocked_too():
    from harnesslib.selfimprove.gh import GitHubError
    with pytest.raises(runner.Refusal) as e:
        runner.catch_up(Cmp(GitHubError(502, "bad gateway", "/compare")), "acme/app", "a" * 40, "b" * 40, ["x"])
    assert e.value.stop_reason == StopReason.PUSH_BLOCKED.value


def _bicep_list(name: str) -> set:
    text = (HARNESS / "azure" / "github" / "alerts.bicep").read_text()
    m = re.search(rf"^var {name} = '(.*)'$", text, re.M)
    return set(re.findall(r'"([a-z_]+)"', m.group(1)))


def test_push_blocked_is_no_guard_reason_and_a_go_ahead_retries_it():
    assert StopReason.PUSH_BLOCKED.value not in _bicep_list("siGuardReasons")
    assert StopReason.PUSH_BLOCKED.value in controller.RETRY_BY_GO_AHEAD
    assert StopReason.PATCH_REFUSED.value not in controller.RETRY_BY_GO_AHEAD
    assert "not a guard refusal" in controller.STOP_WORDS[StopReason.PUSH_BLOCKED.value]
    doc = (HARNESS / "docs" / "SELF-IMPROVEMENT.md").read_text()
    assert "`push_blocked`" in doc


@pytest.mark.parametrize("exc,want", [
    (runner.PushBlocked("the checkout is at aaa, the branch at bbb"), "push_blocked"),
    (runner.EngineError("the patch file does not match its facts file"), "patch_refused"),   # a tampered facts file
])
def test_the_push_jobs_hand_over_names_a_moved_branch_apart(monkeypatch, exc, want):
    import argparse

    from harnesslib.selfimprove import gh as G
    seen = {}
    monkeypatch.setattr(runner, "_settings", lambda: object())
    monkeypatch.setattr(G, "client", lambda *a, **k: object())
    monkeypatch.setattr(runner, "task_facts", lambda *a, **k: {"issue": {}})
    monkeypatch.setattr(runner, "require_working", lambda *a, **k: None)
    monkeypatch.setattr(runner, "run_push", lambda *a, **k: (_ for _ in ()).throw(exc))
    monkeypatch.setattr(runner, "_handover", lambda c, s, r, n, meta, rows: seen.update(meta=meta) or 1)
    a = argparse.Namespace(issue=4, patch="/nonexistent/change.patch", workdir="/tmp", task="", meta="", rows="",
                           branch="", dependabot_pr=0, handover="")
    assert runner.cmd_push(a) == 1 and seen["meta"]["refused"] == want


def test_a_moved_branch_with_a_persons_commit_is_push_blocked():
    class G:
        def request(self, method, path, body=None, params=None, headers=None):
            return {"message": "a person's commit"}
    e = runner._moved(G(), "acme/app", "c" * 40, "the checkout is at a, the branch at c", 4)
    assert isinstance(e, runner.PushBlocked) and not isinstance(e, runner.BranchMoved)
