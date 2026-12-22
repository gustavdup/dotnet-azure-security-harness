"""FX-R2 bucket SI: fixes from the 4.0.0 release reviews (self-improvement code, HX-BOTPR, detectors).
Each test names the review row it covers."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from harnesslib import botpr
from harnesslib.selfimprove import names
from harnesslib.selfimprove.engines import runner
from harnesslib.selfimprove.engines.base import EngineRequest

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
import a2_runner_world as W  # noqa: E402


# ---------------------------------------------------------------- SI-8: the runner passes the editable kinds

def test_si8_runner_guard_gets_the_editable_workflow_kinds_from_config_load(tmp_path, monkeypatch):
    seen = []

    def fake_guard(repo_root, patch_path, category, harness_repo, go_ahead, editable_workflow_kinds=(), **kw):
        seen.append(tuple(editable_workflow_kinds))
        return botpr.Verdict(True)
    monkeypatch.setattr(botpr, "guard_patch", fake_guard)
    world = W.World(tmp_path)
    s = W.settings(world.root)
    assert s.agent_editable_workflows == ("code-scanning",)      # what config.load gives: kind names
    eng = runner.RunnerEngine(checkout=world.checkout, provider=W.Coder(W.write("tests/test_more.py", "x = 1\n")),
                              settings=s, env={})
    req = EngineRequest(repo=W.REPO, issue_number=world.issue, category="missing-test", spec=s.role("code"),
                        instructions="x", branch=names.task_branch(world.issue, "Add a test for calc"),
                        base_ref="main", attempt=1, pr_number=None)
    r = eng.start(world.guarded(s), req)
    assert r.started and seen == [("code-scanning",)]


# ---------------------------------------------------------------- SIGATE2-1, -3, -7: the issue body

import dataclasses  # noqa: E402

from harnesslib.selfimprove import config, controller, issues  # noqa: E402
from harnesslib.selfimprove.model import Evidence, Signal  # noqa: E402

sys.path.insert(0, str(HARNESS / "validate" / "plants" / "fakegh"))
import fakeapi  # noqa: E402

REPO = "acme/app"


def _settings():
    return dataclasses.replace(config.load(), enabled=True)


def _signal(**kw):
    d = dict(kind="check-error", category="harness-fix", repo=REPO, identity="errors:hx-thing:error",
             title="HX-THING reports ERROR", summary="The check ends ERROR two nights in a row.",
             evidence=[Evidence("HX-THING", "harness/lib/x.py", 1, "boom")], affected=["harness/lib/"])
    d.update(kw)
    return Signal(**d)


def _crlf(body: str) -> str:
    return body.replace("\r\n", "\n").replace("\n", "\r\n")


def test_sigate2_1_a_body_with_windows_line_ends_still_splits_and_has_its_plan():
    _t, body = issues.render(_signal(), _settings(), issues.IssueText(plan="1. Fix the parser."))
    web = _crlf(body)
    assert issues.splits(web) and issues.has_plan(web)
    _h, secs, _t2 = issues.split_sections(web)
    assert "Fix the parser." in secs[issues.PLAN_SECTION]
    assert botpr.plan_paths_from_body(web.replace("none yet: a person writes", "`harness/lib/x.py` (person)")) \
        == ["harness/lib/x.py"]


def test_sigate2_1_replace_keeps_a_persons_edit_and_never_falls_back_to_the_fresh_render():
    s, st = _signal(), _settings()
    _t, body = issues.render(s, st, issues.IssueText(plan="1. Fix the parser."))
    web = _crlf(body.replace("- May change: none yet", "- May change: `harness/lib/x.py`; none yet"))
    _t, fresh = issues.render(_signal(evidence=[Evidence("HX-THING", "harness/lib/x.py", 2, "boom again")]), st)
    merged = issues.replace_sections(web, fresh, (issues.SECTIONS[1], issues.SECTIONS[2]))
    assert "boom again" in merged and "Fix the parser." in merged and "`harness/lib/x.py`" in merged
    broken = "a person removed every heading\r\nMay change: `x`"
    assert not issues.splits(broken)
    assert issues.replace_sections(broken, fresh, (issues.SECTIONS[1],)) == broken


def test_sigate2_1_open_or_update_keeps_a_body_without_headings_and_says_so():
    g, st, s = fakeapi.FakeGitHub.empty(REPO), _settings(), _signal()
    n = issues.open_or_update(g, REPO, s, st)
    rec = g.repo(REPO)["issues"][str(n)]
    rec["body"] = rec["body"].split("\n", 1)[0] + "\r\nthe person rewrote it all\r\n"
    kept = rec["body"]
    assert issues.open_or_update(g, REPO, s, st) == n
    assert g.repo(REPO)["issues"][str(n)]["body"] == kept
    assert any("no longer has the harness's section headings" in c["body"] for c in g.repo(REPO)["comments"].values())


def test_sigate2_1_decide_starts_a_task_whose_body_a_person_saved_from_the_web_page():
    import si_c1_world as C1
    w = C1.World()
    n = w.task_issue("dependency-fix")
    rec = w.r["issues"][str(n)]
    rec["body"] = _crlf(rec["body"])          # stored as GitHub stores a browser edit
    assert issues.has_plan(rec["body"])
    out = controller.decide(w.step(), n)
    assert out["start"] == "yes", out


def test_sigate2_3_publish_keeps_the_persons_may_change_line():
    g, st, s = fakeapi.FakeGitHub.empty(REPO), _settings(), _signal()
    n = issues.open_or_update(g, REPO, s, st)
    rec = g.repo(REPO)["issues"][str(n)]
    rec["body"] = _crlf(rec["body"].replace(
        "- May change: " + issues.DEFAULT_PATHS["harness-fix"], "- May change: `harness/lib/x.py`"))
    issues.publish(g, REPO, n, s, st, {"plan": ("1. Fix the parser.", None)})
    body = g.repo(REPO)["issues"][str(n)]["body"]
    assert "Fix the parser." in body and botpr.plan_paths_from_body(body) == ["harness/lib/x.py"]
    assert body.count(names.MARK_SCOPE) == 1


def test_sigate2_3_publish_rewrites_a_body_without_headings_and_says_so():
    g, st, s = fakeapi.FakeGitHub.empty(REPO), _settings(), _signal()
    n = issues.open_or_update(g, REPO, s, st)
    rec = g.repo(REPO)["issues"][str(n)]
    rec["body"] = rec["body"].split("\n", 1)[0] + "\nall gone\n"
    issues.publish(g, REPO, n, s, st, {"plan": ("1. Fix the parser.", None)})
    assert issues.has_plan(g.repo(REPO)["issues"][str(n)]["body"])
    assert any("written again" in c["body"] for c in g.repo(REPO)["comments"].values())


def test_sigate2_7_white_space_rules_agree():
    assert issues.ai_text(" ## Evidence\nmore") == "Evidence\nmore"
    _t, body = issues.render(_signal(allowed_paths=["harness/lib/x.py"]), _settings(),
                             issues.IssueText(plan="line\n ```\nnever closed"))
    assert botpr.plan_paths_from_body(body) == ["harness/lib/x.py"]
