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
