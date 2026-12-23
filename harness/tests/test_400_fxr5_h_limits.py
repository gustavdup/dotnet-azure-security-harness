"""4.0.0 FX-R5 group H, FIX5-10 (the rest of LIVE4-7): a role with an output schema gets at least 6 turns
(the structured answer may need a second try), and a code call that ends at its turn or time limit keeps
the edits it made: they are pushed as the attempt and the full gate judges them, with the spend estimated
at the call's cap (never as nothing). A limit with no edit, or any other provider error, stops as before."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from harnesslib import botpr
from harnesslib.selfimprove import model, providers
from harnesslib.selfimprove.engines import runner
from harnesslib.selfimprove.engines.base import EngineError
from harnesslib.selfimprove.model import RoleSpec
from harnesslib.selfimprove.providers import ProviderError, RoleCall
from harnesslib.selfimprove.providers import _cli

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
import a2_runner_world as W  # noqa: E402

TEST_FILE = "def test_more():\n    assert True\n"
MAX_TURNS = json.dumps({"type": "result", "subtype": "error_max_turns", "is_error": True, "usage": {}})


def _provider(name, stdout, returncode=1):
    def run(argv, **kw):
        return subprocess.CompletedProcess(argv, returncode, stdout, "")
    env = {"HARNESS_SI_CLAUDE_OAUTH_TOKEN": "t", "HARNESS_SI_ANTHROPIC_API_KEY": "k"}
    return providers.get(name, runner=run, which=lambda b: "/usr/bin/" + b, env=env)


@pytest.mark.parametrize("role,want", [("review", 6), ("review_issue", 6), ("plan", 4), ("create_issue", 4)])
def test_schema_roles_get_six_turns(role, want):
    schema = model.ROLE_OUTPUT_SCHEMA.get(model.Role(role))
    call = RoleCall(role=role, instructions="x", output_schema=schema, tools="none")
    assert _cli.turns(call) == want
    assert _cli.turns(RoleCall(role=role, instructions="x", output_schema=schema, max_turns=2)) == 2


@pytest.mark.parametrize("name", ["claude", "claude-subscription"])
@pytest.mark.parametrize("returncode", [0, 1])
def test_a_turn_limit_is_marked_as_a_limit(name, returncode):
    with pytest.raises(ProviderError) as e:
        _provider(name, MAX_TURNS, returncode).run(RoleSpec("code", name), RoleCall(role="plan", instructions="x"))
    assert e.value.limit == "turns"
    other = json.dumps({"type": "result", "subtype": "error_during_execution", "is_error": True, "usage": {}})
    with pytest.raises(ProviderError) as e:
        _provider(name, other, returncode).run(RoleSpec("code", name), RoleCall(role="plan", instructions="x"))
    assert e.value.limit == ""


def test_a_timeout_is_marked_as_a_limit(monkeypatch):
    def slow(*a, **k):
        raise subprocess.TimeoutExpired("claude", 1)
    cli = _cli.Cli("claude", runner=slow, which=lambda b: "/usr/bin/" + b)
    with pytest.raises(ProviderError) as e:
        cli.run(["claude"], "p", {}, ".", 1)
    assert e.value.limit == "time"


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setattr(botpr, "guard_patch", lambda *a, **k: botpr.Verdict(True))
    return W.World(tmp_path)


class Limited(W.Coder):
    def __init__(self, limit, edit=None, counts=True):
        super().__init__(edit)
        self.limit, self.counts_usd = limit, counts

    def run(self, spec, call):
        super().run(spec, call)
        raise ProviderError("claude: exit 1: the call ended with error_max_turns", limit=self.limit)


def _task(world):
    return {"repo": W.REPO, "issue_number": world.issue, "category": "missing-test", "attempt": 1,
            "issue": {"title": "t", "body": "b"}, "budget_left_usd": 3.5}


@pytest.mark.parametrize("limit", ["turns", "time"])
def test_the_edits_up_to_a_limit_are_kept_and_pushed(world, limit):
    s = W.settings(world.root)
    patch = world.root / "c.patch"
    code = runner.run_code(s, Limited(limit, W.write("tests/test_more.py", TEST_FILE)), world.checkout(world.base),
                           _task(world), patch, env={})
    assert code.meta["files"] == ["tests/test_more.py"]
    assert code.usage.usd == 3.5 and code.usage.estimated                       # the cap, not nothing
    assert any(f"reached its {limit} limit" in n for n in code.notes)
    runner._check_meta(code.meta)
    out = runner.run_push(world.guarded(s), s, W.REPO, world.issue, patch, world.checkout(world.base), meta=code.meta, env={})
    assert out.pushed and not out.refused


def test_a_subscription_limit_counts_no_usd(world):
    s = W.settings(world.root)
    code = runner.run_code(s, Limited("turns", W.write("tests/test_more.py", TEST_FILE), counts=False),
                           world.checkout(world.base), _task(world), world.root / "c.patch", env={})
    assert code.usage.usd == 0.0 and code.usage.estimated


def test_a_limit_with_no_edit_or_another_error_still_stops(world):
    s = W.settings(world.root)
    with pytest.raises(EngineError, match="no file changed"):
        runner.run_code(s, Limited("turns"), world.checkout(world.base), _task(world), world.root / "c.patch", env={})
    with pytest.raises(EngineError, match="provider"):
        runner.run_code(s, Limited("", W.write("tests/test_more.py", TEST_FILE)), world.checkout(world.base),
                        _task(world), world.root / "d.patch", env={})
