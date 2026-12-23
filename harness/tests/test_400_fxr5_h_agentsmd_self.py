"""4.0.0 FX-R5 group H, FIX5-2: the harness repo's own agent instructions blocks (AGENTS.md, CLAUDE.md)
match what the code renders. A change to the agent-locked paths (agentpaths.LOCKED_PATTERNS), the check
registry or the template without `python -m harnesslib agents-md --write` fails here, in the gate, and not
later as a red HX-SELFIMPROVE (agent_instructions_stale) on the repo's nightly."""
from __future__ import annotations

from pathlib import Path

import pytest

from harnesslib import agentpaths, agentsmd

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in ("HARNESS_SETTINGS_DIR", "HARNESS_HOME", "HARNESS_REPO_ROOT"):
        monkeypatch.delenv(k, raising=False)


def test_the_harness_repos_own_blocks_are_current():
    assert agentsmd.is_harness_repo(ROOT)
    assert agentsmd.stale(HARNESS, ROOT) == [], (
        "run: PYTHONPATH=harness/lib python -m harnesslib agents-md --write, and commit AGENTS.md and CLAUDE.md")


def test_a_new_locked_path_makes_them_stale(monkeypatch):
    """The control: the check above does see a change of the locked list."""
    monkeypatch.setattr(agentpaths, "LOCKED_PATTERNS", [*agentpaths.LOCKED_PATTERNS, "harness/lib/harnesslib/new_guard.py"])
    assert any("AGENTS.md" in x and "stale" in x for x in agentsmd.stale(HARNESS, ROOT))
