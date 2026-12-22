"""Agent-locked paths and what each category may change (plan 3.6, 4.2). One list, used by
HX-BOTPR, the runner's guard before push and the agents' hook templates.

Stub from group F0 (4.0.0 wave 0). Owner from now on: group G1. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

def is_locked(path: str) -> bool:
    """True for an agent-locked path (workflows, CODEOWNERS, hooks, agents, AGENTS.md, CLAUDE.md,
    copilot instructions, .claude/, .harness/self-improve.yml, rollout, suppressions, baselines,
    accepted access, advisory decisions, alert routes, flaky quarantine, the policy.py lock sets)."""
    raise NotImplementedError("harnesslib.agentpaths: built by group G1")


def allowed(category: str, path: str, harness_repo: bool = False, go_ahead: bool = False) -> bool:
    """Whether a task of this category may change this path (model.Category value; plan 3.6 table)."""
    raise NotImplementedError("harnesslib.agentpaths: built by group G1")
