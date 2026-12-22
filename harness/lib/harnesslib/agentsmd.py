"""The generated agent instructions block in AGENTS.md (plan 3.10): between markers, from
harness/templates/agents/self-improve-agent.md; --check reports agent_instructions_stale.

Stub from group F0 (4.0.0 wave 0). Owner from now on: group I1. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

BEGIN = "<!-- harness:agent-instructions begin -->"
END = "<!-- harness:agent-instructions end -->"


def render(harness_home, repo_root) -> str:
    raise NotImplementedError("harnesslib.agentsmd: built by group I1")


def main(a) -> int:
    """`python -m harnesslib agents-md --write | --check`"""
    raise NotImplementedError("harnesslib.agentsmd: built by group I1")
