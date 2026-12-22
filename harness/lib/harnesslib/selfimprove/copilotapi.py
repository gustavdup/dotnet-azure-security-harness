"""The Copilot cloud agent API calls (issue assignment with agent_assignment, agent tasks,
run approval). One adapter file, so a preview API change touches only this file.

Stub from group F0 (4.0.0 wave 0). Owner from now on: group A3. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

def assign(gh, repo: str, issue_number: int, model: str, base_branch: str, instructions: str) -> dict:
    raise NotImplementedError("harnesslib.selfimprove.copilotapi: built by group A3")


def approve_runs(gh, repo: str, head_sha: str) -> list:
    """Run ids approved for this head commit."""
    raise NotImplementedError("harnesslib.selfimprove.copilotapi: built by group A3")
