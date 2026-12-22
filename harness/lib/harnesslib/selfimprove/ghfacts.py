"""Task facts recomputed from what GitHub records (issue labels and their timeline actors,
the pull request's commits, workflow runs per head commit). Used by every step that needs a Task.

Stub from group F0 (4.0.0 wave 0). Owner from now on: group C1. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

def task(gh, repo: str, issue_number: int, settings) -> "object":
    """model.Task for this issue as GitHub records it now."""
    raise NotImplementedError("harnesslib.selfimprove.ghfacts: built by group C1")
