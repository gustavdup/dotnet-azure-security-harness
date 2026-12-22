"""One open issue per root cause (plan 3.6): the fingerprint marker in the issue's first line
(names.issue_marker), the cooldown after closed as not planned, accepted gaps.

Stub from group F0 (4.0.0 wave 0). Owner from now on: group C1. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

def find_open(gh, repo: str, fingerprint: str) -> int | None:
    """The open task issue with this fingerprint (written by the harness), or None."""
    raise NotImplementedError("harnesslib.selfimprove.dedupe: built by group C1")


def in_cooldown(gh, repo: str, fingerprint: str, days: int, now) -> bool:
    raise NotImplementedError("harnesslib.selfimprove.dedupe: built by group C1")
