"""The controller: the steps of the pipeline that decide (plan 3.1, 3.6, 3.8). Keeps no state
of its own: every decision is recomputed from GitHub facts (ghfacts).

Stub from group F0 (4.0.0 wave 0). Owner from now on: group C1. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

def cmd_triage(a) -> int:
    """self-improve triage --signals FILE --out FILE"""
    raise NotImplementedError("harnesslib.selfimprove.controller: built by group C1")


def cmd_decide(a) -> int:
    """self-improve decide --issue N --out FILE: start=yes|no, engine=<name>, wait_reason=<WaitReason>"""
    raise NotImplementedError("harnesslib.selfimprove.controller: built by group C1")


def cmd_judge(a) -> int:
    """self-improve judge --run-id ID --out FILE: next=fix|review|rerun|confirm|done|stop, stop_reason=..."""
    raise NotImplementedError("harnesslib.selfimprove.controller: built by group C1")


def cmd_apply_review(a) -> int:
    """self-improve apply-review --issue N --review FILE --out FILE"""
    raise NotImplementedError("harnesslib.selfimprove.controller: built by group C1")
