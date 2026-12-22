"""Per-issue and global limits (plan 3.6, 4.5).

Stub from group F0 (4.0.0 wave 0). Owner from now on: group C1. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class GlobalCounters:
    auto_starts_today: int = 0
    auto_starts_week: int = 0
    open_agent_prs: int = 0
    spend_today_usd: float = 0.0
    spend_month_usd: float = 0.0


def counters(gh, repo: str, now) -> GlobalCounters:
    raise NotImplementedError("harnesslib.selfimprove.limits: built by group C1")


def issue_stop(task, limits, now) -> str | None:
    """A model.StopReason value when a per-issue limit (model.IssueLimits) is reached, else None."""
    raise NotImplementedError("harnesslib.selfimprove.limits: built by group C1")


def global_wait(settings, c: GlobalCounters) -> str | None:
    """A model.WaitReason value when a global limit is reached, else None."""
    raise NotImplementedError("harnesslib.selfimprove.limits: built by group C1")
