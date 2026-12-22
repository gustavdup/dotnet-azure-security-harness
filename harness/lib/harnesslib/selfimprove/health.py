"""HX-SELFIMPROVE (the feature's own health: caps, misuse, stale instructions, credentials
missing while on), and the status and doctor commands (setup.sh self-improve status and doctor,
group Z2, call these).

Stub from group F0 (4.0.0 wave 0). Owner from now on: group C1. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

CHECK_ID = "HX-SELFIMPROVE"


def cmd_status(a) -> int:
    raise NotImplementedError("harnesslib.selfimprove.health: built by group C1")


def cmd_doctor(a) -> int:
    raise NotImplementedError("harnesslib.selfimprove.health: built by group C1")


def cmd_health(a) -> int:
    raise NotImplementedError("harnesslib.selfimprove.health: built by group C1")
