"""Snooze and dismiss a suggestion (Addendum A1). Writers only (permission from the API, never
from issue text); bots and agent identities never. Locked classes snooze only, at most 30 days.
The ignores file schema and the lengths are in config.py (F0).

Stub from group F0 (4.0.0 wave 0). Owner from now on: group C2. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

def suppressed(gh, repo: str, fingerprint: str, locked_class: str, ignores, now) -> str:
    """"" when the detector may raise this fingerprint; else why not ("snoozed until <date>", "dismissed")."""
    raise NotImplementedError("harnesslib.selfimprove.snooze: built by group C2")


def cmd_ignore(a) -> int:
    raise NotImplementedError("harnesslib.selfimprove.snooze: built by group C2")
