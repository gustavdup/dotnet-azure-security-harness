"""Detector check-error: a check that reported ERROR in two scheduled runs in a row, or on a
main push. Reason codes only, never the raw message.

Stub from group F0 (4.0.0 wave 0). Owner from now on: group D2. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

def detect(ctx) -> list:
    raise NotImplementedError("harnesslib.selfimprove.detect_errors: built by group D2")
