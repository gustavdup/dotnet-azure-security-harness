"""Detector manual: a maintainer's request (workflow_dispatch inputs category and text or an
issue number; or label harness-improve applied by someone in go_ahead_by on an issue whose author
has write access).

Stub from group F0 (4.0.0 wave 0). Owner from now on: group C1. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

def detect(ctx) -> list:
    raise NotImplementedError("harnesslib.selfimprove.detect_manual: built by group C1")
