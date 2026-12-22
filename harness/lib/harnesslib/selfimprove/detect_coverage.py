"""Detector coverage: coverage.find_gaps() turned into signals (category repo-config in a
product repo; new-gate in the harness repo when no check exists; missing-test for critical paths
and untested entry points; harness-fix for the harness's own coverage).

Stub from group F0 (4.0.0 wave 0). Owner from now on: group D1. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

def detect(ctx) -> list:
    """detect.DetectContext -> list[model.Signal] of kind coverage."""
    raise NotImplementedError("harnesslib.selfimprove.detect_coverage: built by group D1")
