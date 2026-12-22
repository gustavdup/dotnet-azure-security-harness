"""Detector dependabot: an open Dependabot pull request whose gate failed twice (once after
one re-run), main green, and the failing checks are build or test checks (plan 3.7, classified in
code: infrastructure, red main, security, flaky and fixable are told apart).

Stub from group F0 (4.0.0 wave 0). Owner from now on: group D2. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

CLASSES = ("infrastructure", "main_red", "security", "flaky", "fixable")


def classify(run_facts: dict) -> str:
    """One of CLASSES for a failed gate run on a Dependabot pull request (facts from result files)."""
    raise NotImplementedError("harnesslib.selfimprove.detect_dependabot: built by group D2")


def detect(ctx) -> list:
    raise NotImplementedError("harnesslib.selfimprove.detect_dependabot: built by group D2")
