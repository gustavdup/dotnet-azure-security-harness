"""Untrusted text to safe text (plan 3.6, 4.1): one line or capped markdown, no mentions,
no HTML comments or hidden characters, excerpts fenced and marked as quoted data.

Stub from group F0 (4.0.0 wave 0). Owner from now on: group A1. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

def text(value, limit: int = 300) -> str:
    raise NotImplementedError("harnesslib.selfimprove.sanitize: built by group A1")


def excerpt(evidence: list) -> str:
    """At most model.MAX_EVIDENCE_LINES model.Evidence lines, capped, in a fenced block marked as quoted data."""
    raise NotImplementedError("harnesslib.selfimprove.sanitize: built by group A1")


def secrets_in(value: str) -> list:
    """Rule ids of the secrets rules that match (empty: none). A prompt with a hit is never sent."""
    raise NotImplementedError("harnesslib.selfimprove.sanitize: built by group A1")
