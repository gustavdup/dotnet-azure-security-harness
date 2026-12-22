"""Flaky tests: HX-FLAKY (nightly, warn) and the quarantine file .harness/flaky-tests.yml
(owner and expiry at most 30 days; never for security test projects; never editable by an agent).
The controller ignores failures of quarantined tests.

Stub from group F0 (4.0.0 wave 0). Owner from now on: group D2. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

CHECK_ID = "HX-FLAKY"
QUARANTINE_FILE = "flaky-tests.yml"
QUARANTINE_MAX_DAYS = 30


def load_quarantine(path, today) -> dict:
    """test name -> entry (owner, reason, expires) of the active quarantine; expired entries left out."""
    raise NotImplementedError("harnesslib.selfimprove.flaky: built by group D2")


def is_quarantined(quarantine: dict, test_name: str) -> bool:
    raise NotImplementedError("harnesslib.selfimprove.flaky: built by group D2")


def detect(ctx) -> list:
    """Signals of kind flaky (issue only: a quarantine proposal, never an agent change)."""
    raise NotImplementedError("harnesslib.selfimprove.flaky: built by group D2")


def main(a) -> int:
    """`python -m harnesslib flaky`: writes the HX-FLAKY result."""
    raise NotImplementedError("harnesslib.selfimprove.flaky: built by group D2")
