"""PR-01-JS: npm and yarn package audit (row 37, plan 5.1). From the lock file, no install
scripts; High and Critical in runtime packages; build-only packages warn; suppressions by advisory id.

Stub from group F0 (4.0.0 wave 0). Owner from now on: group N1. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

CHECK_ID = "PR-01-JS"


def main(a) -> int:
    """`python -m harnesslib js-audit`: writes the PR-01-JS result."""
    raise NotImplementedError("harnesslib.jsaudit: built by group N1")
