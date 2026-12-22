"""The weakening detector (plan 4.2 check_weakened): compares the base and head trees of a
pull request and lists every change that makes a check weaker. Each rule has a passing twin test.

Stub from group F0 (4.0.0 wave 0). Owner from now on: group G1. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass
class Weakening:
    rule: str        # a fixed rule id, e.g. "registry_check_removed", "suppression_added", "test_deleted"
    file: str
    detail: str = ""


def detect(base_root: Path, head_root: Path, changed: list) -> list:
    """list[Weakening] for the changed paths (repo-relative) between two checkouts."""
    raise NotImplementedError("harnesslib.weaken: built by group G1")
