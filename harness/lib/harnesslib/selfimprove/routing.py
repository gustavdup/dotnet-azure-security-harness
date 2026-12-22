"""Ownership routing: owners.yml maps category and path to assignee and reviewers.

Stub from group F0 (4.0.0 wave 0). Owner from now on: group C2. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Route:
    assignees: list = field(default_factory=list)
    reviewers: list = field(default_factory=list)


def route(category: str, paths: list, owners_file) -> Route:
    raise NotImplementedError("harnesslib.selfimprove.routing: built by group C2")
