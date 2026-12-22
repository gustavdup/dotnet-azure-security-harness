"""HX-COVERAGE: coverage drift (plan 3.4). Two inventories from the code (what the repo holds;
what is covered, read from the repo's own workflows and settings and the pinned harness) and the
comparison. Knows no specific repo or gap: config/tool-capabilities.yml only translates a tool
setting into file types, the same table for every language the tool supports.

Stub from group F0 (4.0.0 wave 0). Owner from now on: group D1. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

CHECK_ID = "HX-COVERAGE"
AREAS = ("language", "ecosystem", "infrastructure", "pipeline", "files", "build-scope", "critical-path",
         "entry-point", "harness")


@dataclass
class Gap:
    area: str                 # one of AREAS
    item: str                 # what is uncovered, lower case (a language, an ecosystem, a file type, a path name)
    needs: str                # what kind of coverage is missing (e.g. "code-scanning", "dependabot", "gate", "test")
    paths: list = field(default_factory=list)   # up to 20 example paths
    count: int = 0            # files or places found

    @property
    def identity(self) -> str:
        """The signal identity: coverage:<area>:<item>:<needs> (model.Signal.identity)."""
        return f"coverage:{self.area}:{self.item}:{self.needs}"


def find_gaps(repo_root: Path, harness_home: Path, app=None) -> list:
    """Every Gap in the checkout at repo_root against the coverage it configures."""
    raise NotImplementedError("harnesslib.coverage: built by group D1")


def main(a) -> int:
    """`python -m harnesslib coverage [--out FILE]`: writes the HX-COVERAGE result (warn only;
    ERROR when the inventory cannot be made)."""
    raise NotImplementedError("harnesslib.coverage: built by group D1")
