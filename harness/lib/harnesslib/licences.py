"""PR-11: licence scan from the build's SBOM (row 4): denied, copyleft and unknown licences in
NuGet and npm (config/licences.yml).

Stub from group F0 (4.0.0 wave 0). Owner from now on: group N3. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

CHECK_ID = "PR-11"


def main(a) -> int:
    """`python -m harnesslib licences`: writes the PR-11 result."""
    raise NotImplementedError("harnesslib.licences: built by group N3")
