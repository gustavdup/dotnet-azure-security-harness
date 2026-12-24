"""INT-LOCKS (beta.5, PR A): an agent's pull request changes no agent-locked path.

For an agent pull request, each changed path that agentpaths.locked_by(path, harness_repo=central)
names is a FAIL item. A person's or Dependabot's pull request is PASS here (binds: agent); the
Integrity lock and code-owner review are what bind people.
"""
from __future__ import annotations

from .result import FAIL, PASS, Row

CHECK_ID = "INT-LOCKS"


def locked(changed: list, central: bool) -> list:
    """[(path, pattern)] for every changed path an agent may not change."""
    from .. import agentpaths
    out = []
    for p in changed:
        pat = agentpaths.locked_by(p, harness_repo=central)
        if pat:
            out.append((p, pat))
    return out


def run(ctx) -> list:
    if ctx.cls != "agent":
        return [Row(CHECK_ID, PASS, f"not binding ({ctx.cls} pull request): the Integrity lock and code-owner review bind people")]
    hits = locked(ctx.changed, ctx.central)
    if not hits:
        return [Row(CHECK_ID, PASS, f"{len(ctx.changed)} changed path(s), none agent-locked")]
    return [Row(f"{CHECK_ID}: {p}", FAIL, f"agent-locked (by {pat}); a person makes this change", [p])
            for p, pat in hits]
