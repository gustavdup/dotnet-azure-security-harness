"""The sentinel's docs-only path (beta.5, PR C).

A pull request whose every changed path matches `docs_only` in harness/config/integrity.yml and none
matches `docs_never` is docs-only: the sentinel passes it without the two quick runs and the scanner
comparison. The lists come from the BASE tree's integrity.yml (config.load of base code). No changed
path at all is not docs-only (nothing says what it is).

This is safe only because no harness code reads a docs file at run time (S10:
test_400_b5c_docsonly checks every module under harness/lib/, harness/bin/ and .github/workflows/).
The regenerated setup-guide/index.html is not on the list, so a change to USING.md or another guide
source is never docs-only.
"""
from __future__ import annotations

from . import config


def decide(changed: list, cfg: config.Config) -> tuple[bool, list]:
    """(docs_only, reasons). reasons name every path that is not docs, or the matched patterns."""
    if not changed:
        return False, ["no changed path"]
    not_docs = []
    for p in changed:
        never = config.matches(p, cfg.docs_never)
        if never:
            not_docs.append(f"{p} (never docs-only: {never})")
        elif not config.matches(p, cfg.docs_only):
            not_docs.append(p)
    if not_docs:
        return False, not_docs
    return True, [f"{p} ({config.matches(p, cfg.docs_only)})" for p in changed]
