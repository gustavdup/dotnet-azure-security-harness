"""INT-BASETESTS (beta.5, PR D): an agent pull request keeps every base test. A static check: it reads
the source of both trees and never runs, collects or imports a test (Q6). The run itself stays
PR-06's job.

- agent: weaken.detect over every changed path, keeping only the test rules (TEST_RULES). Any hit is
  FAIL. A changed test file that cannot be read as a plain repo path is FAIL too (fail closed).
- When a base-test list is given (the #325 shape, scanners.read_base_tests: suite folder -> node ids),
  every base test must still be present in the head source: per file, weaken.test_count of the head
  is at least the number of base tests listed for that file. Group 2 never reads Group 1's files, so
  the integrity jobs give no list in v1 and only the rules above apply. A TRX or JUnit file is never read.
- person and dependabot: PASS. Group 1's PR-06 and review cover them.
"""
from __future__ import annotations

from pathlib import Path

from .. import agentpaths, weaken

CHECK = "INT-BASETESTS"
TEST_RULES = ("test_deleted", "tests_fewer", "skip_added", "test_alias_added", "conditional_added",
              "test_attribute_changed", "test_build_changed")
PASS, FAIL = "PASS", "FAIL"


def _row(rid: str, status: str, detail: str = "", items=None) -> dict:
    return {"id": rid, "status": status, "detail": detail, "items": [str(i) for i in (items or [])]}


def _per_file(nodeids: list) -> dict:
    """file -> how many distinct tests (parameters dropped) a base list names in it."""
    out: dict = {}
    for nid in nodeids or []:
        file, sep, rest = str(nid).partition("::")
        if not sep or not file:
            continue
        out.setdefault(file, set()).add(rest.split("[", 1)[0])
    return {f: len(v) for f, v in out.items()}


def missing_base_tests(head_tree: Path, base_tests: dict) -> list:
    """`<file>: <base> -> <head> tests` for every file of the base list whose head source holds fewer.
    base_tests: suite folder (repo-relative, '' for the top) -> node ids relative to that folder."""
    out = []
    for folder, nodeids in sorted((base_tests or {}).items()):
        for file, want in sorted(_per_file(nodeids).items()):
            rel = f"{str(folder).strip('/')}/{file}" if str(folder).strip("/") else file
            if agentpaths.norm(rel) is None:
                out.append(f"{rel}: not a plain repo path")
                continue
            p = Path(head_tree) / rel
            text = p.read_text(encoding="utf-8", errors="replace") if p.is_file() else None
            have = weaken.test_count(rel, text)
            if have < want:
                out.append(f"{rel}: {want} -> {have} tests")
    return out


def evaluate(base_tree: Path, head_tree: Path, changed: list, cls: str, base_tests: dict | None = None) -> list:
    """The INT-BASETESTS rows (plain dicts: id, status, detail, items) for one pull request."""
    if cls != "agent":
        return [_row(CHECK, PASS, f"not binding: a {cls} pull request (PR-06 and review cover it)")]
    found = weaken.detect(Path(base_tree), Path(head_tree), list(changed))
    hits = [str(w) for w in found if w.rule in TEST_RULES
            or (w.rule == "unreadable" and (agentpaths.norm(w.file) is None or agentpaths.is_test_path(w.file)))]
    gone = missing_base_tests(head_tree, base_tests) if isinstance(base_tests, dict) else []
    rows = []
    if hits:
        rows.append(_row(CHECK, FAIL, "an agent pull request deletes, skips, hides or reduces a base test", hits))
    if gone:
        rows.append(_row(f"{CHECK}: base list", FAIL, "base tests no longer in the head source", gone))
    if not rows:
        how = "the test rules" + (" and the base-test list" if isinstance(base_tests, dict) else "")
        rows.append(_row(CHECK, PASS, f"every base test still present ({how})"))
    return rows


def run(ctx) -> list:
    """The check module entry (harnesslib.integrity contract)."""
    from .result import Row
    return [Row(r["id"], r["status"], r["detail"], r["items"])
            for r in evaluate(Path(ctx.base_tree), Path(ctx.head_tree), list(ctx.changed), ctx.cls,
                              getattr(ctx, "base_tests", None))]
