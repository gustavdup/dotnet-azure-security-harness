"""The Group 2 result file (beta.5, PR A): one JSON document per integrity job.

    {"version": 1, "mode": "light|full", "class": "agent|person|dependabot",
     "rows": [{"id", "status", "detail", "items": [...]}], "result": "pass|fail"}

- The result is `fail` when any row is FAIL, NOT_BUILT or ERROR. WARN never fails. No rows at all is
  `fail` too (nothing was judged).
- table() renders the rows as markdown for the job summary and the verdict, through
  selfimprove.sanitize.markdown, capped at TABLE_CAP bytes.

Every check module (B, C, D) returns a list of Row from run(ctx); see integrity/__init__.py.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

VERSION = 1
PASS, WARN, FAIL, NOT_BUILT, ERROR = "PASS", "WARN", "FAIL", "NOT_BUILT", "ERROR"
STATUSES = (PASS, WARN, FAIL, NOT_BUILT, ERROR)
BAD = (FAIL, NOT_BUILT, ERROR)
MODES = ("light", "full")
CLASSES = ("agent", "person", "dependabot")
TABLE_CAP = 60_000          # the `table` output of integrity.yml (job outputs are small)
MAX_ITEMS = 50              # items listed per row in the table (the JSON keeps them all)


@dataclass
class Row:
    id: str                 # the check id ("INT-LOCKS") or a sub-row id ("INT-LOCKS/harness/x.py")
    status: str             # one of STATUSES
    detail: str = ""
    items: list = field(default_factory=list)   # strings: paths, findings, digests

    def __post_init__(self):
        if self.status not in STATUSES:
            raise ValueError(f"unknown integrity status {self.status!r}")

    def to_dict(self) -> dict:
        return {"id": self.id, "status": self.status, "detail": self.detail, "items": [str(i) for i in self.items]}


@dataclass
class Result:
    mode: str
    cls: str
    rows: list = field(default_factory=list)
    notes: list = field(default_factory=list)   # lines shown above the table (class reasons, bootstrap)

    @property
    def result(self) -> str:
        return outcome(self.rows)

    def to_dict(self) -> dict:
        return {"version": VERSION, "mode": self.mode, "class": self.cls, "notes": list(self.notes),
                "rows": [r.to_dict() for r in self.rows], "result": self.result}


def outcome(rows: list) -> str:
    """'pass' only when there is at least one row and none is FAIL, NOT_BUILT or ERROR."""
    if not rows:
        return "fail"
    return "fail" if any(r.status in BAD for r in rows) else "pass"


def write(res: Result, path: str | Path) -> None:
    Path(path).write_text(json.dumps(res.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read(path: str | Path) -> Result:
    """A result file back (the sentinel and the tests). Raises ValueError on a malformed file."""
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(d, dict) or d.get("version") != VERSION:
        raise ValueError("not an integrity result file (version 1)")
    rows = [Row(str(r["id"]), str(r["status"]), str(r.get("detail", "")), list(r.get("items") or []))
            for r in d.get("rows") or []]
    return Result(str(d.get("mode", "")), str(d.get("class", "")), rows, list(d.get("notes") or []))


def _cell(s: str) -> str:
    return " ".join(str(s).replace("|", "\\|").split())


def table(res: Result, title: str = "Integrity checks") -> str:
    """Markdown for the job summary: notes, then one line per row. Sanitised and capped."""
    from ..selfimprove import sanitize
    lines = [f"### {title} ({res.mode}, {res.cls} pull request): {res.result}", ""]
    lines += [f"- {_cell(n)}" for n in res.notes]
    if res.notes:
        lines.append("")
    lines += ["| Check | Status | Detail |", "|---|---|---|"]
    for r in res.rows:
        detail = _cell(r.detail)
        if r.items:
            shown = ", ".join(f"`{_cell(i)}`" for i in r.items[:MAX_ITEMS])
            more = f" and {len(r.items) - MAX_ITEMS} more" if len(r.items) > MAX_ITEMS else ""
            detail = f"{detail} ({shown}{more})" if detail else shown + more
        lines.append(f"| {_cell(r.id)} | {r.status} | {detail} |")
    text = sanitize.markdown("\n".join(lines), limit=TABLE_CAP)
    if len(text.encode("utf-8")) > TABLE_CAP:
        cut = text.encode("utf-8")[: TABLE_CAP - 200].decode("utf-8", "ignore")
        text = cut.rsplit("\n", 1)[0] + "\n\n(table cut at 60 KB; the full rows are in the artifact)"
    return text
