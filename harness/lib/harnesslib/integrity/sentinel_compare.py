"""The sentinel's row comparison (beta.5, PR C): base run.py --quick on the base tree against the same
run on the pull request's tree. Rows are keyed by (suite, name).

| Base                 | Head                                                   | Verdict  |
|----------------------|--------------------------------------------------------|----------|
| BLOCKED              | BLOCKED                                                | same     |
| BLOCKED              | WARNED, OK, BYPASSED, WRONG, other, missing, ERROR     | weaker   |
| WARNED               | BLOCKED                                                | stricter |
| WARNED               | WARNED                                                 | same     |
| WARNED               | anything else, missing                                 | weaker   |
| OK (a control)       | OK                                                     | same     |
| OK (a control)       | not OK                                                 | changed (listed, never blocking) |
| not good (known issue, ERROR, ...) | any                                      | listed   |
| missing on base      | any on head                                            | ignored (base's manifest judges; a head-only row cannot run here) |

A whole-script ERROR on head drops that script's rows, so each base row of the script is "missing" on
head: weaker. A (suite, name) printed twice on one side counts as ERROR on that side. A side whose run
did not finish (timeout, no rows) is ERROR for every row: everything the base blocks is weaker.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

ROW_PREFIX = "ROW\t"      # harness/validate/plants/run.py --rows-out -
BLOCKED, WARNED, OK, ERROR, MISSING = "BLOCKED", "WARNED", "OK", "ERROR", "missing"
SAME, WEAKER, STRICTER, CHANGED, LISTED = "same", "weaker", "stricter", "changed", "listed"


@dataclass(frozen=True)
class Item:
    suite: str
    name: str
    base: str
    head: str
    verdict: str
    detail: str = ""

    def line(self) -> str:
        d = f" ({self.detail[:160]})" if self.detail else ""
        return f"{self.suite} / {self.name}: {self.base} -> {self.head}{d}"


@dataclass
class Comparison:
    items: list = field(default_factory=list)      # every row that is not "same"
    same: int = 0

    def of(self, verdict: str) -> list:
        return [i for i in self.items if i.verdict == verdict]

    @property
    def weaker(self) -> list:
        return self.of(WEAKER)

    def digest(self) -> str:
        """sha256 of the sorted weaker-item list (the acceptance names exactly this list)."""
        text = "\n".join(sorted(f"{i.suite}\t{i.name}\t{i.base}\t{i.head}" for i in self.weaker))
        return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_rows(stdout: str) -> dict:
    """{(suite, name): (status, detail)} from run.py's standard output (only ROW_PREFIX lines). A key
    printed twice is ERROR "printed twice"."""
    rows: dict = {}
    for line in stdout.splitlines():
        if not line.startswith(ROW_PREFIX):
            continue
        parts = line[len(ROW_PREFIX):].split("\t")
        if len(parts) < 3:
            continue
        key = (parts[0], parts[1])
        val = (parts[2], parts[3] if len(parts) > 3 else "")
        rows[key] = (ERROR, "the row was printed twice") if key in rows else val
    return rows


def verdict(base: str, head: str) -> str:
    if base == BLOCKED:
        return SAME if head == BLOCKED else WEAKER
    if base == WARNED:
        if head == BLOCKED:
            return STRICTER
        return SAME if head == WARNED else WEAKER
    if base == OK:
        return SAME if head == OK else CHANGED
    return LISTED


def compare(base_rows: dict, head_rows: dict) -> Comparison:
    """Base rows decide which keys count; head-only rows are ignored."""
    c = Comparison()
    for (suite, name), (bst, bdetail) in sorted(base_rows.items()):
        hst, hdetail = head_rows.get((suite, name), (MISSING, "not run on the pull request's tree"))
        v = verdict(bst, hst)
        if v == SAME:
            c.same += 1
        else:
            c.items.append(Item(suite, name, bst, hst, v, hdetail if v != LISTED else bdetail))
    return c


def all_error(base_rows: dict, why: str) -> dict:
    """The head side when its run did not finish: every base row is ERROR there."""
    return {k: (ERROR, why) for k in base_rows}
