"""Core code scanning holds (4.0.0-beta.5, SI-off readiness PR-4): a code scanning language the harness
starts to analyse in every repo waits 56 days before its existing alerts count for EST-07.

harness/config/scan-holds.yml lists one entry per new analysis: its alert `category` (exactly as the
harness workflow uploads it) and `start`, one fixed date the same in every repo. Until start + 56 days,
EST-07 holds an open alert whose most recent instance has that category and that was first created on or
after `start`: it is listed as held (a notice, never a FAIL); from that day the normal deadlines apply.
The category is the harness's own (`harness-codeql/<language>`), never GitHub's `/language:<id>`, so an
alert of GitHub default setup or of a team's own CodeQL workflow is never held, and an alert that existed
before `start` keeps its deadline (review r13 I2). New alerts in code a pull request changes are
blocked at once by GitHub's code scanning merge protection, as for every CodeQL analysis.

4.0.0-beta.7 (the beta group, plan J6): an entry with `where: harness` holds alerts in the harness repo only.
Its category may also be the exact default category of one harness workflow job and language
(`.github/workflows/<file>.yml:<job>/language:<id>`, as GitHub records it when the analyze step sets no
category). The one such entry is the extra python scan that the retired agent-added.yml held (start
2026-12-23, so the same end date, 2027-02-17).

Read from the harness's own config only, never from a product repo's settings folder. The file is core:
a team's copy never edits it, and it is agent-locked. A malformed file is a configuration error, never a
silent hold.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import yaml

from .policy import PolicyError

FILE_NAME = "scan-holds.yml"
HOLD_DAYS = 56
KEYS = {"category", "start", "note", "where"}
# The harness's own category prefix: GitHub default setup and a team's workflows upload /language:<id>.
CATEGORY_PREFIX = "harness-codeql/"
# where: every repo (default) or the harness repo only.
WHERE = ("every", "harness")
# A harness workflow job's default category (where: harness only): .github/workflows/<file>.yml:<job>/language:<id>.
WORKFLOW_CATEGORY = re.compile(r"^\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml:[A-Za-z0-9_-]+/language:[a-z0-9][a-z0-9-]*$")


@dataclass(frozen=True)
class Hold:
    category: str
    start: date
    note: str = ""
    where: str = "every"

    @property
    def until(self) -> date:
        return self.start + timedelta(days=HOLD_DAYS)


@dataclass
class ScanHolds:
    holds: list = field(default_factory=list)

    def until(self, category: str, today: date, created: date | None = None, central: bool = False) -> date | None:
        """The hold's end for an alert of this category first created on `created` (None: unknown, never
        held), while still ahead. central: the harness repo (a `where: harness` entry holds only there)."""
        cat = str(category or "")
        if created is None:
            return None
        for h in self.holds:
            if h.where == "harness" and not central:
                continue
            if cat == h.category and h.start <= created and today < h.until:
                return h.until
        return None


def load(path: Path) -> ScanHolds:
    if not Path(path).is_file():
        return ScanHolds()
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict) or raw.get("version") != 1 or set(raw) - {"version", "holds"}:
        raise PolicyError(f"{FILE_NAME}: needs version: 1 and a holds list, nothing else")
    out, seen = [], set()
    for i, e in enumerate(raw.get("holds") or []):
        if not isinstance(e, dict) or set(e) - KEYS or not {"category", "start"} <= set(e):
            raise PolicyError(f"{FILE_NAME} holds[{i}]: needs category and start (and an optional note and where), "
                              "nothing else")
        cat, start, where = e["category"], e["start"], e.get("where", "every")
        if where not in WHERE:
            raise PolicyError(f"{FILE_NAME} holds[{i}]: where must be every or harness, not {where!r}")
        own = isinstance(cat, str) and re.fullmatch(re.escape(CATEGORY_PREFIX) + r"[a-z0-9][a-z0-9-]*", cat)
        workflow = where == "harness" and isinstance(cat, str) and WORKFLOW_CATEGORY.match(cat)
        if not (own or workflow):
            raise PolicyError(f"{FILE_NAME} holds[{i}]: category must be {CATEGORY_PREFIX}<language>"
                              + (" or .github/workflows/<file>.yml:<job>/language:<id>" if where == "harness" else "")
                              + f", not {cat!r}")
        if not isinstance(start, date):
            raise PolicyError(f"{FILE_NAME} holds[{i}]: start must be a date (YYYY-MM-DD), not {start!r}")
        if cat in seen:
            raise PolicyError(f"{FILE_NAME}: {cat} is listed twice")
        seen.add(cat)
        out.append(Hold(category=cat, start=start, note=str(e.get("note") or ""), where=str(where)))
    return ScanHolds(holds=out)


def load_central(central_dir: Path | None = None) -> ScanHolds:
    from . import paths
    d = Path(central_dir) if central_dir is not None else paths.central_config()
    return load(d / FILE_NAME)


@dataclass
class Windows:
    """What estate.github_alerts takes as scan_windows: the core holds, and whether this is the harness repo
    (a `where: harness` entry holds only there). `why(until)` names the hold in EST-07's notes."""
    core: ScanHolds
    central: bool = False

    @property
    def suspended(self) -> list:
        return []

    def alert_until(self, alert: dict, today: date) -> date | None:
        """The date an open code scanning alert starts to count for EST-07, while still ahead (None: now)."""
        inst = alert.get("most_recent_instance") or {}
        return self.core.until(inst.get("category"), today, _created(alert.get("created_at")), central=self.central)

    def why(self, until: date) -> str:
        return f"new code scanning language, its existing alerts wait {HOLD_DAYS} days"


def _created(ts) -> date | None:
    """The UTC date of an alert's created_at (None when missing or unreadable: never held)."""
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).date()
