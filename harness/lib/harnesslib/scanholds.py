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

Read from the harness's own config only, never from a product repo's settings folder. The file is core:
a team's copy never edits it. A malformed file is a configuration error, never a silent hold.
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
KEYS = {"category", "start", "note"}
# The harness's own category prefix: GitHub default setup and a team's workflows upload /language:<id>.
CATEGORY_PREFIX = "harness-codeql/"


@dataclass(frozen=True)
class Hold:
    category: str
    start: date
    note: str = ""

    @property
    def until(self) -> date:
        return self.start + timedelta(days=HOLD_DAYS)


@dataclass
class ScanHolds:
    holds: list = field(default_factory=list)

    def until(self, category: str, today: date, created: date | None = None) -> date | None:
        """The hold's end for an alert of this category first created on `created` (None: unknown, never
        held), while still ahead."""
        cat = str(category or "")
        if created is None:
            return None
        for h in self.holds:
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
            raise PolicyError(f"{FILE_NAME} holds[{i}]: needs category and start (and an optional note), nothing else")
        cat, start = e["category"], e["start"]
        if not isinstance(cat, str) or not re.fullmatch(re.escape(CATEGORY_PREFIX) + r"[a-z0-9][a-z0-9-]*", cat):
            raise PolicyError(f"{FILE_NAME} holds[{i}]: category must be {CATEGORY_PREFIX}<language>, not {cat!r}")
        if not isinstance(start, date):
            raise PolicyError(f"{FILE_NAME} holds[{i}]: start must be a date (YYYY-MM-DD), not {start!r}")
        if cat in seen:
            raise PolicyError(f"{FILE_NAME}: {cat} is listed twice")
        seen.add(cat)
        out.append(Hold(category=cat, start=start, note=str(e.get("note") or "")))
    return ScanHolds(holds=out)


def load_central(central_dir: Path | None = None) -> ScanHolds:
    from . import paths
    d = Path(central_dir) if central_dir is not None else paths.central_config()
    return load(d / FILE_NAME)


@dataclass
class Windows:
    """What estate.github_alerts takes as scan_windows: the core holds plus, in the harness repo, the
    agent-added registry (agentadded.AgentAdded). `why(until)` names the hold in EST-07's notes."""
    core: ScanHolds
    agent: object = None

    @property
    def suspended(self) -> list:
        return list(getattr(self.agent, "suspended", None) or [])

    def scan_until(self, analysis_key: str, category: str, today: date) -> date | None:
        """The agent-added registry only: a core hold needs the alert's creation date (alert_until)."""
        return self.agent.scan_until(analysis_key, category, today) if self.agent is not None else None

    def alert_until(self, alert: dict, today: date) -> date | None:
        """The date an open code scanning alert starts to count for EST-07, while still ahead (None: now)."""
        inst = alert.get("most_recent_instance") or {}
        until = self.core.until(inst.get("category"), today, _created(alert.get("created_at")))
        return until or self.scan_until(inst.get("analysis_key"), inst.get("category"), today)

    def why(self, until: date) -> str:
        if any(h.until == until for h in self.core.holds):
            return f"new code scanning language, its existing alerts wait {HOLD_DAYS} days"
        return "agent-added code scanning job, D14"


def _created(ts) -> date | None:
    """The UTC date of an alert's created_at (None when missing or unreadable: never held)."""
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).date()
