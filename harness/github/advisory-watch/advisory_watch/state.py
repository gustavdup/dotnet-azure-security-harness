"""Dedup and ERROR-streak state, kept in one JSON file.

Shape:
{
  "schema_version": 3,
  "created": "...", "updated": "...",
  "feeds": {
    "<feed_id>": {
      "seen": {"<dedup_key>": "<first seen, ISO 8601 UTC>"},          # alerted (delivered)
      "seen_baseline": {"<dedup_key>": "<absorbed, ISO 8601 UTC>"}, # absorbed by a baseline, never alerted
      "consecutive_errors": 0,
      "last_status": "PASS|FAIL|ERROR",
      "last_run": "...",
      "last_success": "...",
      "baselined_at": "...",
      "cache": {...}            # adapter-private, e.g. Fortinet CSAF products
    }
  }
}

"seen" holds only matches that were alerted. A baseline run (--baseline, a lost state, a feed's
first run) puts what it absorbs in "seen_baseline" instead, so EST-01 never counts an absorbed
KEV match as recorded. Schema 2 (3.3.0) added seen_baseline; a schema 1 file is "unavailable" and
re-seeded, because its "seen" mixes alerted and absorbed matches. Schema 3 (4.0.0): the repo watch's
dedup keys start with its new check id repo-watch (was advisory-watch); a schema 2 file is
"unavailable" and re-seeded the same way, so the renamed keys never read as new matches.
"""
from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

STATE_SCHEMA_VERSION = 3


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class StateUnavailable(Exception):
    """The state file is missing or unreadable."""


class State:
    def __init__(self, data: dict, path: Path):
        self.data = data
        self.path = path

    @classmethod
    def empty(cls, path: Path) -> "State":
        now = utcnow_iso()
        return cls({"schema_version": STATE_SCHEMA_VERSION, "created": now, "updated": now, "feeds": {}}, path)

    @classmethod
    def load(cls, path: Path) -> "State":
        if not path.exists():
            raise StateUnavailable(f"state file {path} does not exist")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise StateUnavailable(f"state file {path} is unreadable: {exc}") from exc
        if not isinstance(data, dict) or data.get("schema_version") != STATE_SCHEMA_VERSION or not isinstance(data.get("feeds"), dict):
            raise StateUnavailable(f"state file {path} has an unexpected shape or schema_version")
        return cls(data, path)

    def feed(self, feed_id: str) -> dict:
        f = self.data["feeds"].setdefault(feed_id, {})
        f.setdefault("seen", {})
        f.setdefault("seen_baseline", {})
        f.setdefault("consecutive_errors", 0)
        f.setdefault("cache", {})
        return f

    def has_feed(self, feed_id: str) -> bool:
        return feed_id in self.data["feeds"]

    def is_seen(self, feed_id: str, key: str) -> bool:
        """Alerted before (delivered)."""
        return key in self.feed(feed_id)["seen"]

    def is_baseline_seen(self, feed_id: str, key: str) -> bool:
        """Absorbed by a baseline run without an alert."""
        return key in self.feed(feed_id)["seen_baseline"]

    def mark_seen(self, feed_id: str, key: str, when: str | None = None) -> None:
        self.feed(feed_id)["seen"].setdefault(key, when or utcnow_iso())

    def mark_baseline(self, feed_id: str, key: str, when: str | None = None) -> None:
        self.feed(feed_id)["seen_baseline"].setdefault(key, when or utcnow_iso())

    def record_success(self, feed_id: str, status: str) -> None:
        f = self.feed(feed_id)
        now = utcnow_iso()
        f["consecutive_errors"] = 0
        f["last_status"] = status
        f["last_run"] = now
        f["last_success"] = now

    def record_error(self, feed_id: str) -> int:
        f = self.feed(feed_id)
        f["consecutive_errors"] = int(f.get("consecutive_errors", 0)) + 1
        f["last_status"] = "ERROR"
        f["last_run"] = utcnow_iso()
        return f["consecutive_errors"]

    def save(self) -> None:
        """Write atomically so a crash never leaves a half-written file."""
        self.data["updated"] = utcnow_iso()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".state-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh, indent=1, sort_keys=True)
            os.replace(tmp, self.path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
