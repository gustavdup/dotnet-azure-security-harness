"""Dedup and INFRA-streak state, kept in one JSON file.

Shape:
{
  "schema_version": 1,
  "created": "...", "updated": "...",
  "feeds": {
    "<feed_id>": {
      "seen": {"<dedup_key>": "<first seen, ISO 8601 UTC>"},
      "consecutive_infra": 0,
      "last_status": "PASS|FAIL|INFRA",
      "last_run": "...",
      "last_success": "...",
      "baselined_at": "...",
      "cache": {...}            # adapter-private, e.g. Fortinet CSAF products
    }
  }
}
"""
from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

STATE_SCHEMA_VERSION = 1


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
        f.setdefault("consecutive_infra", 0)
        f.setdefault("cache", {})
        return f

    def has_feed(self, feed_id: str) -> bool:
        return feed_id in self.data["feeds"]

    def is_seen(self, feed_id: str, key: str) -> bool:
        return key in self.feed(feed_id)["seen"]

    def mark_seen(self, feed_id: str, key: str, when: str | None = None) -> None:
        self.feed(feed_id)["seen"].setdefault(key, when or utcnow_iso())

    def record_success(self, feed_id: str, status: str) -> None:
        f = self.feed(feed_id)
        now = utcnow_iso()
        f["consecutive_infra"] = 0
        f["last_status"] = status
        f["last_run"] = now
        f["last_success"] = now

    def record_infra(self, feed_id: str) -> int:
        f = self.feed(feed_id)
        f["consecutive_infra"] = int(f.get("consecutive_infra", 0)) + 1
        f["last_status"] = "INFRA"
        f["last_run"] = utcnow_iso()
        return f["consecutive_infra"]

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
