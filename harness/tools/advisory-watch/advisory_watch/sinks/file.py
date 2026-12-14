"""JSONL file sink, for tests and local runs."""
from __future__ import annotations

import json
from pathlib import Path

from .base import Sink, SinkError


class FileSink(Sink):
    name = "file"

    def __init__(self, options: dict):
        super().__init__(options)
        self.path = Path(options.get("path") or "advisory-watch-alerts.jsonl")

    def emit(self, payload: dict, route: str) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({**payload}, sort_keys=True) + "\n")
        except OSError as exc:
            raise SinkError(f"file sink: {exc}") from exc
