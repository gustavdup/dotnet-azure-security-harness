"""stdout sink: one line per payload, as text (default) or JSON."""
from __future__ import annotations

import json
import sys

from .base import Sink


class StdoutSink(Sink):
    name = "stdout"

    def __init__(self, options: dict):
        super().__init__(options)
        self.format = options.get("format", "text")
        self.stream = options.get("stream") or sys.stdout

    def emit(self, payload: dict, route: str) -> None:
        if self.format == "json":
            line = json.dumps(payload, sort_keys=True)
        else:
            tag = "PAGE" if payload["page"] else route.upper()
            line = (
                f"[{tag}] {payload['status']} {payload['severity']}/{payload['confidence']} "
                f"{payload['source']} {payload['component_id'] or '-'} {payload['advisory_id'] or '-'}: {payload['title']}"
            )
        print(line, file=self.stream)

    def close(self, run_summary: dict) -> None:
        print(json.dumps({"run_summary": run_summary}, sort_keys=True), file=self.stream)
