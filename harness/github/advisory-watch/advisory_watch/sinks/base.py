"""The sink interface. Sinks receive validated payloads; they never decide paging."""
from __future__ import annotations

from abc import ABC, abstractmethod

ROUTES = ("page", "teams", "status")


class SinkError(Exception):
    """Delivery failed. The alert is not marked as seen, so it is retried next run."""


class SinkDeferred(SinkError):
    """Not delivered this run because of a per-run cap. Retried next run; not INFRA."""


class Sink(ABC):
    name = ""

    def __init__(self, options: dict):
        self.options = options
        self.routes = set(options.get("routes") or ROUTES)

    def accepts(self, route: str) -> bool:
        return route in self.routes

    @abstractmethod
    def emit(self, payload: dict, route: str) -> None:
        """Deliver one payload. Raise SinkError on failure."""

    def close(self, run_summary: dict) -> None:
        """Called once at the end of the run, after all payloads."""
