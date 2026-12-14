"""Sink registry. Sinks are chosen in config.yml (or --sink on the command line)."""
from __future__ import annotations

from ..manifest import ConfigError
from .azure_monitor import AzureMonitorSink
from .base import ROUTES, Sink, SinkError
from .file import FileSink
from .stdout import StdoutSink
from .teams import TeamsSink
from .uptimerobot_heartbeat import UptimeRobotHeartbeatSink

REGISTRY: dict[str, type[Sink]] = {
    cls.name: cls for cls in (FileSink, StdoutSink, TeamsSink, AzureMonitorSink, UptimeRobotHeartbeatSink)
}


def build_sinks(configs: list[dict]) -> list[Sink]:
    sinks = []
    for cfg in configs:
        typ = cfg.get("type")
        cls = REGISTRY.get(typ)
        if cls is None:
            raise ConfigError(f"unknown sink type {typ!r}; known: {sorted(REGISTRY)}")
        if getattr(cls, "implemented", True) is False:
            raise ConfigError(f"sink {typ!r} is a stub and cannot be enabled yet")
        bad = set(cfg.get("routes") or []) - set(ROUTES)
        if bad:
            raise ConfigError(f"sink {typ}: unknown routes {sorted(bad)}")
        sinks.append(cls(cfg))
    if not sinks:
        raise ConfigError("no sinks configured")
    return sinks


__all__ = ["REGISTRY", "Sink", "SinkError", "build_sinks"]
