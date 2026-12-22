"""Code engines (plan 3.2). get(name) returns the engine; base.py is the interface (F0)."""
from __future__ import annotations

import importlib

from .base import Engine, EngineError, EngineRequest, EngineResult  # noqa: F401

REGISTRY = {"runner": ("runner", "RunnerEngine"), "cloud-agent": ("cloud_agent", "CloudAgentEngine")}


def get(name: str, **kw) -> Engine:
    if name not in REGISTRY:
        raise EngineError(f"unknown engine {name!r}")
    mod, cls = REGISTRY[name]
    return getattr(importlib.import_module(f"{__name__}.{mod}"), cls)(**kw)
