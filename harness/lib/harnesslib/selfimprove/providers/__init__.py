"""AI providers (plan 3.2). get(name) returns the provider; base.py is the interface (F0),
the implementations are group A1's."""
from __future__ import annotations

import importlib

from .base import Provider, ProviderError, RoleCall, RoleOutput, parse_output  # noqa: F401

# provider name -> (module, class). The names are model.PROVIDERS.
REGISTRY = {
    "copilot": ("copilot_cli", "CopilotCli"),
    "claude": ("claude_code", "ClaudeCode"),
    "claude-subscription": ("claude_subscription", "ClaudeSubscription"),
    "foundry": ("foundry", "Foundry"),
    "fake": ("fake", "FakeProvider"),
}


def get(name: str, **kw) -> Provider:
    if name not in REGISTRY:
        raise ProviderError(f"unknown provider {name!r}")
    mod, cls = REGISTRY[name]
    return getattr(importlib.import_module(f"{__name__}.{mod}"), cls)(**kw)
