"""Provider claude: Claude Code headless (claude -p --bare) with an Anthropic API key or key-less federation.
Stub from group F0; group A1 implements it (keep the class name and the base.Provider signatures)."""
from __future__ import annotations

from ..model import RoleSpec
from .base import Provider, RoleCall, RoleOutput


class ClaudeCode(Provider):
    name = "claude"

    def run(self, spec: RoleSpec, call: RoleCall) -> RoleOutput:
        raise NotImplementedError("provider claude: built by group A1")
