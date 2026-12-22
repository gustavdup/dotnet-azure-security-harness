"""Provider copilot: Copilot CLI in a job (copilot -p); text roles and the runner engine's code role.
Stub from group F0; group A1 implements it (keep the class name and the base.Provider signatures)."""
from __future__ import annotations

from ..model import RoleSpec
from .base import Provider, RoleCall, RoleOutput


class CopilotCli(Provider):
    name = "copilot"

    def run(self, spec: RoleSpec, call: RoleCall) -> RoleOutput:
        raise NotImplementedError("provider copilot: built by group A1")
