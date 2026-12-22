"""Provider foundry: Claude Code against the team's Microsoft Foundry resource (azure/login OIDC).
Stub from group F0; group A1 implements it (keep the class name and the base.Provider signatures)."""
from __future__ import annotations

from ..model import RoleSpec
from .base import Provider, RoleCall, RoleOutput


class Foundry(Provider):
    name = "foundry"

    def run(self, spec: RoleSpec, call: RoleCall) -> RoleOutput:
        raise NotImplementedError("provider foundry: built by group A1")
