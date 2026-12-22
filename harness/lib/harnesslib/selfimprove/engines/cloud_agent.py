"""Engine cloud-agent: the Copilot cloud agent, started by assigning the issue through the API (copilotapi.py), iterated with an @copilot comment.
Stub from group F0; group A3 implements it (keep the class name and the base.Engine signatures)."""
from __future__ import annotations

from .base import Engine, EngineRequest, EngineResult


class CloudAgentEngine(Engine):
    name = "cloud-agent"

    def start(self, gh, req: EngineRequest) -> EngineResult:
        raise NotImplementedError("engine cloud-agent: built by group A3")

    def iterate(self, gh, req: EngineRequest) -> EngineResult:
        raise NotImplementedError("engine cloud-agent: built by group A3")


def cmd_assign(a) -> int:
    """self-improve assign: assign the issue to the cloud agent (first attempt) or ask it for a fix."""
    raise NotImplementedError("self-improve assign: built by group A3")


def cmd_approve_runs(a) -> int:
    """self-improve approve-runs: approve the agent's workflow runs after the patch guard passes."""
    raise NotImplementedError("self-improve approve-runs: built by group A3")
