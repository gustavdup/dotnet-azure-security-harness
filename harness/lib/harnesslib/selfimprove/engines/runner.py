"""Engine runner: the AI edits files in a locked-down job with a read-only token; a job with no AI runs the guard on the patch, then the harness GitHub App pushes it and opens the draft pull request.
Stub from group F0; group A2 implements it (keep the class name and the base.Engine signatures)."""
from __future__ import annotations

from .base import Engine, EngineRequest, EngineResult


class RunnerEngine(Engine):
    name = "runner"

    def start(self, gh, req: EngineRequest) -> EngineResult:
        raise NotImplementedError("engine runner: built by group A2")

    def iterate(self, gh, req: EngineRequest) -> EngineResult:
        raise NotImplementedError("engine runner: built by group A2")


def cmd_code(a) -> int:
    """self-improve code (the AI job): edit the checkout and write the patch file."""
    raise NotImplementedError("self-improve code: built by group A2")


def cmd_push(a) -> int:
    """self-improve push (the no-AI job): guard the patch, push, open or update the draft pull request."""
    raise NotImplementedError("self-improve push: built by group A2")
