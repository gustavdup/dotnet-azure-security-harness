"""The code engine interface (4.0.0; interface owned by group F0). Two engines (plan 3.2):
runner (group A2: the AI edits files in a locked-down job, the guard checks the patch, the harness
App pushes it) and cloud-agent (group A3: the Copilot cloud agent, started by assigning the issue).

Rules: an engine never merges, approves or marks a pull request ready (the controller, C1, marks
ready); it never pushes a patch the guard refused (runner) and never lets workflows run on a head
the guard has not passed (cloud-agent); it returns what it used.

Binding contract: scratchpad naming-400.md section 7. Signatures here do not change in wave 1.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from ..model import RoleSpec, Usage


class EngineError(Exception):
    """The engine could not start or continue (not a guard refusal: that is EngineResult.refused)."""


@dataclass
class EngineRequest:
    repo: str                       # owner/name the pull request goes to
    issue_number: int
    category: str                   # model.Category value
    spec: RoleSpec                  # the code role (provider, model, effort, engine)
    instructions: str               # harness-written: the issue, the plan, and per attempt the failure summary
    branch: str                     # names.task_branch() or names.dependency_fix_branch()
    base_ref: str                   # where the branch starts (default branch, or the Dependabot head commit)
    attempt: int = 1
    pr_number: int | None = None    # None on the first attempt
    allowed_paths: list = field(default_factory=list)   # what the category may change (agentpaths, G1)
    go_ahead: bool = False          # a person gave the go-ahead (workflow edits need it, plan 4.2)


@dataclass
class EngineResult:
    started: bool
    branch: str = ""
    head_sha: str = ""
    pr_number: int | None = None
    patch_path: str = ""            # runner: the checked patch that was pushed (or refused)
    refused: str = ""               # model.StopReason value when the guard refused the change
    usage: Usage = field(default_factory=Usage)
    honoured: dict = field(default_factory=lambda: {"model": True, "effort": True})
    notes: list = field(default_factory=list)


class Engine(ABC):
    name = ""

    @abstractmethod
    def start(self, gh, req: EngineRequest) -> EngineResult:
        """First attempt: create the branch and the draft pull request ("Fixes #n")."""

    @abstractmethod
    def iterate(self, gh, req: EngineRequest) -> EngineResult:
        """One more attempt on the same pull request with req.instructions carrying the failure summary."""

    def honours(self, spec: RoleSpec) -> dict:
        return {"model": True, "effort": True}
