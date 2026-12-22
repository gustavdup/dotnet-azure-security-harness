"""HX-BOTPR (pr-gate, policy job, locked): a bot or agent pull request cannot weaken a gate
(plan 4.2). Author and commit identity come from the event payload and the API, never from labels
or repo content. Also the guard the runner engine calls on a patch before it is pushed.

Stub from group F0 (4.0.0 wave 0). Owner from now on: group G1. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

from dataclasses import dataclass, field

CHECK_ID = "HX-BOTPR"


@dataclass
class PrFacts:
    repo: str
    pr_number: int
    author_login: str
    author_type: str              # "Bot" or "User" (event payload)
    head_ref: str
    commit_authors: list = field(default_factory=list)   # logins of every commit's author on the PR
    changed_files: list = field(default_factory=list)
    task_issue: int | None = None  # the "Fixes #n" task, when the harness can prove it
    category: str = ""             # that task's category ("" when it cannot be proven: strictest set)
    go_ahead: bool = False         # goahead.check(...).valid for that task


@dataclass
class Verdict:
    ok: bool
    reason: str = ""               # "" or one of model.BOTPR_REASONS
    details: list = field(default_factory=list)


def applies(facts: PrFacts, agent_logins: list) -> bool:
    """True when HX-BOTPR judges this pull request (a bot other than Dependabot, an agent login, an
    agent-authored commit, or a head branch in names.RESERVED_BRANCH_PREFIXES)."""
    raise NotImplementedError("harnesslib.botpr: built by group G1")


def judge(facts: PrFacts, base_root, head_root, harness_repo: bool, editable_workflow_kinds: tuple = ()) -> Verdict:
    raise NotImplementedError("harnesslib.botpr: built by group G1")


def guard_patch(repo_root, patch_path, category: str, harness_repo: bool, go_ahead: bool,
                editable_workflow_kinds: tuple = ()) -> Verdict:
    """The same rules on a patch before it is pushed (engine runner, group A2)."""
    raise NotImplementedError("harnesslib.botpr: built by group G1")


def main(a) -> int:
    """`python -m harnesslib botpr --base-ref REF`: writes the HX-BOTPR result."""
    raise NotImplementedError("harnesslib.botpr: built by group G1")
