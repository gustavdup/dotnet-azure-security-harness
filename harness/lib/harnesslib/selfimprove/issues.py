"""The issue engine (plan 3.6): the fixed sections, the labels, the one status comment; also
one issue per nightly finding (row 16).

Stub from group F0 (4.0.0 wave 0). Owner from now on: group C2. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

from dataclasses import dataclass, field

SECTIONS = ("What failed or is missing", "Evidence", "Affected", "Suspected cause and proposed approach",
            "Acceptance criteria", "Category and risk", "Limits", "Who does what")


@dataclass
class IssueText:
    explanation: str = ""        # create_issue role output (sanitised)
    plan: str = ""               # plan role output (sanitised), marked as a proposal
    concerns: list = field(default_factory=list)   # review_issue concerns


def render(signal, settings, text: IssueText | None = None) -> tuple:
    """(title, body) of the task issue for a model.Signal; body starts with names.issue_marker()."""
    raise NotImplementedError("harnesslib.selfimprove.issues: built by group C2")


def open_or_update(gh, repo: str, signal, settings) -> int:
    """The issue number: a new issue, or the open one with the same fingerprint updated (one line added)."""
    raise NotImplementedError("harnesslib.selfimprove.issues: built by group C2")


def set_status(gh, repo: str, issue_number: int, task, lines: list) -> None:
    """Create or update the one status comment (first line names.MARK_STATUS)."""
    raise NotImplementedError("harnesslib.selfimprove.issues: built by group C2")


def cmd_publish(a) -> int:
    raise NotImplementedError("harnesslib.selfimprove.issues: built by group C2")


def cmd_finding_issues(a) -> int:
    raise NotImplementedError("harnesslib.selfimprove.issues: built by group C2")
