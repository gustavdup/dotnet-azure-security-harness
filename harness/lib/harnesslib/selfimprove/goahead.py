"""The go-ahead check (plan 3.6): the label harness-go-ahead (and the raise labels) counts only
when the timeline shows it was applied by a login in go_ahead_by (or a repo admin when that list is
empty), with admin or write permission now, not a bot, and the issue body was not edited by anyone
but the harness since. Otherwise the label is removed with a note.

Stub from group F0 (4.0.0 wave 0). Owner from now on: group C1. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class GoAhead:
    valid: bool
    by: str = ""        # the login that gave it
    reason: str = ""    # why it does not count, in plain words


def check(gh, repo: str, issue_number: int, settings, label: str = "") -> GoAhead:
    """label: names.LABEL_GO_AHEAD (default), LABEL_raise NotImplementedError("harnesslib.selfimprove.goahead: built by group C1")_ATTEMPTS or LABEL_raise NotImplementedError("harnesslib.selfimprove.goahead: built by group C1")_BUDGET."""
    raise NotImplementedError("harnesslib.selfimprove.goahead: built by group C1")
