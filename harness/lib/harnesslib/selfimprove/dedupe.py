"""One open issue per root cause (plan 3.6): the fingerprint marker in the issue's first line
(names.issue_marker), the cooldown after closed as not planned, accepted gaps.

Only issues the harness itself opened count (author is a harness identity, label harness-si, the
marker on the first line): an issue a person writes with the same marker changes nothing.
A snoozed or dismissed suggestion (label si:snooze or si:wontfix, Addendum A1) is not in cooldown: the snooze date decides
when it comes back (snooze.suppressed, group C2).
"""
from __future__ import annotations

from datetime import date, datetime, timedelta

from . import ghfacts, names
from ..policy import to_date


def _task_issues(gh, repo: str, fingerprint: str, state: str, writers=None):
    writers = ghfacts.writer_logins() if writers is None else writers
    for issue in gh.paginate(f"/repos/{repo}/issues", {"state": state, "labels": names.LABEL_TASK}):
        if ghfacts.is_task_issue(issue, writers) and names.fingerprint_from_body(issue.get("body", "")) == fingerprint:
            yield issue


def find_open(gh, repo: str, fingerprint: str) -> int | None:
    """The open task issue with this fingerprint (written by the harness), or None."""
    found = sorted(int(i["number"]) for i in _task_issues(gh, repo, fingerprint, "open"))
    return found[0] if found else None


def in_cooldown(gh, repo: str, fingerprint: str, days: int, now) -> bool:
    """True when an issue with this fingerprint was closed as not planned less than `days` ago."""
    if days <= 0:
        return False
    now = ghfacts.parse_time(now) if not isinstance(now, datetime) else now
    for issue in _task_issues(gh, repo, fingerprint, "closed"):
        # A snooze or a pending dismissal closed it: the snooze date decides (snooze.suppressed), never
        # the cooldown (C2).
        held = {names.LABEL_SNOOZE, names.LABEL_WONTFIX} & set(ghfacts.labels_of(issue))
        if issue.get("state_reason") != "not_planned" or held:
            continue
        closed = ghfacts.parse_time(issue.get("closed_at"))
        if closed and now - closed < timedelta(days=days):
            return True
    return False


def accepted(settings, signal, today: date | None = None) -> dict | None:
    """The accepted_gaps entry that silences this signal until it expires (matched by the signal's
    identity or its fingerprint), or None."""
    today = today or date.today()
    for g in settings.accepted_gaps:
        if str(g.get("signal", "")).strip() not in (signal.identity, signal.fingerprint):
            continue
        if to_date(g["expires"], "accepted_gaps.expires") >= today:
            return g
    return None
