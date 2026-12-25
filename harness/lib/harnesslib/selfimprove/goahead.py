"""The go-ahead check (plan 3.6): the label harness-go-ahead (and the raise labels) counts only
when the timeline shows it was applied by a login in go_ahead_by (or a repo admin when that list is
empty), with admin or write permission now, not a bot and not an agent identity, and the issue body
was not edited by anyone but the harness since. Otherwise the label is removed with a note
(enforce) and a misuse row is written.

The facts come from GitHub only: the timeline's labeled event and its actor, the permission API at
this moment, and the issue's edit history (GraphQL userContentEdits). When any of them cannot be
read the go-ahead does not count (fail closed).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from . import ghfacts, names
from .gh import GitHubError, job_variable, permission

LABELS = (names.LABEL_GO_AHEAD, names.LABEL_RAISE_ATTEMPTS, names.LABEL_RAISE_BUDGET)
WRITE_PERMISSIONS = ("admin", "maintain", "write")
EDITS_QUERY = ("query($owner: String!, $name: String!, $number: Int!) { repository(owner: $owner, name: $name) { "
               "issue(number: $number) { userContentEdits(first: 100) { nodes { editedAt editor { __typename login } } } } } }")


@dataclass
class GoAhead:
    valid: bool
    by: str = ""        # the login that gave it
    reason: str = ""    # why it does not count, in plain words


def agent_logins(gh, repo: str) -> set:
    """HARNESS_AGENT_LOGINS (comma or space separated): the job's environment (the `vars` context, set
    by the workflow), else read live (FX-R1a, GATE-2). Unreadable counts as unknown: raise."""
    value = job_variable(gh, repo, names.VAR_AGENT_LOGINS) or ""
    return {x.strip().lower() for x in re.split(r"[,\s]+", value) if x.strip()}


def body_edits(gh, repo: str, issue_number: int) -> list[tuple[str, object]]:
    """(editor, edited at) for every edit of the issue body, from GitHub's edit history. The editor is
    in REST form: GraphQL gives a bot's login without "[bot]" (github-actions, not github-actions[bot])
    and says it is a bot in __typename, so a Bot's login gets the suffix back here (LIVE4-5). A person's
    login is kept as it is, so a person named like a bot never matches a harness login."""
    owner, name = repo.split("/", 1)
    data = gh.graphql(EDITS_QUERY, {"owner": owner, "name": name, "number": int(issue_number)})
    nodes = ((((data or {}).get("repository") or {}).get("issue") or {}).get("userContentEdits") or {}).get("nodes")
    if nodes is None:
        raise GitHubError(0, "the issue's edit history could not be read", "/graphql")
    return [(rest_login(n.get("editor")), ghfacts.parse_time(n.get("editedAt"))) for n in nodes]


def rest_login(editor) -> str:
    """A GraphQL actor ({__typename, login}) as the REST login: "<login>[bot]" for a Bot. No editor
    (a deleted account) or no type is "" and never counts as the harness (fail closed)."""
    if not isinstance(editor, dict):
        return ""
    login = str(editor.get("login") or "")
    if not login:
        return ""
    if editor.get("__typename") == "Bot":
        return login if login.lower().endswith("[bot]") else login + "[bot]"
    if editor.get("__typename") is None and login.lower().endswith("[bot]"):
        return login            # already REST form (only a bot login can end in [bot])
    return login if editor.get("__typename") else ""


def check(gh, repo: str, issue_number: int, settings, label: str = "") -> GoAhead:
    """label: names.LABEL_GO_AHEAD (default), LABEL_RAISE_ATTEMPTS or LABEL_RAISE_BUDGET."""
    label = label or names.LABEL_GO_AHEAD
    if label not in LABELS:
        raise ValueError(f"{label!r} is not a go-ahead or raise label")
    try:
        events = ghfacts.label_events(gh, repo, issue_number)
        ev = ghfacts.last_labeled(events, label)
        if ev is None:
            return GoAhead(False, "", f"the label {label} is not on the issue")
        actor = ev.get("actor") or {}
        login = str(actor.get("login", ""))
        if not login:
            return GoAhead(False, "", "the timeline does not say who applied the label")
        if ghfacts.is_bot(actor):
            return GoAhead(False, login, f"{login} is a bot; only a person can give a go-ahead")
        if login.lower() in agent_logins(gh, repo):
            return GoAhead(False, login, f"{login} is an agent identity; only a person can give a go-ahead")
        perm = permission(gh, repo, login)
        if settings.go_ahead_by:
            if login.lower() not in {x.lower() for x in settings.go_ahead_by}:
                return GoAhead(False, login, f"{login} is not listed in go_ahead_by")
        elif perm != "admin":
            return GoAhead(False, login, f"{login} is not a repo admin (go_ahead_by is empty, so admins give the go-ahead)")
        if perm not in WRITE_PERMISSIONS:
            return GoAhead(False, login, f"{login} has {perm} permission now; a go-ahead needs write or admin")
        at = ghfacts.parse_time(ev.get("created_at"))
        writers = {w.lower() for w in ghfacts.writer_logins()}
        for editor, when in body_edits(gh, repo, issue_number):
            if editor.lower() not in writers and (at is None or when is None or when >= at):
                return GoAhead(False, login, "the issue text was edited by someone other than the harness after the label "
                                             "was applied; a person applies the label again after reading it")
        return GoAhead(True, login, "")
    except GitHubError as exc:
        return GoAhead(False, "", f"could not read the facts for the go-ahead ({exc.status}); it does not count")


def enforce(gh, repo: str, issue_number: int, label: str, result: GoAhead) -> None:
    """Remove a label that does not count, with a note (harness words only; the login is a GitHub login)."""
    try:
        gh.request("DELETE", f"/repos/{repo}/issues/{issue_number}/labels/{label}")
    except GitHubError as exc:
        if exc.status != 404:
            raise
    gh.request("POST", f"/repos/{repo}/issues/{issue_number}/comments",
               {"body": f"The label `{label}` was removed: it does not count. {result.reason}."})


def person_problem(gh, repo: str, login: str, user_type: str, settings) -> str:
    """'' when this person may act like a go-ahead does (the /replan command, SI-13), else why not: the
    same rules as check() applies to whoever added the label (a person, not an agent identity, listed in
    go_ahead_by or a repo admin when it is empty, with write or admin access now). Fails closed."""
    if not login:
        return "the event names no person"
    if user_type == "Bot" or login.lower().endswith("[bot]"):
        return f"{login} is a bot; only a person can ask for this"
    try:
        if login.lower() in agent_logins(gh, repo):
            return f"{login} is an agent identity; only a person can ask for this"
        perm = permission(gh, repo, login)
    except GitHubError as exc:
        return f"could not read who may ask ({exc.status}); it does not count"
    if settings.go_ahead_by:
        if login.lower() not in {x.lower() for x in settings.go_ahead_by}:
            return f"{login} is not listed in go_ahead_by"
    elif perm != "admin":
        return f"{login} is not a repo admin (go_ahead_by is empty, so admins give the go-ahead)"
    if perm not in WRITE_PERMISSIONS:
        return f"{login} has {perm} permission now; this needs write or admin"
    return ""
