"""Detector manual: a maintainer's request (plan 3.4, 4.1).

Two ways in, both read from the event payload (facts: numbers, logins, label names) and checked
against GitHub's permission API now:

- workflow_dispatch with inputs `category` and `text` (a short request) or `issue` (a number);
- the label harness-improve applied to an existing issue.

Either counts only when the person who asked (the dispatcher, or whoever applied the label) is in
go_ahead_by (a repo admin when that list is empty), is not a bot or an agent identity, and, for the
label, the issue's author has write access. Without a GitHub client the request cannot be checked
and is not taken (fail closed). The category comes from the dispatch input, or from an si:<category>
label on the issue; without one, harness-fix in the harness repo and repo-config elsewhere (both
high risk, so they wait for a go-ahead under the low-risk start policy).

A manual signal starts nothing by itself: triage opens the task issue and decide applies the start
policy and the limits like for any other signal. The request text is a person's words: it is only
ever shown as quoted evidence (capped; group C2 sanitises it), never put in a title or a command.
"""
from __future__ import annotations

import hashlib
import re

from . import names
from .gh import GitHubError, job_variable, permission
from .model import HARNESS_REPO_ONLY, Category, Evidence, Signal, SignalKind

WRITE = ("admin", "maintain", "write")


def _agent_logins(gh, repo: str) -> set:
    value = job_variable(gh, repo, names.VAR_AGENT_LOGINS) or ""   # the job's env first (FX-R1a, SI-2)
    return {x.strip().lower() for x in re.split(r"[,\s]+", value) if x.strip()}


def _allowed(ctx, login: str, user_type: str = "") -> bool:
    if not login or login.endswith("[bot]") or user_type == "Bot":
        return False
    if login.lower() in _agent_logins(ctx.gh, ctx.repo):
        return False
    perm = permission(ctx.gh, ctx.repo, login)
    if ctx.settings.go_ahead_by:
        return login.lower() in {x.lower() for x in ctx.settings.go_ahead_by} and perm in WRITE
    return perm == "admin"


def _default_category(ctx) -> str:
    return Category.HARNESS_FIX.value if ctx.is_harness_repo else Category.REPO_CONFIG.value


def _signal(ctx, category: str, identity: str, title: str, evidence: list, links: list, data: dict) -> Signal:
    target = ctx.harness_repo if Category(category) in HARNESS_REPO_ONLY and not ctx.is_harness_repo and ctx.harness_repo else ""
    return Signal(kind=SignalKind.MANUAL.value, category=category, repo=ctx.repo, identity=identity, title=title,
                  summary="A maintainer asked the harness to work on this. The request is quoted under Evidence.",
                  evidence=evidence, links=links, target_repo=target, data=data).validate()


def _from_dispatch(ctx, ev: dict) -> list:
    inputs = ev.get("inputs") or {}
    sender = ev.get("sender") or {}
    if not _allowed(ctx, str(sender.get("login", "")), str(sender.get("type", ""))):
        return []
    category = str(inputs.get("category") or "").strip() or _default_category(ctx)
    if category not in names.CATEGORIES:
        return []
    issue = str(inputs.get("issue") or "").strip()
    text = str(inputs.get("text") or "").strip()
    if issue:
        if not issue.isdigit():
            return []
        return _from_issue_number(ctx, int(issue), category, str(sender.get("login")))
    if not text:
        return []
    digest = hashlib.sha256(text.encode()).hexdigest()[:12]
    return [_signal(ctx, category, f"manual:request:{digest}", f"Manual request ({category}) from a maintainer",
                    [Evidence(code="manual", message=text)], [], {"requested_by": str(sender.get("login"))})]


def _from_issue_number(ctx, number: int, category: str, requested_by: str) -> list:
    issue = ctx.gh.request("GET", f"/repos/{ctx.repo}/issues/{number}")
    if "pull_request" in issue or names.LABEL_TASK in [lb.get("name") for lb in issue.get("labels") or []]:
        return []
    author = issue.get("user") or {}
    login = str(author.get("login", ""))
    if not login or login.endswith("[bot]") or author.get("type") == "Bot":
        return []
    if permission(ctx.gh, ctx.repo, login) not in WRITE:
        return []
    return [_signal(ctx, category, f"manual:issue:{number}", f"Manual request ({category}) for issue #{number}",
                    [Evidence(code="manual", message=f"See issue #{number}.")], [str(issue.get("html_url") or "")],
                    {"issue": number, "requested_by": requested_by})]


def _from_label(ctx, ev: dict) -> list:
    if ev.get("action") != "labeled" or (ev.get("label") or {}).get("name") != names.LABEL_IMPROVE:
        return []
    sender = ev.get("sender") or {}
    if not _allowed(ctx, str(sender.get("login", "")), str(sender.get("type", ""))):
        return []
    issue = ev.get("issue") or {}
    labels = [lb.get("name", "") for lb in issue.get("labels") or []]
    cats = [lb[len(names.CATEGORY_LABEL_PREFIX):] for lb in labels if lb.startswith(names.CATEGORY_LABEL_PREFIX)
            and lb[len(names.CATEGORY_LABEL_PREFIX):] in names.CATEGORIES]
    category = cats[0] if len(cats) == 1 else _default_category(ctx)
    return _from_issue_number(ctx, int(issue.get("number") or 0), category, str(sender.get("login")))


def detect(ctx) -> list:
    ev = ctx.event or {}
    if ctx.gh is None or not ev:
        return []
    try:
        if "inputs" in ev and ev.get("inputs") is not None and "label" not in ev:
            return _from_dispatch(ctx, ev)
        if ev.get("issue") and ev.get("label"):
            return _from_label(ctx, ev)
    except GitHubError:
        return []      # cannot check who asked: not taken
    return []
