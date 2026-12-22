"""Snooze and dismiss a suggestion (Addendum A1). Writers only (permission from the API, never
from issue text); bots and agent identities never. Locked classes snooze only, at most 30 days.
The ignores file schema and the lengths are in config.py (F0). Group C2, 4.0.0.

How a person does it, on the suggestion's issue:

    /snooze 30d          a comment (or the label si:snooze; default 30 days, at most 180)
    /wontfix <reason>    a comment (or the label si:wontfix after such a comment; a reason is required)

`self-improve ignore --issue N` runs on the `issues: labeled` and `issue_comment` events. It checks
the event's sender: a bot, a login in HARNESS_AGENT_LOGINS, or anyone without write access is
refused (the label comes off, a note says why). The snooze length and the reason are read only from
comments by that sender, never from the issue body.

A snooze closes the issue as not planned and records "Snoozed until" in the harness's own status
comment; when the date passes and the detector still finds the gap, the same issue reopens
(issues.open_or_update). A dismissal closes the issue the same way and posts the entry for
.harness/self-improve-ignores.yml, which a person adds by a reviewed pull request (no harness
identity can write repo contents). Until that merges, the pending dismissal holds like a 30-day
snooze; once merged, the detector never raises the fingerprint again until review_by.
"""
from __future__ import annotations

import json
import os
import re
from datetime import date, datetime, timedelta
from pathlib import Path

from . import config, names
from .issues import (_labels, _now_text, _repo_env, _settings, audit, find_by_fingerprint, is_harness_author, one_line,
                     run_command, set_status, status_fields, writer)

WRITE_PERMISSIONS = ("admin", "maintain", "write")
SNOOZE_FIELD = "Snoozed until"
SNOOZED_ON_FIELD = "Snoozed on"
DISMISS_FIELD = "Dismissed"
_SNOOZE_CMD = re.compile(r"^/snooze(?:[ \t]+(\d{1,4})[ \t]*d?)?[ \t]*$", re.M)
_WONTFIX_CMD = re.compile(r"^/wontfix[ \t]+(\S.{2,})$", re.M)
_UNTIL = re.compile(r"^(\d{4}-\d{2}-\d{2})\b")
_LOCKED_LINE = re.compile(r"^- Locked class: `([a-z-]+)`", re.M)


def _today(now) -> date:
    if isinstance(now, datetime):
        return now.date()
    if isinstance(now, date):
        return now
    return date.fromisoformat(str(now)[:10])


def _date_field(fields: dict, name: str) -> date | None:
    m = _UNTIL.match(str(fields.get(name) or "").replace("pending since ", ""))
    try:
        return date.fromisoformat(m.group(1)) if m else None
    except ValueError:
        return None


def suppressed(gh, repo: str, fingerprint: str, locked_class: str, ignores, now) -> str:
    """"" when the detector may raise this fingerprint; else "snoozed" or "dismissed".
    locked_class comes from the detector's signal: a locked class is never dismissed."""
    if ignores is not None and ignores.dismissed(fingerprint, locked_class):
        return "dismissed"
    if gh is None:
        return ""
    issue = find_by_fingerprint(gh, repo, fingerprint)
    if not issue or issue.get("state") != "closed":
        return ""
    labels = _labels(issue)
    fields = status_fields(gh, repo, issue["number"])
    today = _today(now)
    until = _date_field(fields, SNOOZE_FIELD)
    if names.LABEL_SNOOZE in labels and until and today < until:
        start = _date_field(fields, SNOOZED_ON_FIELD)
        if locked_class and start:     # the locked-class cap holds even when the issue text lost the class
            until = min(until, start + timedelta(days=config.LOCKED_SNOOZE_MAX_DAYS))
        if today < until:
            return "snoozed"
    pending = _date_field(fields, DISMISS_FIELD)
    if names.LABEL_WONTFIX in labels and pending and not locked_class \
            and today < pending + timedelta(days=config.SNOOZE_DEFAULT_DAYS):
        return "snoozed"
    return ""


# ------------------------------------------------------------------ the event (cmd_ignore)


def agent_logins(env: dict | None = None) -> set:
    raw = (os.environ if env is None else env).get(names.VAR_AGENT_LOGINS, "")
    return {x.strip().lower() for x in re.split(r"[\s,]+", raw) if x.strip()}


def actor_problem(gh, repo: str, sender: dict, env: dict | None = None) -> str:
    """"" when this person may snooze or dismiss; else why not (plain words)."""
    from . import gh as ghmod
    login = str((sender or {}).get("login") or "")
    if not login:
        return "the event names no sender"
    if (sender or {}).get("type") == "Bot" or login.lower().endswith("[bot]") or login.lower() in agent_logins(env):
        return f"{login} is a bot or an agent identity; only a person with write access can snooze or dismiss"
    perm = ghmod.permission(gh, repo, login)
    if perm not in WRITE_PERMISSIONS:
        return f"{login} has {perm} access; snoozing and dismissing need write access"
    return ""


def _commands_by(gh, repo: str, n: int, login: str) -> tuple:
    """(snooze days or None, wontfix reason or "") from the sender's own comments, latest wins."""
    days, reason = None, ""
    for c in gh.paginate(f"/repos/{repo}/issues/{n}/comments"):
        if str((c.get("user") or {}).get("login") or "") != login:
            continue
        body = c.get("body") or ""
        for m in _SNOOZE_CMD.finditer(body):
            days = int(m.group(1)) if m.group(1) else config.SNOOZE_DEFAULT_DAYS
        for m in _WONTFIX_CMD.finditer(body):
            reason = one_line(m.group(1), 300)
    return days, reason


def _event_request(event: dict) -> tuple:
    """(action, sender, comment body, label added) from the payload: action snooze | wontfix | ""."""
    sender = event.get("sender") or {}
    label = ((event.get("label") or {}).get("name") or "") if event.get("action") == "labeled" else ""
    comment = event.get("comment") or {}
    body = (comment.get("body") or "") if event.get("action") == "created" else ""
    if comment and event.get("action") == "created":
        sender = comment.get("user") or sender
    if label == names.LABEL_SNOOZE or _SNOOZE_CMD.search(body):
        return "snooze", sender, body, label
    if label == names.LABEL_WONTFIX or _WONTFIX_CMD.search(body):
        return "wontfix", sender, body, label
    return "", sender, body, label


def _refuse(gh, repo, n, label, why, stage, fp, category, misuse=False, actor=""):
    if label:
        try:
            gh.request("DELETE", f"/repos/{repo}/issues/{n}/labels/{label}")
        except Exception as exc:  # noqa: BLE001 - already gone
            if getattr(exc, "status", 0) != 404:
                raise
    set_status(gh, repo, n, None, [f"{stage} not applied: {why}"])
    audit(stage="misuse" if misuse else stage, outcome="refused", issue_number=n,
          dedup_key=fp, category=category, repo=repo, actor=actor or None)
    print(f"issue #{n}: {stage} refused: {why}")
    return 1


def ignores_entry(fp: str, reason: str, by: str, today: date, signal: str, repo: str) -> str:
    review_by = today + timedelta(days=config.DISMISS_REVIEW_DAYS)
    return "\n".join([
        f"  - fingerprint: {fp}",
        f"    signal: {json.dumps(signal)}",
        f"    reason: {json.dumps(reason)}",
        f"    by: {by}",
        f"    date: {today.isoformat()}",
        f"    review_by: {review_by.isoformat()}",
        f"    repo: {repo}",
    ])


def apply(gh, repo: str, issue_number: int, event: dict, env: dict | None = None) -> int:
    """Act on one labeled or comment event. 0 done or nothing to do; 1 refused."""
    n = int(issue_number)
    issue = gh.request("GET", f"/repos/{repo}/issues/{n}")
    fp = names.fingerprint_from_body(issue.get("body") or "")
    if issue.get("pull_request") or not fp or not is_harness_author(issue.get("user")):
        print(f"issue #{n} is not a harness suggestion: nothing to do")
        return 0
    action, sender, _body, label = _event_request(event)
    if not action:
        print(f"issue #{n}: no snooze or wontfix in this event")
        return 0
    cat = next((x[len(names.CATEGORY_LABEL_PREFIX):] for x in _labels(issue)
                if x.startswith(names.CATEGORY_LABEL_PREFIX) and x[len(names.CATEGORY_LABEL_PREFIX):] in names.CATEGORIES), "")
    stage = "snooze" if action == "snooze" else "dismiss"
    why = actor_problem(gh, repo, sender, env)
    if why:
        return _refuse(gh, repo, n, label, why, stage, fp, cat, misuse=True,
                       actor=one_line((sender or {}).get("login"), 60))
    login = sender["login"]
    m = _LOCKED_LINE.search(issue.get("body") or "")
    locked = m.group(1) if m else ""
    days, reason = _commands_by(gh, repo, n, login)
    today = date.fromisoformat(_now_text(gh)[:10])
    labels = _labels(issue)
    if action == "snooze":
        length = config.snooze_days(days, locked_class=locked)
        until = today + timedelta(days=length)
        if names.LABEL_SNOOZE not in labels:
            gh.request("POST", f"/repos/{repo}/issues/{n}/labels", {"labels": [names.LABEL_SNOOZE]})
        if issue.get("state") != "closed":
            gh.request("PATCH", f"/repos/{repo}/issues/{n}", {"state": "closed", "state_reason": "not_planned"})
        capped = f" (capped at {length} days{' for a locked class' if locked else ''})" if days and days > length else ""
        set_status(gh, repo, n, None, [f"snoozed by {login} for {length} days{capped}"],
                   fields={SNOOZE_FIELD: f"{until.isoformat()} (by {login})", SNOOZED_ON_FIELD: today.isoformat(),
                           "State": "snoozed"})
        audit(stage="snooze", outcome="ok", issue_number=n, dedup_key=fp, category=cat, repo=repo, actor=login)
        print(f"issue #{n}: snoozed until {until.isoformat()}")
        return 0
    if locked:
        return _refuse(gh, repo, n, label, f"a {locked} suggestion cannot be dismissed, only snoozed (at most "
                                         f"{config.LOCKED_SNOOZE_MAX_DAYS} days)", stage, fp, cat)
    if not reason:
        return _refuse(gh, repo, n, label, "a dismissal needs a reason: comment `/wontfix <reason>`", stage, fp, cat)
    if names.LABEL_WONTFIX not in labels:
        gh.request("POST", f"/repos/{repo}/issues/{n}/labels", {"labels": [names.LABEL_WONTFIX]})
    if issue.get("state") != "closed":
        gh.request("PATCH", f"/repos/{repo}/issues/{n}", {"state": "closed", "state_reason": "not_planned"})
    sig = re.search(r"^Signal `([^`]+)`", issue.get("body") or "", re.M)
    entry = ignores_entry(fp, reason, login, today, sig.group(1) if sig else "", repo)
    gh.request("POST", f"/repos/{repo}/issues/{n}/comments", {"body": "\n".join([
        f"Dismissed by {login}. To make it last, add this entry under `dismissed:` in "
        f"`.harness/{names.IGNORES_FILE}` with a pull request (reviewed like a suppression). Until it merges, "
        f"this holds for {config.SNOOZE_DEFAULT_DAYS} days.", "", "```yaml", entry, "```"])})
    set_status(gh, repo, n, None, [f"dismissed by {login}; waiting for the ignores file entry"],
               fields={DISMISS_FIELD: f"pending since {today.isoformat()} (by {login})", "State": "dismissed"})
    audit(stage="dismiss", outcome="ok", issue_number=n, dedup_key=fp, category=cat, repo=repo, actor=login)
    print(f"issue #{n}: dismissed (entry posted for the ignores file)")
    return 0


def cmd_ignore(a) -> int:
    def go():
        path = a.event or os.environ.get("GITHUB_EVENT_PATH", "")
        if not path or not Path(path).exists():
            raise ValueError("no event payload (--event or GITHUB_EVENT_PATH)")
        event = json.loads(Path(path).read_text(encoding="utf-8"))
        number = (event.get("issue") or {}).get("number")
        if number is not None and int(number) != int(a.issue):
            raise ValueError(f"the event is about issue #{number}, not --issue {a.issue}")
        repo = _repo_env()
        return apply(writer(_settings(), repo), repo, a.issue, event)
    return run_command("ignore", go)
