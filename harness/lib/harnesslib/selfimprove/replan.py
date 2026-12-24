"""Re-plan a task whose plan no longer fits (SI-13, 4.0.0-beta.5).

A plan is written once, by the plan role, when the issue is opened. It is written for one harness
release and one commit of the default branch: the rules an agent change must pass (HX-BOTPR, the push
guard, the agent-added registry) and the files it reads can change after that. A go-ahead on a plan
the rules no longer accept runs the code role on it, and the AI rightly changes nothing (stop
no_change). So the plan carries where it was made, and a person's go-ahead re-plans when it is stale.

The plan record. Whenever the harness publishes a plan (issues.publish, issues.publish_plan) it writes
a `plan` record on the issue: the harness version, the commit the plan role read, and a hash of the
published plan. A plan with no record was made before this release.

Stale (stale_reason), checked only when a person acts:
    harness_version   the plan was made for another harness version (or before plans recorded one)
    plan_stop         the task stopped after the plan was made, for a reason that says the plan
                      does not work (PLAN_STOPS: the AI changed nothing, the change was outside the
                      scope, or the guard refused the patch)
    plan_age          the plan is older than limits.plan_max_age_days (default 14)
    scope_moved       the detector's latest scan saw another scope than the issue holds (a `scope`
                      record, written by triage for a task that already started)
    no_plan           the issue has no plan yet (the plan role failed): the go-ahead asks for one now
    forced            a person commented /replan
A plan a person wrote, or edited after the harness published it (the hash differs), is never replaced
by a go-ahead: only /replan replaces it.

Re-plan (run): the old plan moves into a collapsed "Earlier plans" block at the end of the section
(engine runner's code role never gets it: engines.runner.code_data; its summary tells the cloud agent,
which reads the issue itself, that it is not the plan to follow), the section goes back to the placeholder, the latest scope the
detector saw is applied, a `replan` record is written, and the go-ahead is taken off (it was given for
the old plan): the new plan is a proposal nobody has read yet. The tasks file it writes runs the plan
role only (si-roles, then si-publish); si-decide then applies the start policy as for any task with a
new plan: start `never` waits for a fresh go-ahead. Nothing runs while work is in progress or a task
pull request is open, nor when the issue's AI budget is used up.

The trigger is a fact from the event payload only: the label harness-go-ahead (counted by
goahead.check, the same rules as a start), or a comment whose first word is /replan by a person
goahead.person_problem accepts (the go-ahead's rules: go_ahead_by, else a repo admin; write access;
never a bot or an agent identity).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import ghfacts, goahead, names
from .model import Stage, StopReason

COMMAND = "/replan"
DEFAULT_MAX_AGE_DAYS = 14
# Stops that say the plan does not work: the AI changed nothing (it could not follow the plan within the
# rules), the guard refused the change the plan led to, or there was no plan at all.
# protected_path and check_weakened are not here: they are security stops a person always takes over.
PLAN_STOPS = (StopReason.NO_CHANGE.value, StopReason.PATCH_REFUSED.value, StopReason.OUTSIDE_CATEGORY.value,
              StopReason.NO_PLAN.value)
REASONS = ("harness_version", "plan_stop", "plan_age", "scope_moved", "no_plan", "forced")
HISTORY_MARK = "<!-- harness-si:plan-history -->"
OLD_MARK = "<!-- harness-si:plan-old -->"
HISTORY_SUMMARY = "Earlier plans (replaced, kept for the record: not the plan to follow)"
MAX_OLD = 3                 # earlier plans kept
MAX_OLD_CHARS = 2500        # characters of each earlier plan kept
PROPOSAL_HEAD = "**Proposal (AI, `plan` role; not yet reviewed by a person):**"
CONCERNS_HEAD = "**Concerns from the issue review (AI, `review_issue` role):**"
_SHA = re.compile(r"^[0-9a-f]{7,40}$")
_CMD = re.compile(r"^/replan(?:\s|$)")


# ------------------------------------------------------------------ the plan section


def harness_version() -> str:
    from .. import paths
    try:
        return (paths.home() / "VERSION").read_text(encoding="utf-8").strip()[:40]
    except OSError:
        return ""


def split_history(section: str) -> tuple[str, list[str]]:
    """(the current plan text, [earlier plans, newest first]) of a plan section."""
    text = section or ""
    if HISTORY_MARK not in text:
        return text.strip(), []
    cur, _, hist = text.partition(HISTORY_MARK)
    inner = re.sub(r"(?s)^.*?</summary>", "", hist, count=1)
    inner = inner.rsplit("</details>", 1)[0]
    olds = [x.strip() for x in inner.split(OLD_MARK) if x.strip()]
    return cur.strip(), olds


def without_history(body: str) -> str:
    """The issue body with the earlier plans taken out (what the code role reads)."""
    from . import issues
    if HISTORY_MARK not in (body or ""):
        return body or ""
    head, secs, tail = issues.split_sections(body or "")
    if set(secs) != set(issues.SECTIONS) or HISTORY_MARK not in secs.get(issues.PLAN_SECTION, ""):
        # Sections not as the harness wrote them: cut every history block out all the same (fails closed).
        return re.sub(re.escape(HISTORY_MARK) + r"(?s:.*?)</details>", "", body or "")
    secs = dict(secs)
    secs[issues.PLAN_SECTION] = split_history(secs[issues.PLAN_SECTION])[0]
    return issues.assemble(head, secs, tail)


def _parts(current: str) -> tuple[str, str]:
    """(the plan, the issue review's concerns block) of the current plan text."""
    plan, sep, concerns = current.partition(CONCERNS_HEAD)
    return plan.strip(), (sep + concerns).strip() if sep else ""


def plan_hash(section: str) -> str:
    """A short hash of the current plan (no concerns, no earlier plans, white space folded)."""
    plan = _parts(split_history(section)[0])[0]
    return hashlib.sha256(re.sub(r"\s+", " ", plan).strip().encode()).hexdigest()[:16]


def is_ai_plan(section: str) -> bool:
    return _parts(split_history(section)[0])[0].startswith(PROPOSAL_HEAD)


def _flat(text: str) -> str:
    """An earlier plan as inert text inside the block: no section heading, no harness marker, no HTML,
    every fence plain and closed (issues.ai_text, the rules for AI text, also for a plan a person wrote).
    Repeated to a fixed point, so removing one marker or heading cannot leave another behind."""
    from . import issues
    t = str(text or "")
    for _ in range(10):
        nxt = re.sub(r"<!--.*?-->", "", t, flags=re.S).replace("<!--", "").replace("-->", "")
        nxt = issues.ai_text(nxt, MAX_OLD_CHARS + 200)
        if nxt == t:
            break
        t = nxt
    if "<!--" in t or re.search(r"(?m)^[ \t]*#", t):
        t = re.sub(r"(?m)^[ \t]*#+", "", t.replace("<!--", "").replace("-->", ""))
    if len(t) > MAX_OLD_CHARS:
        t = t[:MAX_OLD_CHARS].rstrip()
        if len(re.findall(r"(?m)^```", t)) % 2:
            t += "\n```"
        t += f"\n\n(cut at {MAX_OLD_CHARS} characters)"
    return t


def compose(plan: str, concerns: str, olds: list[str]) -> str:
    """A plan section: the plan, the concerns, then the earlier plans (newest first, MAX_OLD kept)."""
    out = plan.strip()
    if concerns:
        out += "\n\n" + concerns.strip()
    olds = [o for o in olds if o.strip()][:MAX_OLD]
    if olds:
        out += "\n\n" + HISTORY_MARK + f"\n<details><summary>{HISTORY_SUMMARY}</summary>\n\n"
        out += "\n\n".join(f"{OLD_MARK}\n{o.strip()}" for o in olds) + "\n\n</details>"
    return out


def archived(section: str, heading: str) -> str:
    """The plan section with its current plan moved into the earlier plans under a one-line heading,
    and the placeholder in its place (the issue review's concerns stay)."""
    from . import issues
    current, olds = split_history(section)
    plan, concerns = _parts(current)
    entry = heading.strip() + "\n\n" + _flat(plan) if plan and not plan.startswith(issues.PLAN_MISSING) else ""
    placeholder = (issues.PLAN_MISSING + ": the `plan` role writes a new plan here (the earlier one is kept below). "
                   "No work starts without a plan; a person may also write one here.")
    return compose(placeholder, concerns, ([entry] if entry else []) + olds)


def with_new_plan(old_section: str, new_plan_md: str) -> str:
    """The section with a newly published plan, keeping the concerns and the earlier plans."""
    current, olds = split_history(old_section)
    _plan, concerns = _parts(current)
    new_plan, new_concerns = _parts(new_plan_md)
    return compose(new_plan, new_concerns or concerns, olds)


# ------------------------------------------------------------------ records


def plan_record(gh, repo: str, n: int, section: str, version: str = "", base: str = "") -> None:
    """The `plan` record for a plan just published: harness version, base commit, plan hash."""
    version = version or harness_version()
    base = base if _SHA.match(str(base or "")) else ""
    ghfacts.record(gh, repo, n, "plan",
                   f"Plan made for harness {version or 'unknown'}" + (f" at commit {base[:12]}" if base else "")
                   + ". A go-ahead on a stale plan re-plans first (SELF-IMPROVEMENT.md, \"Re-planning\").",
                   version=version or "unknown", base=base or None, hash=plan_hash(section))


def _plan_made(f: ghfacts.Facts):
    """(the plan record or None, when the plan was made or None). A plan from before the record: the
    time of the last plan role usage record."""
    rec = ghfacts.last(f.records, "plan")
    if rec is not None:
        return rec, rec.at
    use = [r for r in f.records if r.kind == "usage" and r.fields.get("role") == "plan"]
    return None, (use[-1].at if use else None)


def scope_check(step, f: ghfacts.Facts) -> tuple[tuple[str, list] | None, str]:
    """((route key, paths) the detector saw on its latest scan of a started task, when that differs from
    the scope the issue holds (the status comment's Route), else None; why a record was not used).
    The paths are read from the record comment, so the record counts only as the harness wrote it: by
    a harness login and never edited since (GitHub lets anyone with write access edit a comment, and
    the author stays the bot). An edited or unreadable record leaves the scope as it is."""
    from . import issues
    rec = ghfacts.last(f.records, "scope")
    if rec is None or not rec.comment_id:
        return None, ""
    key = str(rec.fields.get("key") or "")
    stored = str(issues.status_fields(step.reader, step.repo, f.task.issue_number).get(issues.ROUTE_FIELD) or "").strip()
    if not key or key == stored:
        return None, ""
    try:
        c = step.reader.request("GET", f"/repos/{step.repo}/issues/comments/{int(rec.comment_id)}") or {}
    except Exception:  # noqa: BLE001 - unreadable: the scope stays as it is
        return None, "the detector's scope record could not be read, so the scope stays as it is"
    if str((c.get("user") or {}).get("login", "")) not in step.writers:
        return None, "the detector's scope record is not the harness's, so the scope stays as it is"
    if rec.edited:
        return None, ("the detector's scope record was edited after the harness wrote it, so the scope stays as it "
                      "is (the next scan writes a new record)")
    paths = scope_paths(str(c.get("body") or ""))
    return ((key, paths), "") if paths else (None, "")


def scope_seen(step, f: ghfacts.Facts) -> tuple[str, list] | None:
    return scope_check(step, f)[0]


def scope_paths(body: str) -> list:
    """The paths of a scope record (a JSON list in its fenced block); invalid entries dropped."""
    from .roles import _GLOB
    m = re.search(r"```json\n(\[.*?\])\n```", body or "", re.S)
    if not m:
        return []
    try:
        raw = json.loads(m.group(1))
    except ValueError:
        return []
    return [p for p in raw if isinstance(p, str) and _GLOB.match(p)][:30] if isinstance(raw, list) else []


def scope_record(gh, repo: str, n: int, key: str, paths: list) -> None:
    """What the detector saw for a task that already started (its scope is not rewritten while work
    runs, FIX5-1); a re-plan applies it."""
    shown = ", ".join(f"`{p}`" for p in paths[:30])
    ghfacts.record(gh, repo, n, "scope",
                   f"The detector now names this scope: {shown}. The task already started, so its scope stays as it "
                   "is; a re-plan applies this one.\n\n```json\n" + json.dumps(list(paths)[:30]) + "\n```", key=key)


def with_scope(body: str, paths: list) -> str:
    """The body with the `May change:` line of the harness-written scope section naming these paths."""
    from . import issues
    head, secs, tail = issues.split_sections(body or "")
    text = secs.get(issues.SECTIONS[5]) or ""
    if set(secs) != set(issues.SECTIONS) or names.MARK_SCOPE not in text:
        return body
    line = "- May change: " + ", ".join(issues.code_span(p, 120) for p in paths[:30])
    lines = [line if ln.strip().startswith("- May change:") else ln for ln in text.splitlines()]
    if lines == text.splitlines():
        return body
    secs = dict(secs)
    secs[issues.SECTIONS[5]] = "\n".join(lines)
    return issues.assemble(head, secs, tail)


# ------------------------------------------------------------------ stale or not


def max_age_days(settings) -> int:
    try:
        return int((settings.limits or {}).get("plan_max_age_days", DEFAULT_MAX_AGE_DAYS))
    except (TypeError, ValueError):
        return DEFAULT_MAX_AGE_DAYS


def stale_reason(step, f: ghfacts.Facts, forced: bool = False, legacy_ok: bool = False) -> tuple[str, str]:
    """(reason, plain words) why the plan should be made again, or ("", why not). legacy_ok: a plan
    with no plan record is not stale for that alone (decide's check; the re-plan step re-plans it)."""
    from . import issues
    body = f.issue.get("body") or ""
    section = issues.split_sections(body)[1].get(issues.PLAN_SECTION) or ""
    if not issues.has_plan(body):
        return "no_plan", "the issue has no plan yet"
    if forced:
        return "forced", "a person asked for a new plan (/replan)"
    rec, made = _plan_made(f)
    if not is_ai_plan(section) or (rec is not None and rec.fields.get("hash") and rec.fields["hash"] != plan_hash(section)):
        return "", "a person wrote or edited the plan: only /replan replaces it"
    cur = harness_version()
    if (rec is None and not legacy_ok) or (rec is not None and cur and rec.fields.get("version") != cur):
        was = rec.fields.get("version") if rec is not None else ""
        return "harness_version", (f"the plan was made for harness {was}" if was else
                                   "the plan was made before plans recorded their harness version") + f"; this is {cur or 'unknown'}"
    stop = ghfacts.stop_record(f.records)
    if stop is not None and stop.fields.get("reason") in PLAN_STOPS and (made is None or stop.at > made):
        return "plan_stop", f"the task stopped on this plan ({stop.fields.get('reason')})"
    days = max_age_days(step.settings)
    if made is not None and step.now - made > timedelta(days=days):
        return "plan_age", f"the plan is older than {days} days (limits.plan_max_age_days)"
    if scope_seen(step, f) is not None:
        return "scope_moved", "the detector's latest scan names another scope"
    return "", "the plan is current"


def go_ahead_problem(step, f: ghfacts.Facts) -> str:
    """Why a valid go-ahead must not start code ('' when it may). The re-plan step normally acts first,
    in the go-ahead's own run; this holds when it did not (a newer event replaced that pending run, a
    task pull request was open, a write failed):
    - the go-ahead was given before the last re-plan, so for a plan nobody has read since;
    - the plan is stale for a reason other than its age of record (a stop on it, its age, a moved
      scope, another harness version on record). A plan from before plans had records counts by its
      other facts only here (the go-ahead's own run re-plans it).
    (A go-ahead run whose re-plan step fails runs no decide at all: si-decide needs si-triage, where
    the step runs, not to have failed.)"""
    from . import issues
    ev = ghfacts.last_labeled(f.events, names.LABEL_GO_AHEAD)
    at = ghfacts.parse_time((ev or {}).get("created_at"))
    rp = ghfacts.last(f.records, "replan")
    if rp is not None:
        # The go-ahead counts only for the plan published after the re-plan, given after it was published:
        # a label added while the plan role still ran is for a plan nobody could read yet.
        pub = [r for r in f.records if r.kind == "plan" and r.at > rp.at]
        section = issues.split_sections(f.issue.get("body") or "")[1].get(issues.PLAN_SECTION) or ""
        if pub:
            since = pub[-1].at
        elif issues.has_plan(f.issue.get("body") or "") and not is_ai_plan(section):
            since = rp.at                    # a person wrote the plan after the re-plan (the plan role failed)
        else:
            return (f"the new plan is not published yet; a person reads it and gives the go-ahead again "
                    f"(remove `{names.LABEL_GO_AHEAD}` first if it is on)")
        if at is None or at <= since:
            return ("the go-ahead was given for an earlier plan or before the new plan was published; a person reads "
                    f"the new plan and gives the go-ahead again (remove `{names.LABEL_GO_AHEAD}` first if it is on)")
    if f.pr and f.pr.get("state") == "open":
        # Work carries on in the open task pull request with the plan it has (as before re-planning
        # existed); to re-plan, a person closes the pull request first.
        return ""
    reason, words = stale_reason(step, f, legacy_ok=True)
    if reason and reason != "no_plan":
        return (f"the plan is stale ({words}), so no work starts on it; a go-ahead added again makes a new plan "
                f"first, or comment `{COMMAND}`")
    return ""


def wall_reset(f: ghfacts.Facts) -> bool:
    """True when work that resumes now does so on a new plan a person approved after a re-plan, so its
    wall time counts from this resume (SI-13): the last re-plan came after the last work start, its plan
    text differs from the plan it replaced (hash), and the go-ahead was given after it was published
    (go_ahead_problem, checked before any start). A re-plan that gave the same plan back resets nothing,
    so asking for one again and again cannot move the wall limit.
    The plan it replaced is the hash of the last plan record before the re-plan (the re-plan record's
    old= only when there is none). With nothing to compare with, or for a re-plan because the issue had no
    plan (a person blanked the plan section of a started task, R2), nothing resets. An edited re-plan or
    plan record does not count (ghfacts.trusted)."""
    from . import issues
    rp = ghfacts.last(f.records, "replan", "start", "resume")
    if rp is None or rp.kind != "replan" or rp.fields.get("reason") == "no_plan":
        return False
    body = f.issue.get("body") or ""
    if not issues.has_plan(body):
        return False
    before = [r for r in f.records if r.kind == "plan" and r.at < rp.at and r.fields.get("hash")]
    old = str(before[-1].fields["hash"] if before else rp.fields.get("old") or "")
    now = plan_hash(issues.split_sections(body)[1].get(issues.PLAN_SECTION) or "")
    return bool(now) and bool(old) and now != old


# ------------------------------------------------------------------ the step


def _trigger(event: dict) -> tuple[str, dict]:
    """("go-ahead" | "command" | "", the person) from the event payload (facts only)."""
    ev = event or {}
    if (ev.get("issue") or {}).get("pull_request"):
        return "", {}
    if ev.get("action") == "labeled" and (ev.get("label") or {}).get("name") == names.LABEL_GO_AHEAD:
        return "go-ahead", ev.get("sender") or {}
    c = ev.get("comment") or {}
    if ev.get("action") == "created" and c and _CMD.match(str(c.get("body") or "")):
        return "command", dict(c.get("user") or {}, _at=c.get("created_at"), _id=c.get("id"))
    return "", {}


def _say(step, n: int, text: str) -> None:
    step.gh.request("POST", f"/repos/{step.repo}/issues/{n}/comments", {"body": text})


REPLY_SCAN_PAGES = 30      # _answered_lately reads at most this many pages of 100 comments


def _answered_lately(step, n: int, login: str) -> bool:
    """True when the harness already told this person, in the last day, that their /replan does not
    count (one answer a day each: a stranger's comments cannot make the bot write on and on)."""
    from . import issues
    since = (step.now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    who = issues.code_span(login or "unknown", 60)
    day = step.now - timedelta(days=1)
    seen = 0
    try:
        # Every page since a day ago (FR12-10): the comments come oldest first, so a hundred others written
        # before the answer would push it off the first page. More than REPLY_SCAN_PAGES pages in a day: the
        # harness stays quiet (a flood of comments never makes it write on).
        for c in step.reader.paginate(f"/repos/{step.repo}/issues/{n}/comments", {"since": since},
                                      max_pages=REPLY_SCAN_PAGES):
            seen += 1
            if (str((c.get("user") or {}).get("login", "")) in step.writers
                    and (ghfacts.parse_time(c.get("created_at")) or day) > day
                    and str(c.get("body") or "").startswith(f"`{COMMAND}` was not applied for {who}:")):
                return True
    except Exception:  # noqa: BLE001 - unknown: answer (the default before this rule)
        return False
    return seen >= REPLY_SCAN_PAGES * 100


def run(step, n: int, event: dict) -> dict:
    out = {"version": 1, "repo": step.repo, "issue_number": int(n), "tasks": [], "replanned": False,
           "reason": "", "why": ""}
    trigger, person = _trigger(event)
    if not trigger:
        out["why"] = "no go-ahead and no /replan in this event"
        return out
    f = step.facts(int(n))
    from . import issues
    body = f.issue.get("body") or ""
    if not f.is_task or f.issue.get("state") != "open" or issues.is_issue_only(body):
        out["why"] = "not an open task issue the harness may work on"
        return out
    if names.LABEL_SNOOZE in f.labels or names.LABEL_WONTFIX in f.labels:
        out["why"] = "snoozed or dismissed"
        return out
    from .controller import edited_stop
    if edited_stop(step, f, out):
        # An edited harness record (R2): the task stops first; no re-plan runs on records nobody can trust.
        return out
    login = str(person.get("login") or "")
    if trigger == "command":
        # One use per comment: a re-run of an old run replays its payload, so only a comment written
        # after the last re-plan counts.
        said = ghfacts.parse_time(person.get("_at"))
        rp = ghfacts.last(f.records, "replan")
        if said is None or (rp is not None and said <= rp.at):
            out["why"] = f"this `{COMMAND}` comment was written before the last re-plan: it was used already"
            return out
        problem = goahead.person_problem(step.reader, step.repo, login, str(person.get("type") or ""), step.settings)
        if problem:
            step.row(Stage.MISUSE.value, "refused", "replan_not_valid", f.task, actor=login or None)
            if not _answered_lately(step, n, login):
                _say(step, n, f"`{COMMAND}` was not applied for {issues.code_span(login or 'unknown', 60)}: {problem}. "
                              "The same people who may give the go-ahead may ask for a new plan.")
            out["why"] = problem
            return out
    else:
        ga = goahead.check(step.reader, step.repo, n, step.settings)
        if not ga.valid:
            out["why"] = f"the go-ahead does not count ({ga.reason}); decide says so"
            return out
        login = ga.by
        stop = ghfacts.last(f.records, "stop")
        ev = ghfacts.last_labeled(f.events, names.LABEL_GO_AHEAD)
        at = ghfacts.parse_time((ev or {}).get("created_at"))
        if f.task.stop_reason and stop is not None and (at is None or at <= stop.at):
            out["why"] = "the go-ahead was given before the stop; decide says so"
            return out
    if f.task.stop_reason:
        # Keyed on the stop record, not the needs-human label (anyone with triage access can take a
        # label off): the stop holds until a resume, a start or a re-plan comes after it.
        from .controller import RETRY_BY_GO_AHEAD
        stop = f.task.stop_reason
        if stop not in RETRY_BY_GO_AHEAD and stop not in PLAN_STOPS:
            # A limit, a security stop or a failed review: a person takes over or raises the limit; a new
            # plan never restarts the count (the raise labels and the ceilings in config.py hold).
            out["why"] = f"stopped with {stop or 'a stop'}: a new plan does not lift it"
            if trigger == "command":
                _say(step, n, f"`{COMMAND}` was not applied: this task stopped with `{stop}`, which a new plan does not "
                              "lift; a person takes it over (or raises the limit it stopped on).")
            return out
    busy = ""
    if (ghfacts.stop_record(f.records) is None and ghfacts.working_now(f.records)) or names.LABEL_WORKING in f.labels:
        # Work is going on as the records say (FR12-4), with or without the harness-working label; the label
        # alone only holds the re-plan back.
        busy = "work on this task is in progress"
    elif f.pr and f.pr.get("state") == "open":
        busy = (f"the task pull request #{int(f.pr['number'])} is open. Work goes on there with the current plan when "
                f"a person adds `{names.LABEL_GO_AHEAD}`; for a new plan a person closes the pull request first, then "
                f"comments `{COMMAND}` again")
    reason, words = stale_reason(step, f, forced=trigger == "command")
    if trigger == "go-ahead" and not reason:
        out["why"] = words
        return out
    if busy:
        out["why"] = f"no re-plan: {busy}"
        if trigger == "command":
            _say(step, n, f"`{COMMAND}` was not applied: {busy}.")
        return out
    lim = step.settings.issue_limits(f.task.category)
    left = round(float(lim.budget_usd) - ghfacts.usage_of(f.records).usd, 4)
    if left <= 0:
        out["why"] = "the issue's AI budget is used up"
        text = (f"A new plan is needed ({words}), but this issue's AI budget for the text roles (USD {lim.budget_usd:g}) "
                "is used up, so the plan role cannot run. A person writes the plan in the section \"Suspected cause and "
                f"proposed approach\" (a plan a person wrote is not re-planned), then gives the go-ahead.")
        if trigger == "go-ahead":
            # The go-ahead was for the stale plan: off, so no code starts on it (go_ahead_problem holds too).
            try:
                step.gh.request("DELETE", f"/repos/{step.repo}/issues/{n}/labels/{names.LABEL_GO_AHEAD}")
            except Exception as exc:  # noqa: BLE001 - already gone (404): fine
                if getattr(exc, "status", 0) != 404:
                    raise
            text += f" The `{names.LABEL_GO_AHEAD}` was taken off: it was given for the stale plan."
        _say(step, n, text)
        issues.set_status(step.gh, step.repo, n, None, [f"Re-plan needed ({reason}) but the AI budget is used up"])
        step.row(Stage.PLAN.value, "refused", "budget_used", f.task)
        return out
    _replan(step, f, reason, words, login, trigger)
    out.update(replanned=True, reason=reason, why=words)
    out["tasks"] = [{"issue_number": int(n), "fingerprint": f.task.fingerprint, "category": f.task.category,
                     "new": False, "issue_only": False, "signal": None, "retry_roles": True, "replan": True,
                     "roles": ["plan"], "budget_left_usd": left, "reason": reason}]
    return out


def _replan(step, f: ghfacts.Facts, reason: str, words: str, login: str, trigger: str) -> None:
    from . import issues
    n = f.task.issue_number
    body = f.issue.get("body") or ""
    rec, made = _plan_made(f)
    when = (made or step.now).strftime("%Y-%m-%d")
    made_for = (rec.fields.get("version") if rec is not None else "") or "an earlier release"
    base = (rec.fields.get("base") if rec is not None else "") or ""
    heading = (f"**Plan of {when}** (harness {made_for}" + (f", commit {base[:12]}" if base else "") +
               f"), replaced on {step.now.strftime('%Y-%m-%d')}: {issues.one_line(words, 200)}")
    head, secs, tail = issues.split_sections(body)
    secs = dict(secs)
    secs_old = secs.get(issues.PLAN_SECTION) or ""
    secs[issues.PLAN_SECTION] = archived(secs.get(issues.PLAN_SECTION) or "", heading)
    new_body = issues.assemble(head, secs, tail)
    fields = {"State": "re-planning", "Stop reason": ""}
    seen, refused = scope_check(step, f)
    scope_line = f"; {refused}" if refused else ""
    if seen is not None:
        new_body = with_scope(new_body, seen[1])
        fields[issues.ROUTE_FIELD] = seen[0]
        scope_line = "; the scope the detector saw last was applied"
    if new_body != body:
        step.gh.request("PATCH", f"/repos/{step.repo}/issues/{n}", {"body": new_body})
    by = f"{trigger}:{login}" if login else trigger
    old_hash = plan_hash(secs_old) if issues.has_plan(body) else ""
    consumed = names.LABEL_GO_AHEAD in f.labels
    ghfacts.record(step.gh, step.repo, n, "replan",
                   f"A new plan is made ({words}). The earlier plan is kept under \"{HISTORY_SUMMARY}\""
                   + (f"; the `{names.LABEL_GO_AHEAD}` was for that plan, so it is taken off: a person reads the new "
                      "plan and gives the go-ahead again (or the start policy starts it)" if consumed else "") + ".",
                   reason=reason, by=by, old=old_hash or None)
    for lab in (names.LABEL_GO_AHEAD, names.LABEL_NEEDS_HUMAN, names.LABEL_WAITING):
        if lab in f.labels:
            try:
                step.gh.request("DELETE", f"/repos/{step.repo}/issues/{n}/labels/{lab}")
            except Exception as exc:  # noqa: BLE001 - already gone (404): fine
                if getattr(exc, "status", 0) != 404:
                    raise
    issues.set_status(step.gh, step.repo, n, None, [f"Re-planning ({reason}, asked by {by}): the plan role writes a "
                                                    f"new plan{scope_line}"], fields=fields)
    step.row(Stage.PLAN.value, "ok", "replan", f.task, actor=login or None)


# ------------------------------------------------------------------ the command


def cmd_replan(a) -> int:
    """self-improve replan --issue N --out FILE [--event FILE]: issues=[N] when the plan role runs."""
    from . import config, controller
    from . import gh as ghmod
    from .cli import EXIT_ERROR, EXIT_OK
    path = getattr(a, "event", "") or os.environ.get("GITHUB_EVENT_PATH", "")
    try:
        event = json.loads(Path(path).read_text(encoding="utf-8")) if path else {}
    except (OSError, ValueError) as exc:
        print(f"replan: cannot read the event payload: {exc}", file=sys.stderr)
        return EXIT_ERROR
    num = (event.get("issue") or {}).get("number")
    if num is not None and int(num) != int(a.issue):
        print("replan: the issue number is not the event's", file=sys.stderr)
        return EXIT_ERROR
    try:
        step = controller.Step.from_env()
        data = run(step, int(a.issue), event)
    except config.SwitchedOff:
        data = {"version": 1, "tasks": [], "replanned": False, "why": "switched off before the next write"}
        step = None
    except ghmod.GitHubError as exc:
        print(f"replan: {exc}", file=sys.stderr)
        return EXIT_ERROR
    data["issues"] = json.dumps([int(a.issue)]) if data.get("replanned") else ""
    if step is not None:
        data["rows"], data["notes"] = step.rows, step.notes
    controller._write_out(a, data, ("issues", "reason", "why"), step.env if step is not None else None)  # noqa: SLF001
    return EXIT_OK
