"""Outcomes (plan 3.11: the learning loop and rollback).

    self-improve outcome --pr N     pull_request closed, labeled (si-reject:*), pull_request_review submitted
    self-improve rollback --pr N    pull_request labeled si-rollback
    self-improve lessons --month M  monthly

outcome: an agent pull request (head branch harness-si/ or copilot/, body's first line names.MARK_PR,
on a task issue the harness opened) that was merged, closed unmerged, or got "changes requested" from
a person. The harness records it once on the task issue, writes the audit row, and on a rejection
asks once on the pull request for one reason label (si-reject:wrong-fix, not-needed, too-big, unsafe,
style, other). A reason label counts only when a person applied it (not a bot, not an agent identity);
when several are on, the last one applied counts.

rollback: si-rollback on a merged agent pull request, applied by someone in go_ahead_by (a repo admin
when the list is empty) with write or admin permission now, not a bot and not an agent. The harness
asks GitHub for its own revert pull request (GraphQL revertPullRequest; not a draft, so the full gate
runs and people review it), records it with the reason label if there is one, and closes the task
issue as not planned: the same signal stays in cooldown (dedupe.in_cooldown, limits.reopen_cooldown_days).
A label that does not count is removed with a note and a misuse row. One revert per pull request.

lessons: one issue per month (first line names.MARK_LESSONS, second line the month), kept current:
agent pull requests closed that month per category (merged, rejected, acceptance, rolled back, changes
requested), the reasons given, and fixed proposals for instruction changes, for a person to make. No
AI call; nothing is changed by the harness.

Records are harness-written comments on the task issue, first line
`<!-- harness-si:outcome kind=<merged|rejected|reason|changes|rollback> pr=<n> ... -->`; only comments by
a harness identity (ghfacts.writer_logins) count, so every step is idempotent.

Audit rows (stage outcome; collect.si_row): outcome merged; outcome rejected with reason
closed_unmerged, changes_requested, reject:<reason> or rollback; stage misuse, outcome refused,
reason rollback_not_allowed. Rows go to --rows or $HARNESS_SI_ROWS (JSON lines), like the controller's.
"""
from __future__ import annotations

import json
import re
import sys
from datetime import datetime
from pathlib import Path

from . import ghfacts, goahead, names, sanitize
from . import gh as ghmod
from .model import Stage

EXIT_OK, EXIT_NO, EXIT_ERROR = 0, 1, 2
ROWS_ENV = "HARNESS_SI_ROWS"
MARK_PREFIX = "<!-- harness-si:outcome "
KINDS = ("merged", "rejected", "reason", "changes", "rollback", "ask")
_MARK = re.compile(r"^<!-- harness-si:outcome kind=([a-z]+)((?: [a-z_]+=[A-Za-z0-9._:/@+\-\[\]]*)*) -->$")
_FIELD = re.compile(r" ([a-z_]+)=([A-Za-z0-9._:/@+\-\[\]]*)")
_VALUE = re.compile(r"[^A-Za-z0-9._:/@+\-\[\]]+")
_MONTH = re.compile(r"^(\d{4})-(0[1-9]|1[0-2])$")
MONTH_MARK = "<!-- harness-si:lessons-month {month} -->"
REVERT_MARK = "<!-- harness-si:revert pr={pr} issue={issue} -->"    # first line of the revert pull request body
WRITE_PERMISSIONS = goahead.WRITE_PERMISSIONS

REASON_WORDS = {
    "wrong-fix": "the change did not fix the cause",
    "not-needed": "the change was not needed",
    "too-big": "the change was larger than the task",
    "unsafe": "the change was unsafe",
    "style": "the change did not follow the repo's style",
    "other": "another reason",
}
# One fixed proposal per reason: what a person could change in the agents' instructions (outside the
# generated block in AGENTS.md, or the harness's prompts and template). Generic on purpose.
PROPOSALS = {
    "wrong-fix": "Ask for the cause first: the plan names the root cause and the test that proves the fix "
                 "before any code changes.",
    "not-needed": "Look at the signals behind these tasks: an accepted gap, a snooze or a narrower detector "
                  "setting may fit better than a change.",
    "too-big": "Ask for the smallest change that makes the failing check pass, with no clean-ups or "
               "refactoring in the same pull request.",
    "unsafe": "List what an agent must never do in this repo (outside the generated block), and consider "
              "start: never for the categories involved until it is understood.",
    "style": "Write the repo's style rules (naming, layout, test patterns) into AGENTS.md outside the "
             "generated block, so the agents read them.",
    "other": "Read the closed pull requests and their comments; write what they have in common into the "
             "instructions.",
    "none": "Label rejected agent pull requests with one si-reject:<reason> label, so next month's lessons "
            "can say why.",
    "rollback": "A merged change was rolled back: add a test that would have caught it, and say in the "
                "instructions what the change missed.",
    "changes": "Reviewers asked for changes: add the points they raise most often to the instructions.",
}


def add_args(command: str, parser) -> None:
    parser.add_argument("--rows", default="", help="append the audit rows here (JSON lines; default $HARNESS_SI_ROWS)")
    if command == "lessons":
        parser.add_argument("--dry-run", action="store_true", help="print the issue text; write nothing to GitHub")
        parser.add_argument("--out", default="", help="also write the issue text here")


# ---------------------------------------------------------------- records


def marker(kind: str, **fields) -> str:
    if kind not in KINDS:
        raise ValueError(f"unknown outcome record kind {kind!r}")
    parts = "".join(f" {k}={_VALUE.sub('-', str(v))[:120]}" for k, v in fields.items() if v not in (None, ""))
    return f"{MARK_PREFIX}kind={kind}{parts} -->"


def parse_marker(body: str) -> tuple[str, dict] | None:
    m = _MARK.match((body or "").split("\n", 1)[0].strip())
    if not m or m.group(1) not in KINDS:
        return None
    return m.group(1), dict(_FIELD.findall(m.group(2)))


def records(gh, repo: str, number: int, writers) -> list[tuple[str, dict]]:
    """The harness's outcome records on an issue or pull request (comments by anyone else are ignored)."""
    found = [(c, p) for c in gh.paginate(f"/repos/{repo}/issues/{int(number)}/comments")
             if str((c.get("user") or {}).get("login", "")) in writers and (p := parse_marker(c.get("body", "")))]
    from .ghfacts import edit_times
    edited, unknown = edit_times(gh, [c for c, _ in found])
    # Edited after the harness wrote it, or not known (R2): not the harness's record any more.
    return [p for c, p in found if int(c.get("id") or 0) not in edited and int(c.get("id") or 0) not in unknown]


def _has(recs, kind: str, **match) -> bool:
    return any(k == kind and all(f.get(x) == str(v) for x, v in match.items()) for k, f in recs)


def _comment(gh, repo: str, number: int, kind: str, text: str, **fields) -> None:
    gh.request("POST", f"/repos/{repo}/issues/{int(number)}/comments", {"body": marker(kind, **fields) + "\n" + text})


# ---------------------------------------------------------------- one run


class _Run:
    """The controller's Step (guarded writer, rows) plus the agent pull request and its task issue."""

    def __init__(self, a):
        from .controller import Step
        self.a = a
        self.step = Step.from_env()
        self.repo, self.reader, self.gh = self.step.repo, self.step.reader, self.step.gh
        self.writers = self.step.writers
        self.pr: dict = {}
        self.issue_number = 0
        self.task = None

    def load_pr(self, number: int) -> bool:
        """True when it is an agent pull request on a harness task issue."""
        self.pr = self.reader.request("GET", f"/repos/{self.repo}/pulls/{int(number)}")
        n = ghfacts.pr_issue_number(self.pr, self.repo, self.writers)
        if n is None:
            return False
        issue = self.reader.request("GET", f"/repos/{self.repo}/issues/{n}")
        if not ghfacts.is_task_issue(issue, self.writers) or not ghfacts.agent_owns_issue(self.pr, issue):
            return False
        self.issue_number = n
        self.task = ghfacts.task(self.reader, self.repo, n, self.step.settings)
        self.task.pr_number = int(number)
        return True

    def row(self, stage: str, outcome: str, reason: str = "", **kw) -> None:
        self.step.row(stage, outcome, reason, task=self.task, pr_number=int(self.pr.get("number", 0)) or None, **kw)

    def flush(self) -> None:
        path = getattr(self.a, "rows", "") or self.step.env.get(ROWS_ENV, "")
        if path and self.step.rows:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8") as fh:
                for r in self.step.rows:
                    fh.write(json.dumps(r, sort_keys=True) + "\n")


def _guarded(fn):
    """Exit codes as in cli.py: switched off mid-run 0 with the message, GitHub failing 2."""
    from .config import SwitchedOff

    def run(a) -> int:
        try:
            return fn(a)
        except SwitchedOff as exc:
            print(f"self-improvement is off: {getattr(exc, 'reason', exc)} (stopped before the next write)")
            return EXIT_OK
        except ghmod.GitHubError as exc:
            print(f"could not run: GitHub answered {exc.status}: {exc}", file=sys.stderr)
            return EXIT_ERROR
        except NotImplementedError:
            raise
        except Exception as exc:  # noqa: BLE001 - a crash is "could not run" (2), never the "no" answer (1)
            print(f"could not run: {type(exc).__name__}: {exc}", file=sys.stderr)
            return EXIT_ERROR
    run.__name__ = fn.__name__
    run.__doc__ = fn.__doc__
    return run


def _person_ok(gh, repo: str, actor: dict) -> bool:
    """A person: not a bot, not an agent identity (unreadable agent list: not trusted)."""
    login = str((actor or {}).get("login", ""))
    if not login or ghfacts.is_bot(actor):
        return False
    try:
        return login.lower() not in goahead.agent_logins(gh, repo)
    except ghmod.GitHubError:
        return False


def reason_label(gh, repo: str, pr_number: int) -> tuple[str, str]:
    """(reason, login): the si-reject:<reason> label on the pull request now that a person applied last;
    ("", "") when there is none."""
    events = ghfacts.label_events(gh, repo, pr_number)
    best, when = ("", ""), ""
    for reason in names.REJECT_REASONS:
        ev = ghfacts.last_labeled(events, names.reject_label(reason))
        if ev and _person_ok(gh, repo, ev.get("actor") or {}):
            at = str(ev.get("created_at", ""))
            if at >= when:
                best, when = (reason, str((ev.get("actor") or {}).get("login", ""))), at
    return best


def _person_reviews(gh, repo: str, pr_number: int, writers) -> list[dict]:
    out = []
    for rv in gh.paginate(f"/repos/{repo}/pulls/{int(pr_number)}/reviews"):
        user = rv.get("user") or {}
        if str(rv.get("state", "")).upper() != "CHANGES_REQUESTED" or str(user.get("login", "")) in writers:
            continue
        if _person_ok(gh, repo, user):
            out.append(rv)
    return out


ASK = ("Why was this agent pull request {what}? Please add one label so the monthly lessons can say why: "
       + ", ".join(f"`{names.reject_label(r)}`" for r in names.REJECT_REASONS)
       + ". To stop this suggestion for a while, close its task issue #{issue} as not planned.")


def _ask_once(run: _Run, what: str) -> bool:
    n = int(run.pr["number"])
    if _has(records(run.reader, run.repo, n, run.writers), "ask"):
        return False
    _comment(run.gh, run.repo, n, "ask", ASK.format(what=what, issue=run.issue_number), pr=n)
    return True


# ---------------------------------------------------------------- outcome


STATE_LABELS = (names.LABEL_NEEDS_HUMAN, names.LABEL_WAITING, names.LABEL_WORKING)


def clear_state_labels(run, issue: int) -> list:
    """The task is done (its pull request merged): no state label stays on the issue, e.g. a
    harness-needs-human left from an earlier stop (L47 follow-up). Idempotent; a label gone meanwhile is fine."""
    from .gh import GitHubError
    now = ghfacts.labels_of(run.reader.request("GET", f"/repos/{run.repo}/issues/{int(issue)}") or {})
    out = []
    for label in STATE_LABELS:
        if label not in now:
            continue
        try:
            run.gh.request("DELETE", f"/repos/{run.repo}/issues/{int(issue)}/labels/{label}")
            out.append(f"unlabel:{label}")
        except GitHubError as exc:
            if exc.status != 404:
                raise
    return out


def _end_attempt(run, issue: int, pr: int) -> bool:
    """A task pull request closed without merging ends the attempt: while the records say work is going on
    (working, or done and waiting for a review), write a pr_closed stop (handoff), so a person's go-ahead or
    /replan starts it again the usual way instead of the task holding its slot with no way forward. True
    when it stopped the task."""
    from . import controller
    from .model import StopReason
    f = run.step.facts(int(issue))
    if not f.is_task or f.issue.get("state") != "open" or ghfacts.stop_record(f.records) is not None \
            or f.task.stop_reason or not ghfacts.working_now(f.records):
        return False
    if f.pr is not None and int(f.pr.get("number") or 0) != int(pr) and f.pr.get("state") == "open":
        return False                     # another pull request of the task carries the work on
    controller.handoff(run.step, f, StopReason.PR_CLOSED.value, f"pull request #{int(pr)}")
    return True


@_guarded
def cmd_outcome(a) -> int:
    run = _Run(a)
    if not run.load_pr(a.pr):
        print(f"outcome=none\npull request #{a.pr} is not an agent pull request on a harness task issue: nothing to record")
        return EXIT_OK
    n, issue = int(run.pr["number"]), run.issue_number
    recs = records(run.reader, run.repo, issue, run.writers)
    done = []
    merged = bool(run.pr.get("merged"))
    closed = str(run.pr.get("state", "")) == "closed"
    if merged:
        if not _has(recs, "merged", pr=n):
            _comment(run.gh, run.repo, issue, "merged", f"Agent pull request #{n} was merged.", pr=n)
            run.row(Stage.OUTCOME.value, "merged")
            done.append("merged")
        result = "merged"
        done += clear_state_labels(run, issue)
    elif closed:
        if not _has(recs, "rejected", pr=n):
            _comment(run.gh, run.repo, issue, "rejected", f"Agent pull request #{n} was closed without merging.", pr=n)
            run.row(Stage.OUTCOME.value, "rejected", "closed_unmerged")
            done.append("rejected")
        if _end_attempt(run, issue, n):
            done.append("stopped")
        result = "rejected"
    else:
        result = "open"
    if not merged:
        for rv in _person_reviews(run.reader, run.repo, n, run.writers):
            rid = int(rv.get("id") or 0)
            if not _has(recs, "changes", pr=n, review=rid):
                who = str((rv.get("user") or {}).get("login", ""))
                _comment(run.gh, run.repo, issue, "changes", f"`{who}` asked for changes on agent pull request #{n}.",
                         pr=n, review=rid, by=who)
                run.row(Stage.OUTCOME.value, "rejected", "changes_requested")
                done.append("changes")
                if result == "open":
                    result = "changes_requested"
    reason, by = ("", "") if merged else reason_label(run.reader, run.repo, n)
    if reason and not _has(recs, "reason", pr=n, reason=reason):
        _comment(run.gh, run.repo, issue, "reason",
                 f"Reason for agent pull request #{n}: {REASON_WORDS[reason]} (`{names.reject_label(reason)}`, by `{by}`).",
                 pr=n, reason=reason, by=by)
        run.row(Stage.OUTCOME.value, "rejected", f"reject:{reason}")
        done.append(f"reason:{reason}")
    if not merged and not reason and (closed or "changes" in done or _has(recs, "changes", pr=n)):
        if _ask_once(run, "closed without merging" if closed else "sent back with changes requested"):
            done.append("asked")
    run.flush()
    print(f"outcome={result}\nreason={reason}\nrecorded={','.join(done)}")
    return EXIT_OK


# ---------------------------------------------------------------- rollback


def rollback_allowed(gh, repo: str, pr_number: int, settings) -> tuple[bool, str, str]:
    """(allowed, login, why not) for the si-rollback label on the pull request now. Fails closed."""
    try:
        ev = ghfacts.last_labeled(ghfacts.label_events(gh, repo, pr_number), names.LABEL_ROLLBACK)
        if ev is None:
            return False, "", f"the label {names.LABEL_ROLLBACK} is not on the pull request"
        actor = ev.get("actor") or {}
        login = str(actor.get("login", ""))
        if not login:
            return False, "", "the timeline does not say who applied the label"
        if ghfacts.is_bot(actor):
            return False, login, f"{login} is a bot; only a person can ask for a rollback"
        if login.lower() in goahead.agent_logins(gh, repo):
            return False, login, f"{login} is an agent identity; only a person can ask for a rollback"
        perm = ghmod.permission(gh, repo, login)
        if settings.go_ahead_by:
            if login.lower() not in {x.lower() for x in settings.go_ahead_by}:
                return False, login, f"{login} is not listed in go_ahead_by"
        elif perm != "admin":
            return False, login, f"{login} is not a repo admin (go_ahead_by is empty, so admins ask for a rollback)"
        if perm not in WRITE_PERMISSIONS:
            return False, login, f"{login} has {perm} permission now; a rollback needs write or admin"
        return True, login, ""
    except ghmod.GitHubError as exc:
        return False, "", f"could not read who applied the label ({exc.status}); it does not count"


PR_ID_QUERY = ("query($owner: String!, $name: String!, $number: Int!) { repository(owner: $owner, name: $name) { "
               "pullRequest(number: $number) { id } } }")
REVERT_MUTATION = ("mutation($id: ID!, $title: String!, $body: String!) { revertPullRequest(input: "
                   "{pullRequestId: $id, title: $title, body: $body, draft: false}) { revertPullRequest { number url } } }")


def _remove_label(run: _Run, n: int, why: str) -> None:
    try:
        run.gh.request("DELETE", f"/repos/{run.repo}/issues/{n}/labels/{names.LABEL_ROLLBACK}")
    except ghmod.GitHubError as exc:
        if exc.status != 404:
            raise
    run.gh.request("POST", f"/repos/{run.repo}/issues/{n}/comments",
                   {"body": f"The label `{names.LABEL_ROLLBACK}` was removed: {why}."})


def _block_signal(run: _Run, n: int, revert: int) -> None:
    """Close the task issue as not planned now, so dedupe.in_cooldown holds the signal back."""
    issue = run.reader.request("GET", f"/repos/{run.repo}/issues/{run.issue_number}")
    path = f"/repos/{run.repo}/issues/{run.issue_number}"
    if issue.get("state") == "closed" and issue.get("state_reason") == "not_planned":
        return
    if issue.get("state") == "closed":
        run.gh.request("PATCH", path, {"state": "open"})
    run.gh.request("PATCH", path, {"state": "closed", "state_reason": "not_planned"})
    days = int(run.step.settings.limits.get("reopen_cooldown_days", 0) or 0)
    run.gh.request("POST", f"/repos/{run.repo}/issues/{run.issue_number}/comments",
                   {"body": f"Closed as not planned: agent pull request #{n} was rolled back (#{revert}). The harness "
                            f"will not open a task for this signal again for {days} days."})


@_guarded
def cmd_rollback(a) -> int:
    run = _Run(a)
    if not run.load_pr(a.pr):
        print(f"rollback=none\npull request #{a.pr} is not an agent pull request on a harness task issue: nothing to do")
        return EXIT_OK
    n, issue = int(run.pr["number"]), run.issue_number
    ok, login, why = rollback_allowed(run.reader, run.repo, n, run.step.settings)
    if not ok and not login and "not on the pull request" in why:
        print(f"rollback=none\n{why}")
        return EXIT_OK
    if not ok:
        _remove_label(run, n, f"it does not count. {why}")
        run.row(Stage.MISUSE.value, "refused", "rollback_not_allowed", actor=login or run.step.env.get("GITHUB_ACTOR", ""))
        run.flush()
        print(f"rollback=refused\nreason={why}")
        return EXIT_NO
    recs = records(run.reader, run.repo, issue, run.writers)
    done = [f for k, f in recs if k == "rollback" and f.get("pr") == str(n)]
    if done:
        print(f"rollback=done\nrevert={done[0].get('revert', '')}\nalready rolled back")
        return EXIT_OK
    if not run.pr.get("merged"):
        _remove_label(run, n, "only a merged pull request can be rolled back; close this one instead")
        print("rollback=refused\nreason=not merged")
        return EXIT_NO
    reason, _by = reason_label(run.reader, run.repo, n)
    owner, name = run.repo.split("/", 1)
    node = ((run.reader.graphql(PR_ID_QUERY, {"owner": owner, "name": name, "number": n}).get("repository") or {})
            .get("pullRequest") or {}).get("id")
    if not node:
        raise ghmod.GitHubError(0, f"pull request #{n} has no node id", "/graphql")
    words = REASON_WORDS[reason] if reason else "not given yet (add one si-reject:<reason> label)"
    body = (REVERT_MARK.format(pr=n, issue=issue) + "\n"
            f"Reverts #{n}, the agent pull request for task #{issue}. Rollback asked for by `{login}` with the label "
            f"`{names.LABEL_ROLLBACK}`. Reason: {words}.\n\nThe full gate runs on this pull request; a person reviews "
            "and merges it.")
    try:
        data = run.gh.graphql(REVERT_MUTATION, {"id": node, "title": f"Revert #{n}: " + sanitize.text(run.pr.get("title", ""), 150),
                                                "body": body})
    except ghmod.GitHubError as exc:
        if exc.status != 200:
            raise
        run.gh.request("POST", f"/repos/{run.repo}/issues/{n}/comments",
                       {"body": f"GitHub could not create the revert pull request ({str(exc)[:200]}). Revert it by hand "
                                "(the Revert button on this pull request, or git revert)."})
        run.row(Stage.OUTCOME.value, "error", "rollback")
        run.flush()
        print(f"rollback=error\nreason={exc}")
        return EXIT_ERROR
    rev = ((data.get("revertPullRequest") or {}).get("revertPullRequest") or {})
    revert = int(rev.get("number") or 0)
    _comment(run.gh, run.repo, issue, "rollback",
             f"Agent pull request #{n} is being rolled back by #{revert}, asked for by `{login}`. Reason: {words}.",
             pr=n, revert=revert, by=login, reason=reason)
    run.gh.request("POST", f"/repos/{run.repo}/issues/{n}/comments",
                   {"body": f"Rollback: GitHub's revert pull request is #{revert}."})
    _block_signal(run, n, revert)
    run.row(Stage.OUTCOME.value, "rejected", "rollback")
    if not reason:
        _ask_once(run, "rolled back")
    run.flush()
    print(f"rollback=opened\nrevert={revert}\nreason={reason}")
    return EXIT_OK


# ---------------------------------------------------------------- lessons


def _month(value: str) -> str:
    if not _MONTH.match(str(value or "")):
        raise ValueError(f"--month must be YYYY-MM, not {value!r}")
    return str(value)


def gather(gh, repo: str, month: str, writers) -> dict:
    """The month's agent pull requests (closed in that month, UTC) and what people said about them."""
    stats: dict[str, dict] = {}
    reasons: dict[str, int] = {}
    prs = []
    for pr in gh.paginate(f"/repos/{repo}/pulls", {"state": "closed", "sort": "updated", "direction": "desc"}):
        closed = str(pr.get("closed_at") or "")
        if not closed.startswith(month):
            continue
        issue_n = ghfacts.pr_issue_number(pr, repo, writers)
        if issue_n is None:
            continue
        issue = gh.request("GET", f"/repos/{repo}/issues/{issue_n}")
        if not ghfacts.is_task_issue(issue, writers):
            continue
        n = int(pr["number"])
        labels = ghfacts.labels_of(issue)
        cats = [lb[len(names.CATEGORY_LABEL_PREFIX):] for lb in labels if lb.startswith(names.CATEGORY_LABEL_PREFIX)
                and lb[len(names.CATEGORY_LABEL_PREFIX):] in names.CATEGORIES]
        cat = cats[0] if len(cats) == 1 else "unknown"
        s = stats.setdefault(cat, {"closed": 0, "merged": 0, "rejected": 0, "rolled_back": 0, "changes": 0})
        s["closed"] += 1
        merged = bool(pr.get("merged_at") or pr.get("merged"))
        rolled = merged and _has(records(gh, repo, issue_n, writers), "rollback", pr=n)
        changes = len(_person_reviews(gh, repo, n, writers))
        s["changes"] += 1 if changes else 0
        reason = ""
        if merged and not rolled:
            s["merged"] += 1
        else:
            s["merged" if merged else "rejected"] += 1
            if rolled:
                s["rolled_back"] += 1
            reason = reason_label(gh, repo, n)[0] or "none"
            reasons[reason] = reasons.get(reason, 0) + 1
        prs.append({"pr": n, "issue": issue_n, "category": cat, "merged": merged, "rolled_back": rolled,
                    "changes_requested": bool(changes), "reason": reason})
    return {"month": month, "categories": stats, "reasons": reasons, "prs": sorted(prs, key=lambda p: p["pr"])}


def render_lessons(data: dict) -> tuple[str, str]:
    month = data["month"]
    title = f"Self-improvement lessons {month}"
    lines = [names.MARK_LESSONS, MONTH_MARK.format(month=month), "",
             f"Agent pull requests closed in {month} (UTC), what happened to them, and what a person could change in "
             "the agents' instructions. The harness changes nothing itself; this issue is kept current while the month "
             "is reported again.", ""]
    cats = data["categories"]
    total = sum(s["closed"] for s in cats.values())
    lines += ["## Counts", "", "| Category | Closed | Merged | Rejected | Acceptance | Rolled back | Changes requested |",
              "|---|---|---|---|---|---|---|"]
    for cat in sorted(cats):
        s = cats[cat]
        kept = s["merged"] - s["rolled_back"]
        acc = f"{round(100 * kept / s['closed'])}%" if s["closed"] else "-"
        lines.append(f"| {cat} | {s['closed']} | {s['merged']} | {s['rejected']} | {acc} | {s['rolled_back']} | {s['changes']} |")
    if not cats:
        lines.append("| (none) | 0 | 0 | 0 | - | 0 | 0 |")
    lines += ["", "Acceptance: merged and not rolled back, out of all closed.", "", "## Reasons given", ""]
    reasons = data["reasons"]
    if reasons:
        for r, c in sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0])):
            label = "no reason label" if r == "none" else f"`{names.reject_label(r)}`: {REASON_WORDS[r]}"
            lines.append(f"- {label}: {c}")
    else:
        lines.append("- none (no rejected or rolled back agent pull request)")
    lines += ["", "## Proposed instruction changes (for a person to make)", ""]
    props = [PROPOSALS[r] for r, _c in sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))]
    if any(s["rolled_back"] for s in cats.values()):
        props.append(PROPOSALS["rollback"])
    if any(s["changes"] for s in cats.values()):
        props.append(PROPOSALS["changes"])
    lines += [f"- {p}" for p in props] if props else ["- none this month"]
    lines += ["", "The generated block in AGENTS.md is rewritten by the harness: put your own instructions outside "
              "its markers.", "", "## Pull requests", ""]
    for p in data["prs"]:
        what = "merged" + (", rolled back" if p["rolled_back"] else "") if p["merged"] else "closed unmerged"
        extra = (", changes requested" if p["changes_requested"] else "") + (
            f", reason {p['reason']}" if p["reason"] and p["reason"] != "none" else "")
        lines.append(f"- #{p['pr']} (task #{p['issue']}, {p['category']}): {what}{extra}")
    if not data["prs"]:
        lines.append("- none")
    return title, "\n".join(lines) + "\n"


def find_lessons(gh, repo: str, month: str, writers) -> dict | None:
    want = MONTH_MARK.format(month=month)
    for issue in gh.paginate(f"/repos/{repo}/issues", {"state": "all"}):
        if "pull_request" in issue or str((issue.get("user") or {}).get("login", "")) not in writers:
            continue
        body = (issue.get("body") or "").split("\n")
        if len(body) >= 2 and body[0].strip() == names.MARK_LESSONS and body[1].strip() == want:
            return issue
    return None


@_guarded
def cmd_lessons(a) -> int:
    try:
        month = _month(a.month)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_ERROR
    run = _Run(a)
    data = gather(run.reader, run.repo, month, run.writers)
    title, body = render_lessons(data)
    if getattr(a, "out", ""):
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(body, encoding="utf-8")
    if getattr(a, "dry_run", False):
        sys.stdout.write(f"{title}\n\n{body}")
        return EXIT_OK
    existing = find_lessons(run.reader, run.repo, month, run.writers)
    if existing is None:
        if not data["prs"]:
            print(f"lessons=none\nno agent pull request was closed in {month}: no issue opened")
            return EXIT_OK
        made = run.gh.request("POST", f"/repos/{run.repo}/issues", {"title": title, "body": body})
        print(f"lessons=opened\nissue={made.get('number')}")
        return EXIT_OK
    if (existing.get("body") or "") == body and existing.get("title") == title:
        print(f"lessons=current\nissue={existing.get('number')}")
        return EXIT_OK
    run.gh.request("PATCH", f"/repos/{run.repo}/issues/{existing['number']}", {"title": title, "body": body})
    print(f"lessons=updated\nissue={existing.get('number')}")
    return EXIT_OK


def previous_month(now: datetime | None = None) -> str:
    """The previous calendar month (UTC) as YYYY-MM: what the monthly run passes as --month."""
    now = now or ghfacts.utcnow()
    y, m = (now.year, now.month - 1) if now.month > 1 else (now.year - 1, 12)
    return f"{y:04d}-{m:02d}"
