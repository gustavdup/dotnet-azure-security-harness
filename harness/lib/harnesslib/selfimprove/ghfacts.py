"""Task facts recomputed from what GitHub records (plan 3.1): the issue's labels and who applied
them (timeline), the harness's own record comments on the issue, the agent pull request, and the
workflow runs per head commit. Every step that needs a Task calls task() or facts(); the harness
keeps no state file of its own.

Records. Each step of the controller leaves one comment on the task issue whose first line is a
hidden marker, for example

    <!-- harness-si:c1 kind=attempt sha=1a2b3c attempt=2 result=red failure=4f2e... -->

followed by plain words for people. Only comments written by a harness identity count
(writer_logins: the workflow token's github-actions[bot], plus HARNESS_SI_WRITER_LOGINS for the
harness App's bot login). A person or an agent writing the same marker changes nothing. Kinds:

    start   by=policy|go-ahead:<login>, engine            the task started (plan 3.6)
    resume  by=raise:<login>                              a raise label resumed a stopped task
    wait    reason=<WaitReason>                           waiting for a person's go-ahead
    usage   usd, estimated, tokens_in, tokens_out, minutes, role, attempt, cum, cmin    what one call used
                                                          (cum, cmin: the running totals with it)
    attempt sha, attempt, result=green|red|infra, failure  one judged gate run
    confirm sha, result=red                               the confirmation run on the ready PR was red
    review  round, verdict=pass|changes, findings         one AI review
    ready   sha                                           the controller marked the PR ready
    done    sha                                           final gate green, reviewers asked
    stop    reason=<StopReason>                           the loop stopped; handed to a person
    plan    version, base, hash                           a plan was published (replan.py: the harness version
                                                          and base commit it was made for)
    replan  reason, by                                    a person's go-ahead or /replan made the plan again;
                                                          it clears the stop before it
    scope   key (paths in the text)                       the detector's scope for a task that already started

Edited records (R2). GitHub lets anyone with write access edit a comment, and its author stays the
bot, so an edited record comment (GraphQL lastEditedAt set; updated_at is only the hint to ask, as
hiding a comment moves it too: edit_times) is not trusted (trusted()): it never lowers a limit or lifts
a stop. An edited start, resume, replan, ready, plan or dependabot record
counts as absent for what it would reset or unlock (an edited start stays only when it is the task's one
start, so the task still counts as started and keeps its count); an edited stop stays a stop
(reason record_edited); an edited usage, attempt, review, confirm, done, wait or scope record keeps
its place (its original figures cannot be read back from GitHub). Until a stop with reason
record_edited is recorded after the edit, the task counts as stopped with that reason (facts()); the
controller writes that stop naming the comments, and a person takes the task over (no label lifts it).
A deleted record is found from the label timeline, or from a resume, attempt, review, ready, confirm or
done record with no start before it (missing(): record_missing, the same), and usage records carry
running totals (cum=, cmin=) so deleting older ones lowers no spend.

State from records, not labels (FR12-4). A stop in effect (stop_record) makes the task needs-human whatever
its labels say; work is going on when the newest start, resume, stop or re-plan record is a start or resume
(working_now). Every step that moves a task on asks advance_refusal first. A label can hold a task back
(harness-needs-human put on by a person); taking one off or putting harness-working on never moves it on.

Counted facts come from GitHub itself where it has them: attempts are distinct head commits of the
pull request with a finished gate run, minutes are run durations, wall time starts at the start
record. Spend comes from the usage records (the provider's figures).
"""
from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from . import names
from .model import Category, RISK, Risk, Task, TaskState, Usage

DEFAULT_WRITERS = ("github-actions[bot]",)
WRITERS_ENV = names.VAR_WRITER_LOGINS            # extra harness bot logins (the harness App), comma separated
GATE_WORKFLOW_FILES = ("pr-gate.yml", "gate.yml")   # the caller's gate (templates/caller/pr-gate.yml); gate.yml in the harness repo
# 4.0.0-beta.7: the gate caller's `beta` job ("Beta checks", calling beta.yml's "Beta checks (beta)"), as the
# Actions API names it. It only warns and feeds no verdict, so self-improvement never reads its conclusion: a red
# or timed-out beta job never makes a gate run look failed (the judge, the Dependabot route).
BETA_JOB = "Beta checks / Beta checks (beta)"
RED_JOB_CONCLUSIONS = ("failure", "timed_out", "cancelled")
OK_JOB_CONCLUSIONS = ("success", "skipped", "neutral")
MARK_PREFIX = "<!-- harness-si:c1 "
KINDS = ("start", "resume", "wait", "usage", "attempt", "confirm", "review", "ready", "done", "stop", "dependabot",
         "plan", "replan", "scope")
_MARK = re.compile(r"^<!-- harness-si:c1 kind=([a-z]+)((?: [a-z_]+=[A-Za-z0-9._:/@+\-\[\]]*)*) -->$")
_FIELD = re.compile(r" ([a-z_]+)=([A-Za-z0-9._:/@+\-\[\]]*)")
_VALUE = re.compile(r"[^A-Za-z0-9._:/@+\-\[\]]+")
_PR_MARK = re.compile(r"^<!-- harness-si:pr issue=(\d+) -->$")
_CLOSES = re.compile(r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s+#(\d+)\b", re.I)
# The cloud agent's own logins (botpr.KNOWN_AGENT_LOGINS); more in the variable HARNESS_AGENT_LOGINS.
KNOWN_AGENT_LOGINS = ("copilot", "copilot-swe-agent", "copilot-swe-agent[bot]")


def writer_logins(env: dict | None = None) -> frozenset:
    """The logins whose records and issues count as the harness's own. Bots only: a person's login
    in HARNESS_SI_WRITER_LOGINS is ignored (a person never writes harness records)."""
    env = os.environ if env is None else env
    extra = [x.strip() for x in str(env.get(WRITERS_ENV, "")).split(",") if x.strip().endswith("[bot]")]
    return frozenset(DEFAULT_WRITERS) | frozenset(extra)


def is_bot(user: dict | None) -> bool:
    user = user or {}
    return str(user.get("type", "")) == "Bot" or str(user.get("login", "")).endswith("[bot]")


def parse_time(value) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return datetime.strptime(str(value)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)


def iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------- records


@dataclass
class Record:
    kind: str
    fields: dict
    at: datetime
    comment_id: int = 0
    edited: bool = False        # the comment was edited after it was written (updated_at differs)
    updated: datetime | None = None   # the comment's updated_at
    acked: bool = False         # edited, and a record_edited stop was recorded after the edit (trusted())
    was: str = ""               # an edited record turned to kind "edited": the kind its text names now
    unverified: bool = False    # updated_at moved but GitHub could not say whether it was edited (edit_times)


def marker(kind: str, **fields) -> str:
    if kind not in KINDS:
        raise ValueError(f"unknown record kind {kind!r}")
    parts = "".join(f" {k}={_VALUE.sub('-', str(v))[:120]}" for k, v in fields.items() if v is not None)
    return f"{MARK_PREFIX}kind={kind}{parts} -->"


def parse_marker(body: str) -> tuple[str, dict] | None:
    first = (body or "").split("\n", 1)[0].strip()
    m = _MARK.match(first)
    if not m or m.group(1) not in KINDS:
        return None
    return m.group(1), dict(_FIELD.findall(m.group(2)))


RECORD_EDITED = "record_edited"     # model.StopReason.RECORD_EDITED
RECORD_MISSING = "record_missing"   # model.StopReason.RECORD_MISSING
RECORD_UNVERIFIED = "record_unverified"   # model.StopReason.RECORD_UNVERIFIED (never written as a stop)
_EDITED_Q = "query($ids: [ID!]!) { nodes(ids: $ids) { ... on IssueComment { databaseId lastEditedAt } } }"
MISSING_SLACK = timedelta(minutes=2)    # a stop record written just before its label (the runner's own stop)
EDITED_KIND = "edited"              # an edited record that counts as absent (never written, never in KINDS)
# Kinds an edited record keeps: its presence only adds to a count or holds work back. Every other kind
# (start when it is not the one start, resume, replan, ready, plan, dependabot) would reset a count or
# unlock a step, so an edited one counts as absent.
EDITED_KEEP = ("usage", "attempt", "review", "confirm", "done", "wait", "scope", "stop")


def edit_times(gh, comments: list[dict]) -> tuple[dict, set]:
    """({comment id: when its text was last edited}, {comment ids GitHub could not answer for}).
    updated_at is only a hint: GitHub also moves it when a comment is hidden (minimized, Triage access,
    no text change). Only the comments whose updated_at differs from created_at are asked about, in one
    GraphQL call for lastEditedAt (null: never edited). No answer for a comment (GraphQL refused, the
    comment has no node id) puts it in the second set: the caller fails closed, and the next read asks
    again."""
    hinted = [c for c in comments if c.get("updated_at") and str(c.get("updated_at")) != str(c.get("created_at") or "")]
    edited: dict = {}
    unknown = {int(c.get("id") or 0) for c in hinted if not c.get("node_id")}
    ask = [c for c in hinted if c.get("node_id")]
    for i in range(0, len(ask), 100):
        part = ask[i:i + 100]
        try:
            data = gh.request("POST", "/graphql", {"query": _EDITED_Q, "variables": {"ids": [c["node_id"] for c in part]}})
            if not isinstance(data, dict) or data.get("errors"):
                raise ValueError("GraphQL error")
            nodes = {int(n["databaseId"]): n for n in (data.get("data") or {}).get("nodes") or [] if n and n.get("databaseId")}
        except Exception:  # noqa: BLE001 - unknown: fail closed, asked again on the next read
            nodes = {}
        for c in part:
            cid = int(c.get("id") or 0)
            if cid not in nodes:
                unknown.add(cid)
            elif nodes[cid].get("lastEditedAt"):
                edited[cid] = parse_time(nodes[cid]["lastEditedAt"])
    return edited, unknown


def records(gh, repo: str, issue_number: int, writers=None) -> list[Record]:
    """The harness's own records on the issue, oldest first, as trusted() reads them. Comments by
    anyone else are ignored."""
    writers = writer_logins() if writers is None else writers
    found = []
    for c in gh.paginate(f"/repos/{repo}/issues/{issue_number}/comments"):
        if str((c.get("user") or {}).get("login", "")) not in writers:
            continue
        parsed = parse_marker(c.get("body", ""))
        if parsed:
            found.append((c, parsed))
    edited, unknown = edit_times(gh, [c for c, _ in found])
    out = []
    for c, parsed in found:
        cid = int(c.get("id") or 0)
        at = parse_time(c.get("created_at")) or utcnow()
        out.append(Record(parsed[0], parsed[1], at, cid, cid in edited or cid in unknown,
                          edited.get(cid) or parse_time(c.get("updated_at")) or at, unverified=cid in unknown))
    return trusted(out)


def trusted(recs: list[Record]) -> list[Record]:
    """The records with every edited one made harmless (module docstring, "Edited records"): it never
    lowers a limit or lifts a stop. An edited record is acked when a stop with reason record_edited,
    itself not edited, was recorded at or after the edit."""
    acks = [r.at for r in recs if r.kind == "stop" and not r.edited and r.fields.get("reason") == RECORD_EDITED]
    ack = max(acks) if acks else None
    one_start = not any(r.kind == "start" and not r.edited for r in recs)
    out = []
    for r in recs:
        if r.edited:
            r.acked = ack is not None and (r.updated or r.at) <= ack
            if r.kind == "stop":
                r.fields = dict(r.fields, reason=RECORD_EDITED)     # still a stop; only a person lifts it
            elif r.kind == "start" and one_start:
                # The task's one start: it still started (a fresh start would zero the count), never by policy
                # alone (the global counters count it as an automatic start all the same).
                r.fields = dict(r.fields, by=EDITED_KIND)
                one_start = False
            elif r.kind not in EDITED_KEEP:
                r.was, r.kind = r.kind, EDITED_KIND
        out.append(r)
    return out


def unacked(recs: list[Record]) -> list[Record]:
    """The edited records no record_edited stop came after yet: the task stops for them."""
    return [r for r in recs if r.edited and not r.acked and not r.unverified]


def unverified(recs: list[Record]) -> list[Record]:
    """The records GitHub could not say were edited or not (edit_times): read as edited, retried later."""
    return [r for r in recs if r.unverified]


def missing(recs: list[Record], events: list[dict], writers) -> list[str]:
    """What the label timeline says the harness wrote but the records no longer show (a deleted record
    comment; nobody can edit or delete a timeline event), '' parts left out:
    - the harness put harness-needs-human on, and no harness login took it off since, but no stop record
      was written at that time or later;
    - the harness put harness-working on more often than there are start and resume records;
    - a record only a started task has comes with no start before it (orphan_work).
    A record_missing stop that names the gap acknowledges it (its gap= field); one written after the
    orphan record acknowledges that."""
    out = []
    def harness(e):
        return str((e.get("actor") or {}).get("login", "")) in writers
    nh = [e for e in events if (e.get("label") or {}).get("name") == names.LABEL_NEEDS_HUMAN and harness(e)]
    if nh and nh[-1].get("event") == "labeled":
        t = parse_time(nh[-1].get("created_at"))
        if t is not None and not any((r.kind == "stop" or r.was == "stop") and r.at >= t - MISSING_SLACK for r in recs):
            out.append(f"the harness labelled {names.LABEL_NEEDS_HUMAN} at {iso(t)} but no stop record is there for it")
    orphan = orphan_work(recs)
    if orphan is not None and not any(r.kind == "stop" and not r.edited and r.fields.get("reason") == RECORD_MISSING
                                      and r.at >= orphan.at for r in recs):
        out.append(f"a {orphan.kind} record at {iso(orphan.at)} has no start record before it")
    worked, begun, gap = start_gap(recs, events, writers)
    acked = max((int(r.fields.get("gap") or 0) for r in recs if r.kind == "stop" and not r.edited
                 and r.fields.get("reason") == RECORD_MISSING and str(r.fields.get("gap") or "0").isdigit()), default=-1)
    if gap > 0 and gap > acked:
        out.append(f"the harness labelled {names.LABEL_WORKING} {worked} times but {begun} start or resume "
                   f"records are there (gap {gap})")
    return out


# Records only a started task has: one of them with no start before it means the start was deleted (FR12-5).
# A stop, a usage, a wait, a plan, a re-plan or a scope record may come before any start (a no-plan stop,
# the text roles' usage), so they are not among them.
AFTER_START_KINDS = ("resume", "attempt", "review", "ready", "confirm", "done")


def orphan_work(recs: list[Record]) -> Record | None:
    """The first record only a started task has (AFTER_START_KINDS) with no start record before it (None when
    there is none). The label timeline cannot always show a deleted start: a stranded-run recovery writes a
    stop and a resume while harness-working stays on, so there is one more record than labeled events."""
    started = False
    for r in recs:
        if r.kind == "start" or r.was == "start":
            started = True
        elif not started and (r.kind in AFTER_START_KINDS or r.was in AFTER_START_KINDS):
            return r
    return None


def start_gap(recs: list[Record], events: list[dict], writers) -> tuple[int, int, int]:
    """(times the harness put harness-working on, start and resume records, the first minus the second)."""
    worked = sum(1 for e in events if e.get("event") == "labeled" and (e.get("label") or {}).get("name") == names.LABEL_WORKING
                 and str((e.get("actor") or {}).get("login", "")) in writers)
    begun = sum(1 for r in recs if r.kind in ("start", "resume") or r.was in ("start", "resume"))
    return worked, begun, worked - begun


def record(gh, repo: str, issue_number: int, kind: str, text: str = "", **fields) -> None:
    """Write one record comment (the caller's client is the guarded writer)."""
    body = marker(kind, **fields) + ("\n" + text if text else "")
    gh.request("POST", f"/repos/{repo}/issues/{issue_number}/comments", {"body": body})


# Records that start work on a task in a workflow run (the code and push jobs of the same run follow).
WORK_START_KINDS = ("start", "resume", "attempt", "review")


def run_id(env: dict | None = None) -> str | None:
    """This workflow run's id (GITHUB_RUN_ID) for the run= field of a work-start record, or None outside
    Actions. Run ids only grow, so a push job can tell that a newer run took the task over (FIX4-6)."""
    env = os.environ if env is None else env
    v = str(env.get("GITHUB_RUN_ID", "") or "").strip()
    return v if v.isdigit() else None


def newest_run(recs: list[Record]) -> int:
    """The highest run= of the work-start records (0: none carries one)."""
    runs = [int(r.fields["run"]) for r in recs if r.kind in WORK_START_KINDS and str(r.fields.get("run", "")).isdigit()]
    return max(runs, default=0)


def record_usage(gh, repo: str, issue_number: int, usage: Usage, role: str, attempt: int = 0) -> None:
    """What one AI call or coder run used, for the per-issue budget and the global spend limits.
    Other groups call this after a role or an engine run (A1 roles, A2 runner, A3 cloud agent)."""
    est = "estimated" if usage.estimated else "measured"
    # The running totals (cum=, cmin=): a deleted usage comment lowers nothing that a later record carries.
    before = usage_of(records(gh, repo, issue_number))
    record(gh, repo, issue_number, "usage",
           f"Usage: role {role}, attempt {attempt}: USD {usage.usd:.4f} ({est}), {usage.minutes:.0f} minutes.",
           usd=f"{usage.usd:.4f}", estimated=int(bool(usage.estimated)), tokens_in=int(usage.tokens_in),
           tokens_out=int(usage.tokens_out), minutes=f"{usage.minutes:.2f}", role=role, attempt=int(attempt),
           cum=f"{before.usd + usage.usd:.4f}", cmin=f"{before.minutes + usage.minutes:.2f}")


def _running(recs: list[Record], key: str, before: datetime | None) -> float:
    """The largest running total (cum= or cmin=) of an unedited usage, stop or resume record written before
    `before` (stop and resume records carry the totals too, R2)."""
    best = 0.0
    for r in recs:
        if r.kind not in ("usage", "stop", "resume") or r.edited or (before is not None and r.at >= before):
            continue
        try:
            v = float(r.fields.get(key, ""))
        except ValueError:
            continue
        if math.isfinite(v) and v > best:
            best = v
    return best


def usage_of(recs: list[Record], since: datetime | None = None, until: datetime | None = None) -> Usage:
    """What the usage records in the window add up to: the sum of their figures, or the rise of the running
    totals (cum=, cmin=) the unedited ones carry, whichever is larger. A deleted or edited usage comment so
    lowers nothing that a later unedited record carries."""
    total = _sum_usage(recs, since, until)
    lo_usd = _running(recs, "cum", since) if since else 0.0
    lo_min = _running(recs, "cmin", since) if since else 0.0
    total.usd = max(total.usd, _running(recs, "cum", until) - lo_usd)
    total.minutes = max(total.minutes, _running(recs, "cmin", until) - lo_min)
    return total


def _sum_usage(recs: list[Record], since: datetime | None = None, until: datetime | None = None) -> Usage:
    total = Usage(usd=0.0, estimated=False)
    for r in recs:
        if r.kind != "usage" or (since and r.at < since) or (until and r.at >= until):
            continue
        f = r.fields
        try:
            one = Usage(usd=float(f.get("usd", 0)), estimated=f.get("estimated", "1") != "0",
                        tokens_in=int(f.get("tokens_in", 0)), tokens_out=int(f.get("tokens_out", 0)),
                        minutes=float(f.get("minutes", 0)))
        except ValueError:
            continue
        # A record that is not a finite, non-negative figure would make every limit compare false (SI3-2).
        if not all(math.isfinite(x) and x >= 0 for x in (one.usd, one.minutes, one.tokens_in, one.tokens_out)):
            continue
        total = total + one
    return total


def last(recs: list[Record], *kinds: str) -> Record | None:
    for r in reversed(recs):
        if r.kind in kinds:
            return r
    return None


# ---------------------------------------------------------------- the issue, its labels and the pull request


def labels_of(item: dict) -> list[str]:
    return [lb["name"] if isinstance(lb, dict) else str(lb) for lb in item.get("labels") or []]


def label_events(gh, repo: str, issue_number: int) -> list[dict]:
    return [e for e in gh.paginate(f"/repos/{repo}/issues/{issue_number}/timeline")
            if e.get("event") in ("labeled", "unlabeled")]


def last_labeled(events: list[dict], label: str) -> dict | None:
    """The labeled event that put the label on now (None when it is not on)."""
    current = None
    for e in events:
        if (e.get("label") or {}).get("name") != label:
            continue
        current = e if e["event"] == "labeled" else None
    return current


def harness_category(events: list[dict], labels: list[str], writers) -> tuple[str, bool]:
    """(category, trusted). The category label counts when a harness identity applied it. A person
    can change the label, but never a task's risk class through it: an untrusted or ambiguous
    category is reported as not trusted and the controller treats the task as high risk."""
    present = [lb[len(names.CATEGORY_LABEL_PREFIX):] for lb in labels
               if lb.startswith(names.CATEGORY_LABEL_PREFIX) and lb[len(names.CATEGORY_LABEL_PREFIX):] in names.CATEGORIES]
    by_harness = [c for c in present
                  if (ev := last_labeled(events, names.category_label(c))) and (ev.get("actor") or {}).get("login") in writers]
    if len(by_harness) == 1 and len(present) == 1:
        return by_harness[0], True
    if present:
        # the strictest present category (high risk first), never trusted
        ranked = sorted(present, key=lambda c: (RISK[Category(c)] is Risk.LOW, c))
        return ranked[0], False
    return Category.HARNESS_FIX.value, False


def is_task_issue(issue: dict, writers) -> bool:
    return (names.LABEL_TASK in labels_of(issue) and "pull_request" not in issue
            and str((issue.get("user") or {}).get("login", "")) in writers
            and names.fingerprint_from_body(issue.get("body", "")) is not None)


def agent_logins(env: dict | None = None) -> frozenset:
    """The cloud agent's logins (lower case): the known Copilot logins and HARNESS_AGENT_LOGINS."""
    env = os.environ if env is None else env
    extra = re.split(r"[\s,]+", str(env.get(names.VAR_AGENT_LOGINS, "") or ""))
    return frozenset(x.lower() for x in (*KNOWN_AGENT_LOGINS, *extra) if x)


def pr_task_claim(head_ref: str, body: str) -> int | None:
    """The task issue a pull request's text names (no trust in it yet): the harness marker on the
    body's first line; on a copilot/ branch also one closing keyword ("Fixes #n"), which is what the
    cloud agent writes (it never sees the marker). Both, and different: None."""
    m = _PR_MARK.match(str(body or "").split("\n", 1)[0].strip())
    marked = int(m.group(1)) if m else None
    closes = None
    if str(head_ref or "").startswith(names.COPILOT_BRANCH_PREFIX):
        found = {int(n) for n in _CLOSES.findall(str(body or ""))}
        closes = found.pop() if len(found) == 1 else None
    if marked is not None and closes is not None and marked != closes:
        return None
    return marked if marked is not None else closes


def same_repo_head(pr: dict, repo: str) -> bool:
    """The pull request's head branch is in this repo (never a fork's)."""
    head_repo = ((pr.get("head") or {}).get("repo") or {}).get("full_name")
    return bool(repo) and str(head_repo or "").lower() == str(repo).lower()


def pr_issue_number(pr: dict, repo: str | None = None, writers=None, agents=None) -> int | None:
    """The task issue a harness pull request belongs to (SI-7, SI-12): the head branch is in a reserved
    branch space (harness-si/ or copilot/) of this repo, the body names the task (pr_task_claim), and the
    author is the harness (a writer login, on harness-si/) or the cloud agent (an agent login). A
    copilot/ pull request also needs the issue assigned to its author: callers that read the issue
    check that (agent_owns_issue). repo None: the marker only, nothing about who wrote it (health's
    "is this tied to the harness" question)."""
    ref = str((pr.get("head") or {}).get("ref", ""))
    if not ref.startswith(names.RESERVED_BRANCH_PREFIXES):
        return None
    if repo is None:
        m = _PR_MARK.match(str(pr.get("body") or "").split("\n", 1)[0].strip())
        return int(m.group(1)) if m else None
    n = pr_task_claim(ref, str(pr.get("body") or ""))
    if n is None:
        return None
    if not same_repo_head(pr, repo):
        return None
    login = str((pr.get("user") or {}).get("login", ""))
    writers = writer_logins() if writers is None else writers
    agents = agent_logins() if agents is None else agents
    if ref.startswith(names.BRANCH_PREFIX):
        ok = login in writers or login.lower() in agents
    else:
        ok = login.lower() in agents
    return n if ok else None


def agent_owns_issue(pr: dict, issue: dict) -> bool:
    """A copilot/ pull request belongs to the issue only when the issue is assigned to its author."""
    if not str((pr.get("head") or {}).get("ref", "")).startswith(names.COPILOT_BRANCH_PREFIX):
        return True
    login = str((pr.get("user") or {}).get("login", "")).lower()
    return login in {str((a or {}).get("login", "")).lower() for a in issue.get("assignees") or [] if isinstance(a, dict)}


def find_pr(gh, repo: str, issue_number: int, issue: dict | None = None, writers=None) -> dict | None:
    """The task's pull request (newest when several; open ones first): pr_issue_number names the
    issue, and a copilot/ one is assigned the issue (when the issue is given)."""
    found = [p for p in gh.paginate(f"/repos/{repo}/pulls", {"state": "all"})
             if pr_issue_number(p, repo, writers) == issue_number and (issue is None or agent_owns_issue(p, issue))]
    if not found:
        return None
    found.sort(key=lambda p: (p.get("state") == "open", int(p.get("number", 0))))
    return gh.request("GET", f"/repos/{repo}/pulls/{found[-1]['number']}")


# ---------------------------------------------------------------- workflow runs


def is_gate_run(run: dict) -> bool:
    return os.path.basename(str(run.get("path", "")).split("@", 1)[0]) in GATE_WORKFLOW_FILES


def is_beta_job(job) -> bool:
    return isinstance(job, dict) and str(job.get("name") or "") == BETA_JOB


def without_beta(jobs) -> list:
    """The run's jobs less the beta job (by its exact name)."""
    return [j for j in jobs or [] if not is_beta_job(j)]


def only_beta_red(conclusion: str, jobs) -> bool:
    """True when a failed gate run failed only because of the beta job. Fails closed: the run's conclusion is
    failure, the beta job is red, every other job is success, skipped or neutral (a job with no conclusion, or
    action_required or startup_failure, keeps the run red), and the verdict job ("Final verdict", or "Branch
    verdict") is among them and succeeded, as the beta job only runs after the verdict passed."""
    from ..collect import BRANCH_CHECK, FINAL_CHECK
    jobs = [j for j in jobs or [] if isinstance(j, dict)]
    beta = [j for j in jobs if is_beta_job(j)]
    rest = [j for j in jobs if not is_beta_job(j)]
    return (conclusion == "failure"
            and any(j.get("conclusion") in RED_JOB_CONCLUSIONS for j in beta)
            and bool(rest) and all(j.get("conclusion") in OK_JOB_CONCLUSIONS for j in rest)
            and any(j.get("name") in (FINAL_CHECK, BRANCH_CHECK) and j.get("conclusion") == "success" for j in rest))


def branch_runs(gh, repo: str, branch: str) -> list[dict]:
    return list(gh.paginate(f"/repos/{repo}/actions/runs", {"branch": branch}, key="workflow_runs"))


def run_minutes(run: dict) -> float:
    a, b = parse_time(run.get("run_started_at") or run.get("created_at")), parse_time(run.get("updated_at"))
    if not a or not b or run.get("status") != "completed":
        return 0.0
    return max(0.0, (b - a).total_seconds() / 60.0)


def attempt_shas(runs: list[dict], since: datetime | None = None) -> list[str]:
    """Distinct head commits with a finished gate run, in the order they were first judged."""
    seen: list[str] = []
    for r in sorted(runs, key=lambda r: str(r.get("created_at", ""))):
        if not is_gate_run(r) or r.get("status") != "completed":
            continue
        t = parse_time(r.get("created_at"))
        if since and t and t < since:
            continue
        sha = str(r.get("head_sha", ""))
        if sha and sha not in seen:
            seen.append(sha)
    return seen


# ---------------------------------------------------------------- the task


@dataclass
class Facts:
    task: Task
    issue: dict
    records: list = field(default_factory=list)
    events: list = field(default_factory=list)
    pr: dict | None = None
    runs: list = field(default_factory=list)
    category_trusted: bool = False
    is_task: bool = False
    labels: list = field(default_factory=list)
    edited: list = field(default_factory=list)      # unacked(records): the task stops with record_edited
    missing: list = field(default_factory=list)     # missing(): a deleted record; the task stops with record_missing
    unverified: list = field(default_factory=list)  # unverified(records): not decided yet; no step runs this time

    @property
    def started(self) -> Record | None:
        return last(self.records, "start")


def facts(gh, repo: str, issue_number: int, settings=None, now: datetime | None = None, writers=None) -> Facts:
    writers = writer_logins() if writers is None else writers
    issue = gh.request("GET", f"/repos/{repo}/issues/{int(issue_number)}")
    labels = labels_of(issue)
    events = label_events(gh, repo, issue_number)
    recs = records(gh, repo, issue_number, writers)
    category, by_harness = harness_category(events, labels, writers)
    fp = names.fingerprint_from_body(issue.get("body", "")) or "0" * 24
    task = Task(repo=repo, issue_number=int(issue_number), fingerprint=fp, category=category)
    f = Facts(task=task, issue=issue, records=recs, events=events, category_trusted=by_harness,
              is_task=is_task_issue(issue, writers), labels=labels)

    start = last(recs, "start")
    if start:
        task.started_by = start.fields.get("by", "")
        task.started_at = iso(start.at)
        # Wall time only (SI-13): from the last resume on a new plan a person approved, written with
        # wall=reset (controller._start); attempts, rounds, spend and minutes count from the start.
        reset = [r for r in recs if r.kind == "resume" and r.fields.get("wall") == "reset" and r.at > start.at]
        task.wall_from = iso(reset[-1].at) if reset else task.started_at
    pr = find_pr(gh, repo, issue_number, issue, writers)
    f.pr = pr
    since = start.at if start else None
    if pr:
        task.pr_number = int(pr["number"])
        task.branch = str((pr.get("head") or {}).get("ref", ""))
        f.runs = branch_runs(gh, repo, task.branch)
        task.attempts = len(attempt_shas(f.runs, since))
    reviews = [r for r in recs if r.kind == "review" and (since is None or r.at >= since)]
    # The round= each review, stop and resume record carries too: a deleted review comment lowers nothing a
    # later record says.
    task.review_rounds = max([len(reviews)] + [int(r.fields["round"]) for r in recs
                                                if r.kind in ("review", "stop", "resume") and not r.edited
                                                and (since is None or r.at >= since)
                                                and str(r.fields.get("round", "")).isdigit()])
    use = usage_of(recs, since)
    use.minutes += sum(run_minutes(r) for r in f.runs if since is None or (parse_time(r.get("created_at")) or since) >= since)
    task.usage = use

    task.stop_reason = stop_in_effect(recs)
    wait = last(recs, "wait", "start", "resume")
    if wait and wait.kind == "wait" and names.LABEL_WAITING in labels:
        task.wait_reason = wait.fields.get("reason", "")
    task.state = _state(issue, labels, pr, recs)
    f.edited = unacked(recs)
    from .issues import is_issue_only
    f.missing = missing(recs, events, writers) if f.is_task and not is_issue_only(issue.get("body") or "") else []
    f.unverified = unverified(recs)
    # Stopped, whatever the other records say: an edited record no record_edited stop came after, a record
    # the label timeline says is missing, or (retried on the next read) an edit GitHub could not confirm.
    for flag, reason in ((f.edited, RECORD_EDITED), (f.missing, RECORD_MISSING), (f.unverified, RECORD_UNVERIFIED)):
        if flag:
            task.stop_reason = reason
            if issue.get("state") != "closed":      # a closed issue keeps its closed state
                task.state = TaskState.NEEDS_HUMAN.value
            break
    return f


def stop_in_effect(recs: list[Record]) -> str:
    """The reason of the stop in effect ('' when none); see stop_record."""
    stop = stop_record(recs)
    return str(stop.fields.get("reason", "")) if stop is not None else ""


def stop_record(recs: list[Record]) -> Record | None:
    """The stop in effect (None when none): the last stop with no start, resume or re-plan after it (a
    re-plan clears the stop before it). A record_edited or record_missing stop (R2) is the last word: an
    edit or a deletion may have erased a stop or lowered a figure, so no label lifts it."""
    stop = last(recs, "stop", "start", "resume", "replan")
    return stop if stop is not None and stop.kind == "stop" else None


NOT_STARTED = "not_started"                       # advance_refusal: no start or resume since the last re-plan
WORKING_LABEL = "working_label_not_harness"        # advance_refusal: a person put harness-working on


def working_now(recs: list[Record]) -> bool:
    """The records say work is going on: of the start, resume, stop and re-plan records the newest is a start
    or a resume. A re-plan clears the stop before it but is no permission to work: the next start or resume
    (decide, after a person's go-ahead or the start policy) is."""
    r = last(recs, "start", "resume", "stop", "replan")
    return r is not None and r.kind in ("start", "resume")


def advance_refusal(recs: list[Record], events: list[dict] | None, labels, writers) -> str:
    """Why no step may move this task on now ('' when one may). The one check each step that advances a
    task asks first (the judge, apply-review, marking ready, done, the push, the code role, the cloud-agent
    hand-off and its run approval), on the records, never the labels (FR12-4):
    - a harness record comment was edited (record_edited) or could not be checked (record_unverified), or
      the label timeline shows one was deleted (record_missing; events None: not checked here);
    - a stop is in effect (stop_record, its reason): only a start, resume or re-plan written after it lifts
      it, and the harness writes those only for a person allowed to (decide's go-ahead, raise and retry
      checks, the re-plan step's person check);
    - no start or resume since the last re-plan (not_started);
    - harness-working is on but someone other than the harness put it on (working_label_not_harness).
    Taking a label off or putting one on can hold work back; it never moves a stopped task on."""
    if unacked(recs):
        return RECORD_EDITED
    if unverified(recs):
        return RECORD_UNVERIFIED
    if events is not None and missing(recs, events, writers):
        return RECORD_MISSING
    stop = stop_record(recs)
    if stop is not None:
        return str(stop.fields.get("reason") or "stop")
    if not working_now(recs):
        return NOT_STARTED
    if names.LABEL_WORKING in list(labels or ()):
        ev = last_labeled(events or [], names.LABEL_WORKING)
        if events is not None and str(((ev or {}).get("actor") or {}).get("login", "")) not in writers:
            return WORKING_LABEL
    return ""


def refusal_of(f: "Facts", writers) -> str:
    """advance_refusal for a task read by facts() (its stop reason already holds the edited, missing and
    unverified records)."""
    if f.task.stop_reason:
        return f.task.stop_reason
    return advance_refusal(f.records, f.events, f.labels, writers)


def _state(issue: dict, labels: list, pr: dict | None, recs: list) -> str:
    if issue.get("state") == "closed":
        if pr and pr.get("merged"):
            return TaskState.DONE.value
        if names.LABEL_SNOOZE in labels:
            return TaskState.SNOOZED.value
        if names.LABEL_WONTFIX in labels:
            return TaskState.DISMISSED.value
        return TaskState.CLOSED.value
    # The records decide (FR12-4): a stop in effect is needs-human whatever the labels say, and work is
    # going on when the records say so (working_now), not because harness-working is on. The
    # needs-human label a person adds only holds the task back.
    if names.LABEL_NEEDS_HUMAN in labels or stop_record(recs) is not None:
        return TaskState.NEEDS_HUMAN.value
    if working_now(recs):
        if pr and pr.get("state") == "open" and not pr.get("draft"):
            return TaskState.READY.value
        a = last(recs, "attempt", "review", "start", "resume")
        if a and a.kind == "attempt" and a.fields.get("result") == "green":
            return TaskState.REVIEWING.value
        return TaskState.WORKING.value
    return TaskState.WAITING.value


def task(gh, repo: str, issue_number: int, settings) -> Task:
    """model.Task for this issue as GitHub records it now."""
    return facts(gh, repo, issue_number, settings).task
