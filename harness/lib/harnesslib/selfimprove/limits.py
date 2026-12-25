"""Per-issue and global limits (plan 3.6, 4.5), counted from what GitHub records.

Per issue (issue_stop): attempts (head commits with a finished gate run), budget (the usage
records), Actions minutes (run durations plus recorded coder minutes), wall time (from the start
record). Reaching one stops that task and hands it to a person with the numbers.

Global (counters, global_wait): automatic starts today (UTC day) and in the last 7 days (start
records with by=policy), open agent pull requests (open pull requests from a reserved branch
space, plus started tasks whose pull request is not open yet, so decisions made one after another
in one scan see the starts before them), spend today and this month (UTC calendar month, usage records). Reaching one makes new
issues wait for a person's go-ahead; a valid go-ahead starts an issue whatever the counters say.
The daily and monthly spend limits also stop a task that is already running (spend_stop, plan 3.8
step 7).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from . import ghfacts, names
from .model import StopReason, WaitReason

LOOKBACK_DAYS = 32        # task issues updated in this window are read for the counters


@dataclass
class GlobalCounters:
    auto_starts_today: int = 0
    auto_starts_week: int = 0
    open_agent_prs: int = 0
    spend_today_usd: float = 0.0
    spend_month_usd: float = 0.0


def _day_start(now: datetime) -> datetime:
    return now.replace(hour=0, minute=0, second=0, microsecond=0)


def counters(gh, repo: str, now, writers=None) -> GlobalCounters:
    now = ghfacts.parse_time(now) if not isinstance(now, datetime) else now
    writers = ghfacts.writer_logins() if writers is None else writers
    day, week = _day_start(now), now - timedelta(days=7)
    month = _day_start(now).replace(day=1)
    c = GlobalCounters()
    since = ghfacts.iso(now - timedelta(days=LOOKBACK_DAYS))
    in_flight: set = set()      # tasks with agent work open: an open agent pull request, or started (no pull request yet)
    for issue in gh.paginate(f"/repos/{repo}/issues", {"state": "all", "labels": names.LABEL_TASK, "since": since}):
        if not ghfacts.is_task_issue(issue, writers):
            continue
        recs = ghfacts.records(gh, repo, int(issue["number"]), writers)
        # Started as the records say (FR12-4), not the harness-working label, which anyone with triage
        # access can take off to make room for more starts. A task done since its last start or resume is
        # counted by its open pull request below (once merged or closed, no longer).
        begun = ghfacts.last(recs, "start", "resume", "done")
        if (issue.get("state") == "open" and ghfacts.stop_record(recs) is None and ghfacts.working_now(recs)
                and begun is not None and begun.kind != "done"):
            in_flight.add(("issue", int(issue["number"])))
        for r in recs:
            # An edited start (R2) counts as automatic: an edit never lowers a counter.
            if r.kind == "start" and (r.fields.get("by") == "policy" or r.edited):
                c.auto_starts_today += r.at >= day
                c.auto_starts_week += r.at >= week
        c.spend_today_usd += ghfacts.usage_of(recs, since=day).usd
        c.spend_month_usd += ghfacts.usage_of(recs, since=month).usd
    for pr in gh.paginate(f"/repos/{repo}/pulls", {"state": "open"}):
        # Only the harness's own: a team's own copilot/ pull request is not a task (SI-12).
        n = ghfacts.pr_issue_number(pr, repo, writers)
        if n:
            in_flight.add(("issue", n))
    # A task that started counts at once, before its pull request exists (the push job opens it later
    # in the same run): otherwise several decisions in one scan would each read 0 and all start.
    c.open_agent_prs = len(in_flight)
    c.spend_today_usd = round(c.spend_today_usd, 4)
    c.spend_month_usd = round(c.spend_month_usd, 4)
    return c


def issue_stop(task, limits, now) -> str | None:
    """A model.StopReason value when a per-issue limit (model.IssueLimits) is reached, else None.
    Called before asking for one more fix: attempts used up, budget or minutes spent, wall time over."""
    now = ghfacts.parse_time(now) if not isinstance(now, datetime) else now
    if task.attempts >= limits.max_attempts:
        return StopReason.LIMIT_ATTEMPTS.value
    if task.usage.usd >= limits.budget_usd:
        return StopReason.LIMIT_BUDGET.value
    if task.usage.minutes >= limits.actions_minutes:
        return StopReason.LIMIT_MINUTES.value
    started = ghfacts.parse_time(getattr(task, "wall_from", "") or task.started_at)
    if started and now - started >= timedelta(hours=limits.wall_hours):
        return StopReason.LIMIT_WALL_TIME.value
    return None


def review_stop(task, limits) -> str | None:
    """limit_review_rounds when no AI review round is left for this task."""
    if task.review_rounds >= limits.review_rounds:
        return StopReason.LIMIT_REVIEW_ROUNDS.value
    return None


def global_wait(settings, c: GlobalCounters) -> str | None:
    """A model.WaitReason value when a global limit is reached, else None."""
    lim = settings.limits
    if c.auto_starts_today >= lim["auto_starts_per_day"]:
        return WaitReason.AUTO_STARTS_DAY.value
    if c.auto_starts_week >= lim["auto_starts_per_week"]:
        return WaitReason.AUTO_STARTS_WEEK.value
    if c.open_agent_prs >= lim["open_agent_prs"]:
        return WaitReason.OPEN_AGENT_PRS.value
    if c.spend_today_usd >= lim["spend_usd_per_day"]:
        return WaitReason.SPEND_DAY.value
    if c.spend_month_usd >= lim["spend_usd_per_month"]:
        return WaitReason.SPEND_MONTH.value
    return None


def spend_stop(settings, c: GlobalCounters) -> str | None:
    """spend_day or spend_month when a running task must stop for the global spend limits."""
    if c.spend_today_usd >= settings.limits["spend_usd_per_day"]:
        return StopReason.SPEND_DAY.value
    if c.spend_month_usd >= settings.limits["spend_usd_per_month"]:
        return StopReason.SPEND_MONTH.value
    return None


def explain_wait(reason: str, settings, c: GlobalCounters) -> str:
    """Plain words for the status comment and the wait record."""
    lim = settings.limits
    return {
        WaitReason.START_POLICY_NEVER.value: "the start policy is never: every issue waits for a person's go-ahead",
        WaitReason.HIGH_RISK.value: "this category is high risk, so it waits for a person's go-ahead (start policy low-risk)",
        WaitReason.HARNESS_PINS.value: "the change touches the harness's own pins, so it waits for a person's go-ahead",
        WaitReason.AUTO_STARTS_DAY.value: f"automatic starts today: {c.auto_starts_today} of {lim['auto_starts_per_day']}",
        WaitReason.AUTO_STARTS_WEEK.value: f"automatic starts in 7 days: {c.auto_starts_week} of {lim['auto_starts_per_week']}",
        WaitReason.OPEN_AGENT_PRS.value: f"open agent pull requests: {c.open_agent_prs} of {lim['open_agent_prs']}",
        WaitReason.SPEND_DAY.value: f"AI spend today: USD {c.spend_today_usd:.2f} of {lim['spend_usd_per_day']}",
        WaitReason.SPEND_MONTH.value: f"AI spend this month: USD {c.spend_month_usd:.2f} of {lim['spend_usd_per_month']}",
        WaitReason.DATA_NOT_APPROVED.value: "data.approved_by and data.approved_on are not filled in, so no AI call is made",
    }.get(reason, reason)


def explain_stop(reason: str, task, limits) -> str:
    return {
        StopReason.LIMIT_ATTEMPTS.value: f"attempts: {task.attempts} of {limits.max_attempts}",
        StopReason.LIMIT_BUDGET.value: f"AI budget: USD {task.usage.usd:.2f} of {limits.budget_usd:.2f}",
        StopReason.LIMIT_MINUTES.value: f"Actions minutes: {task.usage.minutes:.0f} of {limits.actions_minutes}",
        StopReason.LIMIT_WALL_TIME.value: f"wall time: more than {limits.wall_hours} hours since the start (or since work resumed on a new plan a person approved)",
        StopReason.LIMIT_REVIEW_ROUNDS.value: f"AI review rounds: {task.review_rounds} of {limits.review_rounds}",
    }.get(reason, reason)
