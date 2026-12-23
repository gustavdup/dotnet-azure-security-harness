"""Nightly collectors for the dashboards (3.3.0): GitHub data the checks do not produce.

    python -m harnesslib.collect prs  --out harness-out/collect/prs.jsonl
    python -m harnesslib.collect runs --out harness-out/collect/runs.jsonl
    python -m harnesslib.collect send --rows DIR --result prs=success --result runs=failure
    python -m harnesslib.collect si-send --rows FILE_OR_DIR...     (4.0.0: self-improvement rows, see si_send)

Three jobs of repo-nightly.yml run them (see that file for their permissions):

  collect-prs   pull-requests: read, actions: read. One security_pr row per open Dependabot pull
                request and per Dependabot pull request merged or closed in the last WINDOW_DAYS:
                group, package, age, the "Final verdict" job's conclusion on the head commit, review
                decision.
  collect-runs  actions: read. One workflow_run row per completed Actions run created in the last
                WINDOW_DAYS (GET /actions/runs): duration, conclusion, attempt, event, estimated
                minutes. For each pr-gate run, one pr_run row and one pr_check row per check, read
                from the run's archive artifact (harness-run-pr-gate-<run id>), with mode draft
                (quick checks only) or full.
  collect-send  id-token: write (Azure), nothing on GitHub. Sends the rows of the two jobs above to
                HarnessResults_CL.

Neither reader holds an Azure identity, and the sender reads nothing from GitHub. No job checks
out or runs the repo's code.

The archive of a pull request run is untrusted: the run built and tested the pull request's code,
and the workflow files of a pull_request run come from the pull request. It is read in memory
only (never extracted), size-capped, and only archive/verdict.json is parsed; every value is
checked against a fixed set or pattern and anything else is dropped. Its rows are display only:
no alert rule reads pr_run or pr_check.

Every row is a new RecordType (COLLECTOR_TYPES). The alert rules in
harness/azure/github/alerts.bicep read RecordType check or alert, or need a due date, which no
collector row carries (SEND_COLUMNS): none of them can be kept quiet by these rows, and only one
can fire on them (main-verdict-missing, 3.3.0: a pr-gate push run's workflow_run row with no check
row of that run; it notifies, never pages).
The sender enforces both: a row of another type, or a column not listed for its type, is dropped.

Every collector writes one inbox_snapshot marker row (outcome PASS or ERROR), so "no rows" on the
dashboard is never the same as "did not run". A collector that could not read GitHub exits 2.

API volume (the job token has about 1,000 calls an hour per repository, shared with the estate
job's own checks): each collector has its own call budget (RUNS_MAX_CALLS, PRS_MAX_CALLS) and
stops while the token still has RESERVE_CALLS left (X-RateLimit-Remaining). Archives are found
with one listing of the repository's artifacts, bound to their run by the artifact's own
workflow_run id. Runs of the last RECENT_HOURS are read first, gate runs (verdict job and
archive) before the other runs' jobs (estimated minutes). Running out is never a silent gap: GitHub answering "rate limited"
(429, or 403 with no calls left), or the budget ending before every open Dependabot pull request
was looked up, writes the marker as ERROR with reason
"api_rate_limited: ..." or "api_budget: ..." and exits 2. The runs collector running out of budget
before every run of the last RECENT_HOURS was read is partial: it keeps the rows read, writes the
marker as WARN (reason "api_budget: ... N runs not read, M of them from the last 24 hours"), prints
a ::warning:: and exits 0. Runs older than RECENT_HOURS that the
budget leaves out were read the night before (the window overlaps); a note says how many.

The same item is collected again on the next night (the window overlaps); the dashboard queries
take the newest row per run (repo, run_id, attempt) or pull request (repo, pr_number).
"""
from __future__ import annotations

import argparse
import io
import json
import math
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import harness_version
from . import paths
from . import tokens
from . import updates as U
from . import versions as V

# ------------------------------------------------------------------------------ row contract

SECURITY_PR, WORKFLOW_RUN, PR_RUN, PR_CHECK, SNAPSHOT = "security_pr", "workflow_run", "pr_run", "pr_check", "inbox_snapshot"
COLLECTOR_TYPES = (SECURITY_PR, WORKFLOW_RUN, PR_RUN, PR_CHECK, SNAPSHOT)

# The columns the sender passes on, per RecordType (anything else is dropped). None of them is
# due, dedup_key, page, route or state: the overdue and paging rules can never match a collector
# row. Values are typed: str, int, bool or "dt" (an ISO 8601 UTC time).
_COMMON = {"repo": str, "workflow": str, "run_id": str, "commit": str, "harness_version": str}
SEND_COLUMNS: dict[str, dict] = {
    SECURITY_PR: {**_COMMON, "pr_number": int, "title": str, "update_group": str, "package": str, "age_days": int,
                  "opened_at": "dt", "merged_at": "dt", "pr_status": str, "conclusion": str, "pr_state": str, "url": str},
    WORKFLOW_RUN: {**_COMMON, "workflow_file": str, "title": str, "event": str, "conclusion": str, "attempt": int,
                   "duration_s": int, "billable_minutes": int, "started_at": "dt", "head_branch": str, "pr_number": int,
                   "run_url": str},
    PR_RUN: {**_COMMON, "attempt": int, "pr_number": int, "overall": str, "warnings": int, "duration_s": int,
             "billable_minutes": int, "event": str, "mode": str, "conclusion": str, "started_at": "dt", "run_url": str},
    PR_CHECK: {**_COMMON, "attempt": int, "pr_number": int, "check_id": str, "outcome": str, "reason": str, "mode": str,
               "event": str, "started_at": "dt", "run_url": str},
    SNAPSHOT: {**_COMMON, "source": str, "outcome": str, "reason": str, "row_count": int},
}

# ------------------------------------------------------------------------------ 4.0.0 self-improvement rows
# The row contract (group F0) for the audit rows of plan 4.7 and the nightly status row (plan 3.9).
# They are not collector rows (not in COLLECTOR_TYPES or SEND_COLUMNS): self-improvement code builds
# them with si_row(), and group Z1 sends them, adds SI_NEW_COLUMNS to core/results.bicep (raising
# HARNESS_AZURE_SCHEMA by one) and writes the SI-1 to SI-5 rules on them. They never carry due or
# route, so the overdue and paging rules cannot match them; dedup_key is the task's fingerprint.
SI_EVENT, SI_STATUS = "self_improve_event", "self_improve_status"     # = selfimprove.names.RECORD_*
# 4.0.0-beta.4 (group M): one row per task issue per night (the "Issues" row of Harness health), from
# columns the table already has (schema 4, no new column): open issues now, and those closed lately.
SI_ISSUE = "self_improve_issue"                                       # = selfimprove.names.RECORD_ISSUE
# The issue's state, kept in the stage column of a self_improve_issue row (self-improvement rows never carry
# state, which the alert rows use): from the issue's labels and GitHub state (selfimprove/health.py issue_row).
# "snapshot" is the one marker row per listing (row_count: open issues), sent when none is open too.
SI_ISSUE_STATES = ("new", "waiting", "working", "stopped", "needs-person", "closed", "snoozed", "dismissed", "snapshot")
SI_STAGES = ("detect", "issue", "issue-review", "plan", "go-ahead", "start", "attempt", "review", "ready", "handoff",
             "stop", "outcome", "misuse", "snooze", "dismiss")    # = selfimprove.model.Stage
# Columns that core/results.bicep did not have before 4.0.0 (type "real" is a float). Z1 added them
# (schema 4); "switch" is stored as switch_state (notify.AZURE_COLUMN_RENAMES), like title and group.
SI_NEW_COLUMNS: dict[str, object] = {
    "category": str, "stage": str, "actor": str, "provider": str, "model": str, "effort": str, "effort_honoured": bool,
    "prompt_sha256": str, "prompt_bytes": int, "spend_usd": "real", "spend_estimated": bool, "minutes": int,
    "switch": str, "switch_reason": str, "code_engine": str, "start_policy": str, "open_tasks": int, "waiting": int,
    "working": int, "needs_human": int, "snoozed": int, "dismissed": int, "stops_7d": int, "auto_starts_today": int,
    "open_agent_prs": int, "spend_day_usd": "real", "spend_month_usd": "real",
}
# The schema level (core/results.bicep output schemaVersion, Actions variable HARNESS_AZURE_SCHEMA) that
# has the columns above. Self-improvement rows are never sent below it: the ingestion API would drop
# the new columns and the SI rules and panels would read nothing.
SI_SCHEMA = 4
SI_COLUMNS: dict[str, dict] = {
    # One row per step: who, what, with which model and effort (and whether honoured), the result.
    # outcome: ok | refused | waiting | stopped | merged | rejected | error; reason: a fixed reason code
    # (model.StopReason, model.WaitReason, an HX-BOTPR reason); prompt_*: hash and size only, never the text.
    SI_EVENT: {**_COMMON, "issue_number": int, "pr_number": int, "dedup_key": str, "category": str, "stage": str,
               "actor": str, "provider": str, "model": str, "effort": str, "effort_honoured": bool, "attempt": int,
               "outcome": str, "reason": str, "check_id": str, "prompt_sha256": str, "prompt_bytes": int,
               "spend_usd": "real", "spend_estimated": bool, "minutes": int, "source": str},
    # One row per repo per night, sent when the switch is off too (the dashboard tile per repo).
    SI_STATUS: {**_COMMON, "switch": str, "switch_reason": str, "provider": str, "code_engine": str, "start_policy": str,
                "open_tasks": int, "waiting": int, "working": int, "needs_human": int, "snoozed": int, "dismissed": int,
                "stops_7d": int, "auto_starts_today": int, "open_agent_prs": int, "spend_day_usd": "real",
                "spend_month_usd": "real", "last_run": str, "outcome": str},
    # One row per task issue per night (open, or closed in the last days) and one marker row per listing.
    # stage: the issue's state (SI_ISSUE_STATES); reason: GitHub's state_reason of a closed issue; mode: issue-only | agent;
    # title: the issue title (stored as alert_title); opened_at: when the issue was opened (ISO time).
    SI_ISSUE: {**_COMMON, "issue_number": int, "dedup_key": str, "category": str, "stage": str, "reason": str,
               "mode": str, "title": str, "opened_at": str, "age_days": int, "row_count": int},
}
SI_OUTCOMES = frozenset({"ok", "refused", "waiting", "stopped", "merged", "rejected", "error"})


def si_row(record_type: str, **values) -> dict:
    """A self-improvement row: RecordType plus typed, one-line, capped values. An unknown column, a
    wrong type, an unknown stage or outcome raises ValueError (the producers are harness code)."""
    cols = SI_COLUMNS.get(record_type)
    if cols is None:
        raise ValueError(f"unknown self-improvement RecordType {record_type!r}")
    row = {"RecordType": record_type}
    for k, v in values.items():
        if k not in cols:
            raise ValueError(f"{record_type}: unknown column {k!r}")
        if v is None:
            continue
        t = cols[k]
        if t == "real":
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(f"{record_type}.{k}: a number, not {v!r}")
            v = round(float(v), 4)
        elif t is int:
            if isinstance(v, bool) or not isinstance(v, int):
                raise ValueError(f"{record_type}.{k}: a whole number, not {v!r}")
        elif t is bool:
            if not isinstance(v, bool):
                raise ValueError(f"{record_type}.{k}: true or false, not {v!r}")
        else:
            v = re.sub(r"[\x00-\x1f\x7f]+", " ", str(v))[:300]
        row[k] = v
    if record_type == SI_EVENT and row.get("stage") not in SI_STAGES:
        raise ValueError(f"{SI_EVENT}: stage must be one of {', '.join(SI_STAGES)}")
    if record_type == SI_EVENT and "outcome" in row and row["outcome"] not in SI_OUTCOMES:
        raise ValueError(f"{SI_EVENT}: outcome must be one of {', '.join(sorted(SI_OUTCOMES))}")
    if record_type == SI_ISSUE and row.get("stage") not in SI_ISSUE_STATES:
        raise ValueError(f"{SI_ISSUE}: stage (the issue's state) must be one of {', '.join(SI_ISSUE_STATES)}")
    return row


def si_rows_from(values) -> tuple[list[dict], int]:
    """(valid rows, number dropped) from what the self-improvement commands write: JSON lines of rows
    (C1 --rows / HARNESS_SI_ROWS, C2 HARNESS_SI_EVENTS), or a JSON object with a "row" (A3 assign --out,
    C1 status --json) or "rows" key. Every row is built again with si_row, so only a self-improvement
    RecordType with its typed columns gets through; TimeGenerated is set by the sink when it is sent.
    A JSON object with none of RecordType, row and rows is another command's output (a role answer),
    not a row: it is skipped, never counted as dropped."""
    rows, dropped = [], 0
    for v in values:
        found = []
        if isinstance(v, dict) and ("row" in v or "rows" in v) and "RecordType" not in v:
            found = ([v["row"]] if isinstance(v.get("row"), dict) else []) + [r for r in v.get("rows") or [] if isinstance(r, dict)]
            dropped += sum(1 for r in v.get("rows") or [] if not isinstance(r, dict))
        elif isinstance(v, dict) and "RecordType" not in v:
            continue
        elif isinstance(v, dict):
            found = [v]
        else:
            dropped += 1
        for r in found:
            r = {k: x for k, x in r.items() if k != "TimeGenerated"}
            rt = r.pop("RecordType", None)
            try:
                rows.append(si_row(rt, **r))
            except (ValueError, TypeError):
                dropped += 1
    return rows, dropped


def read_si_rows(paths: list[Path]) -> tuple[list[dict], int]:
    """Rows and the number dropped from files: JSON lines, or one JSON document (object or list)."""
    values, dropped = [], 0
    for p in paths:
        text = p.read_text(encoding="utf-8")
        try:
            doc = json.loads(text)
            values += doc if isinstance(doc, list) else [doc]
            continue
        except ValueError:
            pass
        for line in text.splitlines()[:100_000]:
            if not line.strip():
                continue
            try:
                values.append(json.loads(line))
            except ValueError:
                dropped += 1
    rows, bad = si_rows_from(values)
    return rows, dropped + bad


WINDOW_DAYS = 2            # runs and closed pull requests: two nights, so one missed night loses nothing
MAX_RUNS = 400             # workflow_run rows per night (newest first); a note says when more were left out
MAX_ARCHIVES = 100         # pr-gate archives read per night
MAX_ARTIFACT_BYTES = 50_000_000
MAX_VERDICT_BYTES = 2_000_000
MAX_CHECKS_PER_RUN = 100
MAX_HEAD_LOOKUPS = 100     # open Dependabot pull requests whose head verdict is looked up
MAX_BATCH_BYTES = 900_000  # one Logs Ingestion call takes at most 1 MB
RUNS_MAX_CALLS = 600       # API calls of the runs collector per night
PRS_MAX_CALLS = 120        # API calls of the pull request collector per night
RESERVE_CALLS = 300        # stop while the token still has this many calls left this hour
RECENT_HOURS = 24          # runs newer than this were not read by the previous night
MAX_ARTIFACT_PAGES = 20    # pages of 100 of the repository's artifacts (newest first)
BUDGET_REASON, RATE_REASON = "api_budget", "api_rate_limited"
PR_GATE = "pr-gate"
# The harness repo's own gate is .github/workflows/gate.yml, which calls pr-gate through
# workflow_call (3.3.0 final, R3-8): its runs are gate runs there, and only there (a product repo's
# own gate.yml is not the harness gate).
CENTRAL_GATE = "gate"
ARCHIVE_MEMBER = "archive/verdict.json"

OVERALLS = frozenset({"PASS", "FAIL", "ERROR", "CONFIG_ERROR", "DRAFT"})
OUTCOMES = frozenset({"PASS", "WARN", "BLOCK", "ERROR", "NOT_CONFIGURED", "NOT_RUN"})
CHECK_ID = re.compile(r"^[A-Z][A-Z0-9]{0,15}(-[A-Z0-9]{1,20}){0,4}$")
REASON = re.compile(r"^[a-z0-9_]{1,60}$")
VERSION = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}([-+][0-9A-Za-z.-]{1,40})?$")
REVIEW = frozenset({"APPROVED", "CHANGES_REQUESTED", "REVIEW_REQUIRED"})
CONCLUSIONS = {"success": "PASS", "failure": "FAIL", "cancelled": "CANCELLED", "timed_out": "FAIL",
               "skipped": "SKIPPED", "action_required": "WAITING", "neutral": "NEUTRAL", "stale": "STALE",
               "startup_failure": "FAIL"}
_PACKAGE = re.compile(r"(?:^|[\s:])(?:[Bb]ump|[Uu]pdate)\s+(\S{1,200})\s+from\s")


class CollectError(Exception):
    """GitHub could not be read: the collector reports ERROR and exits 2."""


class ApiBudget(Exception):
    """The call budget or the token's hourly limit ran out. Not a CollectError, so no caller that
    tolerates one failed read can swallow it: the collector stops and records what it left out."""

    def __init__(self, reason: str, detail: str):
        super().__init__(f"{reason}: {detail}")
        self.reason = reason


def _ts(s) -> datetime | None:
    if not s:
        return None
    try:
        t = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _iso(t: datetime | None) -> str | None:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def marker(source: str, repo: str, outcome: str, rows: int, reason: str = "") -> dict:
    return {"RecordType": SNAPSHOT, "source": source, "repo": repo, "workflow": "repo-nightly",
            "run_id": os.environ.get("GITHUB_RUN_ID", "local"), "outcome": outcome, "row_count": rows,
            "reason": reason[:300], "harness_version": harness_version()}


# ------------------------------------------------------------------------------ GitHub client

_NEXT = re.compile(r'<https://api\.github\.com(/[^>]+)>;\s*rel="next"')


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401  a 302 comes back as an HTTPError
        return None


class Api:
    """The job token (GH_API_TOKEN) against api.github.com. Artifact downloads do not follow the
    redirect with the token: urllib would send the Authorization header on to the storage host."""

    def __init__(self, token: str | None = None, opener=None, plain_opener=None, max_calls: int | None = None,
                 reserve: int = RESERVE_CALLS):
        self.token = tokens.clean(token if token is not None else os.environ.get("GH_API_TOKEN") or os.environ.get("GITHUB_TOKEN"))
        if self.token and not tokens.header_safe(self.token):
            raise CollectError("the job token cannot be sent as a header")
        self.opener = opener or urllib.request.build_opener(_NoRedirect)
        self.plain = plain_opener or urllib.request.build_opener(_NoRedirect)
        self.calls = 0
        self.max_calls, self.reserve = max_calls, reserve
        self.remaining: int | None = None     # X-RateLimit-Remaining of the last answer
        self.stopped: ApiBudget | None = None  # latched: no call after the first stop

    def _spend(self) -> None:
        """Count one call, or raise ApiBudget (and keep raising) once the budget is spent."""
        if self.stopped:
            raise self.stopped
        if self.max_calls is not None and self.calls >= self.max_calls:
            self.stopped = ApiBudget(BUDGET_REASON, f"the collector's budget of {self.max_calls} calls is spent")
        elif self.remaining is not None and self.remaining <= self.reserve:
            self.stopped = ApiBudget(BUDGET_REASON, f"the job token has {self.remaining} calls left this hour "
                                                    f"(kept for the other jobs: {self.reserve})")
        if self.stopped:
            raise self.stopped
        self.calls += 1

    def _seen(self, status: int, headers) -> None:
        """Read the rate limit headers of an answer; a rate-limited answer stops the collector."""
        try:
            rem = headers.get("X-RateLimit-Remaining") if headers is not None else None
            self.remaining = int(rem) if rem is not None else self.remaining
        except (TypeError, ValueError):
            pass
        retry = headers.get("Retry-After") if headers is not None else None
        if status == 429 or (status == 403 and (self.remaining == 0 or retry)):
            self.stopped = ApiBudget(RATE_REASON, f"GitHub answered HTTP {status} (rate limit; "
                                                  f"{self.calls} calls made by this collector)")
            raise self.stopped

    def _req(self, url: str, data: bytes | None = None, extra: dict | None = None) -> urllib.request.Request:
        h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "harness-collect",
             **({"Authorization": f"Bearer {self.token}"} if self.token else {}), **(extra or {})}
        return urllib.request.Request(url, data=data, headers=h, method="POST" if data else "GET")

    def get_page(self, path: str):
        """(status, JSON, next path or None)."""
        self._spend()
        try:
            with self.opener.open(self._req("https://api.github.com" + path), timeout=30) as r:
                self._seen(r.status, r.headers)
                m = _NEXT.search(r.headers.get("Link") or "")
                return r.status, json.loads(r.read().decode("utf-8")), (m.group(1) if m else None)
        except urllib.error.HTTPError as exc:
            self._seen(exc.code, exc.headers)
            return exc.code, None, None
        except (urllib.error.URLError, TimeoutError, ValueError):
            return 0, None, None

    def graphql(self, query: str, variables: dict):
        self._spend()
        body = json.dumps({"query": query, "variables": variables}).encode("utf-8")
        try:
            with self.opener.open(self._req("https://api.github.com/graphql", body, {"Content-Type": "application/json"}),
                                  timeout=30) as r:
                self._seen(r.status, r.headers)
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            self._seen(exc.code, exc.headers)
            return exc.code, None
        except (urllib.error.URLError, TimeoutError, ValueError):
            return 0, None

    def download(self, path: str, limit: int) -> bytes | None:
        """An artifact zip: the API answers 302 to a signed storage URL, fetched WITHOUT the token.
        None when it is missing, too big or not https."""
        self._spend()
        location = None
        try:
            with self.opener.open(self._req("https://api.github.com" + path), timeout=60) as r:
                self._seen(r.status, r.headers)
                return _read_capped(r, limit)
        except urllib.error.HTTPError as exc:
            self._seen(exc.code, exc.headers)
            if exc.code in (301, 302, 303, 307, 308):
                location = exc.headers.get("Location")
            else:
                return None
        except (urllib.error.URLError, TimeoutError):
            return None
        if not location or urllib.parse.urlparse(location).scheme != "https":
            return None
        try:
            with self.plain.open(urllib.request.Request(location, headers={"User-Agent": "harness-collect"}), timeout=120) as r:
                return _read_capped(r, limit)
        except (urllib.error.URLError, TimeoutError):
            return None


def _read_capped(r, limit: int) -> bytes | None:
    data = r.read(limit + 1)
    return None if len(data) > limit else data


def pages(api, path: str, key: str | None = None, max_pages: int = 10):
    """Every item of a GitHub list (Link pagination). Raises CollectError on a failed page."""
    n = 0
    while path and n < max_pages:
        status, body, nxt = api.get_page(path)
        if status != 200 or body is None:
            raise CollectError(f"GET {path.split('?')[0]}: HTTP {status}")
        items = body.get(key) if key else body
        if not isinstance(items, list):
            raise CollectError(f"GET {path.split('?')[0]}: unexpected answer")
        yield from (i for i in items if isinstance(i, dict))
        path, n = nxt, n + 1


# ------------------------------------------------------------------------------ security_pr

# The caller's outer gate job (3.3.0): its name says the mode, from the Actions API, never from the
# archive. "Final verdict" is the required check; "Draft verdict" a draft run's. Anything else (a
# caller from before 3.3.0 included) is MISSING: shown as ERROR, never a pass.
FINAL_CHECK, DRAFT_CHECK = "Final verdict", "Draft verdict"
# 3.4.0: a full run on a pull request into a base other than the default branch reports under this
# name, so it can never satisfy the default branch's required "Final verdict".
BRANCH_CHECK = "Branch verdict"


def _gate_job(jobs) -> tuple[str | None, dict | None]:
    """(mode, job): "full", "draft" or "branch" from exactly one recognised outer job; else (None,
    None) (none ran, or several: never trusted)."""
    named = {n: [j for j in jobs or [] if j.get("name") == n] for n in (FINAL_CHECK, DRAFT_CHECK, BRANCH_CHECK)}
    found = [(n, js) for n, js in named.items() if js]
    if len(found) != 1 or len(found[0][1]) != 1:
        return None, None
    name, (job,) = found[0]
    return {FINAL_CHECK: "full", DRAFT_CHECK: "draft", BRANCH_CHECK: "branch"}[name], job


def _verdict_on_head(api, repo: str, sha: str) -> str:
    """The "Final verdict" job's conclusion on the newest pr-gate run for this commit (the required
    check), from the Actions API (actions: read; checks: read is not granted to the nightly).
    NONE: no pr-gate run for the commit; RUNNING: not finished; DRAFT: a draft run; MISSING: no
    outer gate job we recognise (never the run's conclusion).
    Display only (3.4.0 round 3 N5, by decision): the newest run decides, so a head whose newest run is
    a light one shows DRAFT even when GH-GATEPROOF (the newest "Final verdict" run) passes."""
    status, body, _ = api.get_page(f"/repos/{repo}/actions/runs?head_sha={sha}&per_page=50")
    if status != 200 or not isinstance(body, dict):
        return "UNKNOWN"
    gate = [r for r in body.get("workflow_runs") or [] if isinstance(r, dict) and _stem(r.get("path")) in _gate_stems()]
    if not gate:
        return "NONE"
    run = max(gate, key=lambda r: (int(r.get("id") or 0), int(r.get("run_attempt") or 1)))
    if run.get("status") != "completed":
        return "RUNNING"
    try:
        jobs = list(pages(api, f"/repos/{repo}/actions/runs/{run['id']}/attempts/{int(run.get('run_attempt') or 1)}/jobs?per_page=100",
                          "jobs", max_pages=2))
    except CollectError:
        jobs = []
    mode, job = _gate_job(jobs)
    if mode == "draft":
        return "DRAFT"
    if mode == "branch":
        return "OTHER_BASE"   # a run for a pull request into another branch: never the required check
    if job is None:
        return "MISSING"   # never the run's conclusion: a run can succeed without the required job
    return CONCLUSIONS.get(str(job.get("conclusion")), "UNKNOWN")


def _review_decisions(api, repo: str) -> dict[int, str]:
    owner, name = repo.split("/", 1)
    q = ("query($o:String!,$n:String!){repository(owner:$o,name:$n){pullRequests(states:OPEN,first:100,"
         "orderBy:{field:CREATED_AT,direction:DESC}){nodes{number reviewDecision author{login}}}}}")
    status, body = api.graphql(q, {"o": owner, "n": name})
    try:
        nodes = body["data"]["repository"]["pullRequests"]["nodes"]
    except (TypeError, KeyError):
        return {}
    out = {}
    for n in nodes or []:
        if isinstance(n, dict) and isinstance(n.get("number"), int):
            d = n.get("reviewDecision")
            out[n["number"]] = d if d in REVIEW else "NONE"
    return out


def _package(title: str) -> str | None:
    m = _PACKAGE.search(title or "")
    return m.group(1) if m else None


def security_pr_rows(api, repo: str, now: datetime) -> list[dict]:
    is_bot = lambda p: ((p.get("user") or {}).get("login")) == U.DEPENDABOT_LOGIN  # noqa: E731
    open_prs = [p for p in pages(api, f"/repos/{repo}/pulls?state=open&per_page=100") if is_bot(p)]
    since = now - timedelta(days=WINDOW_DAYS)
    closed = []
    for p in pages(api, f"/repos/{repo}/pulls?state=closed&sort=updated&direction=desc&per_page=100", max_pages=5):
        if (_ts(p.get("updated_at")) or now) < since:
            break
        if is_bot(p):
            closed.append(p)
    try:
        reviews = _review_decisions(api, repo) if open_prs else {}
    except ApiBudget:
        reviews = {}       # the stop is latched on the Api: the marker says ERROR (_collect)
    # The collector's own run: the dashboard shows the rows of the newest complete snapshot.
    run_id = os.environ.get("GITHUB_RUN_ID", "local")
    rows = []
    for i, p in enumerate(open_prs + closed):
        num = p.get("number")
        if not isinstance(num, int):
            continue
        opened, merged, closed_at = _ts(p.get("created_at")), _ts(p.get("merged_at")), _ts(p.get("closed_at"))
        is_open = p.get("state") == "open"
        if not is_open and (closed_at or now) < since:
            continue
        sha = str(((p.get("head") or {}).get("sha")) or "")
        if is_open:
            start = V.waiting_since(p, closed) or opened
            age = max(0, (now - start).days) if start else None
            try:
                verdict = _verdict_on_head(api, repo, sha) if sha and i < MAX_HEAD_LOOKUPS else "UNKNOWN"
            except ApiBudget:
                verdict = "UNKNOWN"   # latched on the Api: the marker says ERROR (_collect)
        else:
            end = merged or closed_at
            age = max(0, (end - opened).days) if (end and opened) else None
            verdict = None
        title = str(p.get("title") or "")
        rows.append({"RecordType": SECURITY_PR, "repo": repo, "workflow": "repo-nightly", "run_id": run_id, "pr_number": num,
                     "title": title[:200], "update_group": V.pr_group(p) or None, "package": _package(title),
                     "age_days": age, "opened_at": _iso(opened), "merged_at": _iso(merged),
                     "pr_status": "open" if is_open else ("merged" if merged else "closed"),
                     "conclusion": verdict, "pr_state": reviews.get(num, "UNKNOWN") if is_open else None,
                     "url": p.get("html_url"), "commit": sha or None})
    return rows


def prs_checked(api, repo: str, now: datetime) -> tuple[list[dict], list[str], str | None]:
    """security_pr_rows plus the problem that makes the marker ERROR: every open Dependabot pull
    request matters every night (no overlap to fall back on), so any stop is one."""
    rows = security_pr_rows(api, repo, now)
    stop = getattr(api, "stopped", None)
    unknown = sum(1 for r in rows if r["pr_status"] == "open" and r["conclusion"] == "UNKNOWN")
    return rows, [], (f"{stop}; {unknown} open pull requests without their head verdict" if stop else None)


# ------------------------------------------------------------------------------ workflow runs

def _stem(path) -> str:
    name = str(path or "").rsplit("/", 1)[-1]
    return re.sub(r"\.ya?ml$", "", name)


def _gate_stems() -> tuple[str, ...]:
    return (PR_GATE, CENTRAL_GATE) if paths.is_central() else (PR_GATE,)


def _workflow_name(path) -> str:
    """The workflow column: the file stem, with the harness repo's gate.yml written as pr-gate, so
    rules and panels that read pr-gate (main-verdict-missing, Verdict on head) see its runs."""
    stem = _stem(path)
    return PR_GATE if stem in _gate_stems() else stem


def billable_minutes(jobs: list[dict]) -> int:
    """GitHub rounds each job up to a whole minute; skipped jobs cost nothing."""
    total = 0
    for j in jobs:
        s, c = _ts(j.get("started_at")), _ts(j.get("completed_at"))
        if not s or not c or j.get("conclusion") == "skipped" or c <= s:
            continue
        total += math.ceil((c - s).total_seconds() / 60)
    return total


def workflow_run_row(repo: str, run: dict, jobs: list[dict] | None) -> dict:
    start, end = _ts(run.get("run_started_at") or run.get("created_at")), _ts(run.get("updated_at"))
    prs = [p for p in run.get("pull_requests") or [] if isinstance(p, dict) and isinstance(p.get("number"), int)]
    return {"RecordType": WORKFLOW_RUN, "repo": repo, "run_id": str(run.get("id")), "attempt": int(run.get("run_attempt") or 1),
            "workflow": _workflow_name(run.get("path")), "workflow_file": str(run.get("path") or "")[:200] or None,
            "title": str(run.get("name") or "")[:200] or None, "event": run.get("event"),
            "conclusion": run.get("conclusion"), "started_at": _iso(start),
            "duration_s": max(0, int((end - start).total_seconds())) if (start and end) else None,
            "billable_minutes": billable_minutes(jobs) if jobs is not None else None,
            "head_branch": str(run.get("head_branch") or "")[:200] or None,
            "pr_number": prs[0]["number"] if prs else None, "commit": run.get("head_sha"), "run_url": run.get("html_url")}


def parse_archive(data: bytes) -> dict | None:
    """The checked contents of archive/verdict.json in a pr-gate run archive, or None.

    Untrusted input (see the module docstring): read in memory, one member by exact name, size
    capped before and while reading, and every value checked against a fixed set or pattern."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = [i for i in zf.infolist() if i.filename == ARCHIVE_MEMBER]
        if len(infos) != 1:
            return None
        info = infos[0]
        if info.flag_bits & 0x1 or info.file_size > MAX_VERDICT_BYTES or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            return None
        with zf.open(info) as fh:
            raw = fh.read(MAX_VERDICT_BYTES + 1)
        if len(raw) > MAX_VERDICT_BYTES:
            return None
        v = json.loads(raw.decode("utf-8"))
    except (zipfile.BadZipFile, ValueError, OSError, RuntimeError, EOFError, NotImplementedError):
        return None
    if not isinstance(v, dict) or v.get("workflow") != PR_GATE:
        return None
    overall = v.get("overall")
    checks = []
    for r in (v.get("rows") if isinstance(v.get("rows"), list) else [])[:MAX_CHECKS_PER_RUN]:
        if not isinstance(r, dict):
            continue
        cid, outcome, reason = r.get("check_id"), r.get("outcome"), r.get("reason")
        if not (isinstance(cid, str) and CHECK_ID.match(cid) and outcome in OUTCOMES):
            continue
        checks.append({"check_id": cid, "outcome": outcome,
                       "reason": reason if isinstance(reason, str) and REASON.match(reason) else None})
    draft = overall == "DRAFT" or any(c["outcome"] == "NOT_RUN" and c["reason"] == "draft" for c in checks)
    hv = v.get("harness_version")
    return {"overall": overall if overall in OVERALLS else "UNKNOWN", "mode": "draft" if draft else "full",
            "warnings": sum(1 for c in checks if c["outcome"] == "WARN"), "checks": checks,
            "harness_version": hv if isinstance(hv, str) and VERSION.match(hv) else None}


def archive_index(api, repo: str, since: datetime) -> tuple[dict[int, dict], bool]:
    """{run id: newest unexpired artifact named harness-run-pr-gate-<run id> uploaded BY that run},
    from one listing of the repository's artifacts (newest first) instead of one call per run; and
    whether the listing reached artifacts older than since.

    The name alone proves nothing: a pull request run can upload an artifact called
    harness-run-pr-gate-<another run's id>. Only an artifact whose workflow_run.id (set by GitHub)
    is that run counts."""
    index: dict[int, dict] = {}
    complete = False
    path = f"/repos/{repo}/actions/artifacts?per_page=100"
    for _ in range(MAX_ARTIFACT_PAGES):
        status, body, nxt = api.get_page(path)
        if status != 200 or not isinstance(body, dict) or not isinstance(body.get("artifacts"), list):
            raise CollectError(f"GET /repos/{repo}/actions/artifacts: HTTP {status}")
        arts = [a for a in body["artifacts"] if isinstance(a, dict)]
        for a in arts:
            run_id = (a.get("workflow_run") or {}).get("id") if isinstance(a.get("workflow_run"), dict) else None
            if (not isinstance(run_id, int) or a.get("name") != f"harness-run-pr-gate-{run_id}" or a.get("expired")
                    or not isinstance(a.get("id"), int)):
                continue
            if run_id not in index or a["id"] > index[run_id]["id"]:
                index[run_id] = a
        if not nxt or (arts and all((_ts(a.get("created_at")) or since) < since for a in arts)):
            complete = True
            break
        path = nxt
    return index, complete


def _archive(api, repo: str, art: dict | None) -> dict | None:
    if not art or int(art.get("size_in_bytes") or 0) > MAX_ARTIFACT_BYTES:
        return None
    data = api.download(f"/repos/{repo}/actions/artifacts/{art['id']}/zip", MAX_ARTIFACT_BYTES)
    return parse_archive(data) if data else None


def _is_gate(run: dict) -> bool:
    return _stem(run.get("path")) in _gate_stems() and run.get("event") in ("pull_request", "push")


def _gate_rows(repo: str, run: dict, w: dict, jobs, a: dict | None) -> list[dict]:
    """pr_run and pr_check rows of one gate run."""
    attempt = int(run.get("run_attempt") or 1)
    base = {"repo": repo, "workflow": PR_GATE, "run_id": w["run_id"], "attempt": attempt, "pr_number": w["pr_number"],
            "event": w["event"], "started_at": w["started_at"], "commit": w["commit"], "run_url": w["run_url"]}
    # Mode and conclusion from the Actions API (the caller's outer job), never from the archive,
    # which the pull request could have written. The dashboard shows PASS only for a "Final
    # verdict" job that succeeded and an archive that says PASS in full mode.
    # A "Branch verdict" run (3.4.0, a pull request into a HARNESS_GATE_BRANCHES branch) runs the full
    # gate, so its archive says full; it is never the required check, so it is recorded as OTHER_BASE
    # (as gateproof does), never as PASS, and never as MISSING.
    api_mode, vjob = _gate_job(jobs)
    overall = a["overall"] if a else "MISSING"        # no readable archive: never a pass
    mode = api_mode if api_mode in ("full", "draft", "branch") else None
    if api_mode is None or (a and a["mode"] != ("full" if api_mode == "branch" else api_mode)):
        overall = "MISSING"                            # no outer job we know, or the archive disagrees
    elif api_mode == "branch":
        overall = "OTHER_BASE"
    conclusion = vjob.get("conclusion") if api_mode in ("full", "branch") else ("draft" if api_mode == "draft" else None)
    rows = [{"RecordType": PR_RUN, **base, "conclusion": conclusion, "duration_s": w["duration_s"],
             "billable_minutes": w["billable_minutes"], "overall": overall, "mode": mode,
             "warnings": a["warnings"] if a else None, "harness_version": a["harness_version"] if a else None}]
    if overall == "MISSING":
        return rows                                    # check rows only from an archive the API agrees with
    for c in (a or {}).get("checks", []):
        rows.append({"RecordType": PR_CHECK, **base, "check_id": c["check_id"], "outcome": c["outcome"],
                     "reason": c["reason"], "mode": mode})
    return rows


def _jobs(api, repo: str, run: dict):
    try:
        return list(pages(api, f"/repos/{repo}/actions/runs/{run['id']}/attempts/{int(run.get('run_attempt') or 1)}/jobs?per_page=100",
                          "jobs", max_pages=2))
    except CollectError:
        return None


def run_rows(api, repo: str, now: datetime) -> tuple[list[dict], list[str]]:
    """workflow_run rows, and pr_run and pr_check rows for pr-gate runs; plus notes. The last
    RECENT_HOURS first, gate runs before the others (newest first). When the call budget ends (ApiBudget), the runs not
    read yet get no row: their row from the previous night stands. Whether that is a gap (a problem
    that makes the marker ERROR) is decided by run_rows_checked."""
    rows, notes, _ = run_rows_checked(api, repo, now)
    return rows, notes


def run_rows_checked(api, repo: str, now: datetime) -> tuple[list[dict], list[str], str | None]:
    """run_rows plus the problem that makes the marker ERROR (None: complete enough)."""
    since_dt = now - timedelta(days=WINDOW_DAYS)
    since = since_dt.strftime("%Y-%m-%d")
    runs = list(pages(api, f"/repos/{repo}/actions/runs?status=completed&created=%3E%3D{since}&per_page=100",
                      "workflow_runs", max_pages=MAX_RUNS // 100 + 1))
    notes: list[str] = []
    runs.sort(key=lambda r: int(r.get("id") or 0), reverse=True)
    if len(runs) > MAX_RUNS:
        notes.append(f"workflow_run rows: the newest {MAX_RUNS} of {len(runs)} runs")
        runs = runs[:MAX_RUNS]
    own = os.environ.get("GITHUB_RUN_ID")
    runs = [r for r in runs if isinstance(r.get("id"), int) and str(r["id"]) != own]
    gate = [r for r in runs if _is_gate(r)]
    # The last RECENT_HOURS first (the previous night did not read them), gate runs before the
    # others in each part; newest first throughout.
    recent_cut = now - timedelta(hours=RECENT_HOURS)
    is_recent = lambda r: (_ts(r.get("created_at") or r.get("run_started_at")) or now) >= recent_cut  # noqa: E731
    order = sorted(runs, key=lambda r: (not is_recent(r), not _is_gate(r), -int(r["id"])))
    rows, done, archives = [], set(), 0
    index: dict[int, dict] = {}
    stop: ApiBudget | None = None
    listing_error = None
    try:
        if gate:
            try:
                index, complete = archive_index(api, repo, since_dt)
                if not complete:
                    notes.append(f"pr_run rows: only the newest {MAX_ARTIFACT_PAGES * 100} artifacts were listed")
            except CollectError as exc:      # every gate run then shows MISSING (never a pass), and the marker says why
                listing_error = f"gate run archives not read: {exc}"
        for run in order:
            jobs = _jobs(api, repo, run)
            w = workflow_run_row(repo, run, jobs)
            gate_rows: list[dict] = []
            if _is_gate(run):
                a = None
                if archives < MAX_ARCHIVES:
                    archives += 1
                    a = _archive(api, repo, index.get(run["id"]))
                elif archives == MAX_ARCHIVES:
                    archives += 1
                    notes.append(f"pr_run rows: archives read for the newest {MAX_ARCHIVES} pr-gate runs only")
                gate_rows = _gate_rows(repo, run, w, jobs, a)
            rows.append(w)
            rows.extend(gate_rows)
            done.add(run["id"])
    except ApiBudget as exc:
        stop = exc
    if stop is None:
        return rows, notes, listing_error
    left = [r for r in order if r["id"] not in done]
    recent = [r for r in left if is_recent(r)]
    if stop.reason == RATE_REASON or recent:
        text = "; ".join(x for x in (
            f"{stop}; {len(left)} runs not read, {len(recent)} of them from the last {RECENT_HOURS} hours (no row tonight)",
            listing_error) if x)
        # Out of budget on a busy repo is partial, not a failure: the rows read are kept (see _collect).
        return rows, notes, (Partial(text) if stop.reason == BUDGET_REASON and not listing_error else text)
    notes.append(f"{stop}; {len(left)} runs older than {RECENT_HOURS} hours not read again (read the night before)")
    return rows, notes, listing_error


# ------------------------------------------------------------------------------ send

def clean_row(row) -> dict | None:
    """A row as the sender passes it on: a collector RecordType, only its listed columns, each of
    its type. None for anything else (an artifact is never trusted to choose a RecordType)."""
    if not isinstance(row, dict) or row.get("RecordType") not in SEND_COLUMNS:
        return None
    rt = row["RecordType"]
    cols = SEND_COLUMNS[rt]
    out: dict = {"RecordType": rt}
    for k, typ in cols.items():
        v = row.get(k)
        if v is None:
            continue
        if typ == "dt":
            t = _ts(v) if isinstance(v, str) else None
            if t:
                out[k] = _iso(t)
        elif typ is int:
            if isinstance(v, int) and not isinstance(v, bool) and -2**31 <= v < 2**31:
                out[k] = v
        elif typ is str and isinstance(v, str):
            out[k] = v[:300]
    return out


def batches(rows: list[dict], limit: int | None = None) -> list[list[dict]]:
    limit = limit or MAX_BATCH_BYTES
    out, cur, size = [], [], 2
    for r in rows:
        n = len(json.dumps(r)) + 1
        if cur and size + n > limit:
            out.append(cur)
            cur, size = [], 2
        cur.append(r)
        size += n
    if cur:
        out.append(cur)
    return out


def read_rows(paths: list[Path]) -> list[dict]:
    rows = []
    for p in paths:
        for line in p.read_text(encoding="utf-8").splitlines()[:100_000]:
            try:
                r = clean_row(json.loads(line))
            except ValueError:
                r = None
            if r:
                rows.append(r)
    return rows


def send(rows: list[dict], env: dict, poster=None) -> tuple[int, str]:
    """(exit code, message). 0 sent or Azure not set up for this repo; 2 a batch failed."""
    from . import notify
    ok, why = notify.azure_configured(env, env.get("GITHUB_EVENT_NAME", ""))
    if not ok:
        return 0, f"collector rows not sent: Azure Monitor {why}"
    if notify.schema_level(env) < notify.MIN_SCHEMA:
        # An older workspace's rules and dashboards read other words (before 3.3.0): never
        # send to it quietly. A failure until setup.sh has redeployed and set the variable.
        return 2, f"collector rows not sent: {notify.schema_too_old(env)}"
    from .notify import AzureMonitorSink, http_post_json
    sent, failed = 0, []
    for chunk in batches(rows):
        sink = AzureMonitorSink(env["AZURE_MONITOR_DCR_ENDPOINT"], env["AZURE_MONITOR_DCR_ID"], env["AZURE_MONITOR_TOKEN"],
                                poster or http_post_json)
        for r in chunk:
            sink.add(r)
        d = sink.flush()
        if d.outcome == "sent":
            sent += len(chunk)
        else:
            failed.append(d.error or "error")
    if failed:
        return 2, f"collector rows: sent {sent} of {len(rows)}; {len(failed)} batch(es) failed ({', '.join(failed[:3])})"
    return 0, f"collector rows: sent {sent} to Azure Monitor"


def si_send(rows: list[dict], env: dict, poster=None, dropped: int = 0) -> tuple[int, str]:
    """Send self-improvement rows (plan 4.7, the audit rows; 3.9, the status row). (exit code, message):
    0 sent, nothing to send, or Azure not set up for this repo; 2 the workspace is below SI_SCHEMA (a
    named failure: redeploy core), a batch failed, or a row was not valid (the producers are harness code,
    so a bad row is a bug that must show; the valid rows are still sent)."""
    from . import notify
    note = f"; {dropped} row(s) not valid, not sent" if dropped else ""
    if not rows:
        return (2 if dropped else 0), f"self-improvement rows: nothing to send{note}"
    ok, why = notify.azure_configured(env, env.get("GITHUB_EVENT_NAME", ""))
    if not ok:
        return (2 if dropped else 0), f"self-improvement rows not sent: Azure Monitor {why}{note}"
    level = notify.schema_level(env)
    if level < SI_SCHEMA:
        return 2, (f"self-improvement rows not sent: HARNESS_AZURE_SCHEMA is {level}, these rows need {SI_SCHEMA}: redeploy "
                   "step core with harness/azure/setup.sh (it sets the variable after harness-core is deployed)")
    from .notify import AzureMonitorSink, http_post_json
    sent, failed = 0, []
    for chunk in batches(rows):
        sink = AzureMonitorSink(env["AZURE_MONITOR_DCR_ENDPOINT"], env["AZURE_MONITOR_DCR_ID"], env["AZURE_MONITOR_TOKEN"],
                                poster or http_post_json)
        for r in chunk:
            sink.add(r)
        d = sink.flush()
        if d.outcome == "sent":
            sent += len(chunk)
        else:
            failed.append(d.error or "error")
    if failed:
        return 2, (f"self-improvement rows: sent {sent} of {len(rows)}; {len(failed)} batch(es) failed "
                   f"({', '.join(failed[:3])}){note}")
    return (2 if dropped else 0), f"self-improvement rows: sent {sent} to Azure Monitor{note}"


# ------------------------------------------------------------------------------ CLI

def _write(out: Path, rows: list[dict]) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")


class Partial(str):
    """A problem that is a partial result, not a failure: the call budget ended before every run was
    read. The marker is WARN, a ::warning:: names what was left, and the job still passes."""


def _collect(name: str, fn, repo: str, out: Path) -> int:
    """fn returns (rows, notes) or (rows, notes, problem). A problem (the call budget or the rate
    limit ran out before the collection was complete) keeps the rows read so far and makes the
    marker ERROR with that reason: never a quiet gap."""
    try:
        got = fn()
        rows, notes, problem = (got[0], got[1], got[2] if len(got) > 2 else None)
    except ApiBudget as exc:
        _write(out, [marker(name, repo, "ERROR", 0, str(exc))])
        print(f"::error title=collector {name}::{exc}")
        return 2
    except (CollectError, tokens.TokenRejected) as exc:
        _write(out, [marker(name, repo, "ERROR", 0, str(exc))])
        print(f"::error title=collector {name}::{exc}")
        return 2
    except Exception as exc:  # anything unexpected: ERROR, never a quiet pass
        _write(out, [marker(name, repo, "ERROR", 0, f"{type(exc).__name__}: {exc}")])
        print(f"::error title=collector {name}::{type(exc).__name__}: {exc}")
        return 2
    for n in notes:
        print(f"::notice::{n}")
    if isinstance(problem, Partial):
        _write(out, rows + [marker(name, repo, "WARN", len(rows), "; ".join([str(problem)] + notes))])
        print(f"::warning title=collector {name}::{problem}")
        return 0
    if problem:
        _write(out, rows + [marker(name, repo, "ERROR", len(rows), "; ".join([problem] + notes))])
        print(f"::error title=collector {name}::{problem}")
        return 2
    _write(out, rows + [marker(name, repo, "PASS", len(rows), "; ".join(notes))])
    print(f"collector {name}: {len(rows)} rows")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="harnesslib.collect")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for c in ("prs", "runs"):
        s = sub.add_parser(c)
        s.add_argument("--out", required=True)
    s = sub.add_parser("send")
    s.add_argument("--rows", required=True, help="folder with the collectors' .jsonl files (downloaded artifacts)")
    s.add_argument("--result", action="append", default=[], help="<collector>=<job result>, e.g. prs=success")
    s = sub.add_parser("si-send", help="send self-improvement rows (self_improve_event, self_improve_status, self_improve_issue) "
                                       "to HarnessResults_CL")
    s.add_argument("--rows", nargs="+", required=True,
                   help="files or folders (*.jsonl, *.json): JSON lines of rows, or a JSON object with row or rows")
    a = ap.parse_args(argv)
    if a.cmd == "si-send":
        files: list[Path] = []
        for r in a.rows:
            p = Path(r)
            if p.is_dir():
                files += sorted(x for x in p.rglob("*") if x.suffix in (".jsonl", ".json") and x.is_file())
            elif p.is_file():
                files.append(p)
        rows, dropped = read_si_rows(files)
        code, msg = si_send(rows, dict(os.environ), dropped=dropped)
        print(msg if code == 0 else f"::error title=self-improvement rows::{msg}")
        return code
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    now = datetime.now(timezone.utc)
    if a.cmd in ("prs", "runs"):
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            print("::error::GITHUB_REPOSITORY is not set")
            return 2
        if a.cmd == "prs":
            api = Api(max_calls=PRS_MAX_CALLS)
            return _collect(SECURITY_PR, lambda: prs_checked(api, repo, now), repo, Path(a.out))
        api = Api(max_calls=RUNS_MAX_CALLS)
        return _collect(WORKFLOW_RUN, lambda: run_rows_checked(api, repo, now), repo, Path(a.out))
    files = sorted(Path(a.rows).rglob("*.jsonl")) if Path(a.rows).is_dir() else []
    rows = read_rows(files)
    sources = {r.get("source") for r in rows if r["RecordType"] == SNAPSHOT}
    # A collector job that failed before writing its marker still leaves one: "did not run" shows.
    for res in a.result:
        name, _, result = res.partition("=")
        source = {"prs": SECURITY_PR, "runs": WORKFLOW_RUN}.get(name)
        if source and source not in sources:
            rows.append(clean_row(marker(source, repo, "ERROR", 0, f"collector job {name}: {result or 'no result'}, no rows")))
    code, msg = send(rows, dict(os.environ))
    print(msg if code == 0 else f"::error title=collector send::{msg}")
    return code


if __name__ == "__main__":
    sys.exit(main())
