"""Nightly collectors for the dashboards (3.3.0): GitHub data the checks do not produce.

    python -m harnesslib.collect prs  --out harness-out/collect/prs.jsonl
    python -m harnesslib.collect runs --out harness-out/collect/runs.jsonl
    python -m harnesslib.collect send --rows DIR --result prs=success --result runs=failure

Three jobs of nightly-estate.yml run them (see that file for their permissions):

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
harness/azure/results/main.bicep read RecordType check or alert, or need a due date, which no
collector row carries (SEND_COLUMNS): none of them can fire on, or be kept quiet by, these rows.
The sender enforces both: a row of another type, or a column not listed for its type, is dropped.

Every collector writes one inbox_snapshot marker row (outcome PASS or INFRA), so "no rows" on the
dashboard is never the same as "did not run". A collector that could not read GitHub exits 2.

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

WINDOW_DAYS = 2            # runs and closed pull requests: two nights, so one missed night loses nothing
MAX_RUNS = 400             # workflow_run rows per night (newest first); a note says when more were left out
MAX_ARCHIVES = 100         # pr-gate archives read per night
MAX_ARTIFACT_BYTES = 50_000_000
MAX_VERDICT_BYTES = 2_000_000
MAX_CHECKS_PER_RUN = 100
MAX_HEAD_LOOKUPS = 100     # open Dependabot pull requests whose head verdict is looked up
MAX_BATCH_BYTES = 900_000  # one Logs Ingestion call takes at most 1 MB
PR_GATE = "pr-gate"
ARCHIVE_MEMBER = "archive/verdict.json"

OVERALLS = frozenset({"PASS", "FAIL", "INFRA", "CONFIG_ERROR", "DRAFT"})
OUTCOMES = frozenset({"PASS", "WARN", "BLOCK", "INFRA", "NOT_CONFIGURED", "NOT_RUN"})
CHECK_ID = re.compile(r"^[A-Z][A-Z0-9]{0,15}(-[A-Z0-9]{1,20}){0,4}$")
REASON = re.compile(r"^[a-z0-9_]{1,60}$")
VERSION = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}([-+][0-9A-Za-z.-]{1,40})?$")
REVIEW = frozenset({"APPROVED", "CHANGES_REQUESTED", "REVIEW_REQUIRED"})
CONCLUSIONS = {"success": "PASS", "failure": "FAIL", "cancelled": "CANCELLED", "timed_out": "FAIL",
               "skipped": "SKIPPED", "action_required": "WAITING", "neutral": "NEUTRAL", "stale": "STALE",
               "startup_failure": "FAIL"}
_PACKAGE = re.compile(r"(?:^|[\s:])(?:[Bb]ump|[Uu]pdate)\s+(\S{1,200})\s+from\s")


class CollectError(Exception):
    """GitHub could not be read: the collector reports INFRA and exits 2."""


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
    return {"RecordType": SNAPSHOT, "source": source, "repo": repo, "workflow": "nightly-estate",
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

    def __init__(self, token: str | None = None, opener=None, plain_opener=None):
        self.token = tokens.clean(token if token is not None else os.environ.get("GH_API_TOKEN") or os.environ.get("GITHUB_TOKEN"))
        if self.token and not tokens.header_safe(self.token):
            raise CollectError("the job token cannot be sent as a header")
        self.opener = opener or urllib.request.build_opener(_NoRedirect)
        self.plain = plain_opener or urllib.request.build_opener(_NoRedirect)
        self.calls = 0

    def _req(self, url: str, data: bytes | None = None, extra: dict | None = None) -> urllib.request.Request:
        h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "harness-collect",
             **({"Authorization": f"Bearer {self.token}"} if self.token else {}), **(extra or {})}
        return urllib.request.Request(url, data=data, headers=h, method="POST" if data else "GET")

    def get_page(self, path: str):
        """(status, JSON, next path or None)."""
        self.calls += 1
        try:
            with self.opener.open(self._req("https://api.github.com" + path), timeout=30) as r:
                m = _NEXT.search(r.headers.get("Link") or "")
                return r.status, json.loads(r.read().decode("utf-8")), (m.group(1) if m else None)
        except urllib.error.HTTPError as exc:
            return exc.code, None, None
        except (urllib.error.URLError, TimeoutError, ValueError):
            return 0, None, None

    def graphql(self, query: str, variables: dict):
        self.calls += 1
        body = json.dumps({"query": query, "variables": variables}).encode("utf-8")
        try:
            with self.opener.open(self._req("https://api.github.com/graphql", body, {"Content-Type": "application/json"}),
                                  timeout=30) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, None
        except (urllib.error.URLError, TimeoutError, ValueError):
            return 0, None

    def download(self, path: str, limit: int) -> bytes | None:
        """An artifact zip: the API answers 302 to a signed storage URL, fetched WITHOUT the token.
        None when it is missing, too big or not https."""
        self.calls += 1
        location = None
        try:
            with self.opener.open(self._req("https://api.github.com" + path), timeout=60) as r:
                return _read_capped(r, limit)
        except urllib.error.HTTPError as exc:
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
# archive. "Final verdict" is the required check; "Draft verdict" a draft run's; "verdict" a caller
# from before 3.3.0 (shown as OLD_CALLER: grey, never a pass, not a failure).
FINAL_CHECK, DRAFT_CHECK, OLD_CHECK = "Final verdict", "Draft verdict", "verdict"


def _gate_job(jobs) -> tuple[str | None, dict | None]:
    """(mode, job): "full", "draft" or "old" from exactly one recognised outer job; else (None, None)
    (none ran, or several: never trusted)."""
    named = {n: [j for j in jobs or [] if j.get("name") == n] for n in (FINAL_CHECK, DRAFT_CHECK, OLD_CHECK)}
    found = [(n, js) for n, js in named.items() if js]
    if len(found) != 1 or len(found[0][1]) != 1:
        return None, None
    name, (job,) = found[0]
    return {FINAL_CHECK: "full", DRAFT_CHECK: "draft", OLD_CHECK: "old"}[name], job


def _verdict_on_head(api, repo: str, sha: str) -> str:
    """The "Final verdict" job's conclusion on the newest pr-gate run for this commit (the required
    check), from the Actions API (actions: read; checks: read is not granted to the nightly).
    NONE: no pr-gate run for the commit; RUNNING: not finished; DRAFT: a draft run; OLD_CALLER: a
    caller from before 3.3.0; MISSING: no outer gate job we recognise (never the run's conclusion)."""
    status, body, _ = api.get_page(f"/repos/{repo}/actions/runs?head_sha={sha}&per_page=50")
    if status != 200 or not isinstance(body, dict):
        return "UNKNOWN"
    gate = [r for r in body.get("workflow_runs") or [] if isinstance(r, dict) and _stem(r.get("path")) == PR_GATE]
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
    if mode == "old":
        return "OLD_CALLER"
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
    reviews = _review_decisions(api, repo) if open_prs else {}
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
            verdict = _verdict_on_head(api, repo, sha) if sha and i < MAX_HEAD_LOOKUPS else "UNKNOWN"
        else:
            end = merged or closed_at
            age = max(0, (end - opened).days) if (end and opened) else None
            verdict = None
        title = str(p.get("title") or "")
        rows.append({"RecordType": SECURITY_PR, "repo": repo, "workflow": "nightly-estate", "run_id": run_id, "pr_number": num,
                     "title": title[:200], "update_group": V.pr_group(p) or None, "package": _package(title),
                     "age_days": age, "opened_at": _iso(opened), "merged_at": _iso(merged),
                     "pr_status": "open" if is_open else ("merged" if merged else "closed"),
                     "conclusion": verdict, "pr_state": reviews.get(num, "UNKNOWN") if is_open else None,
                     "url": p.get("html_url"), "commit": sha or None})
    return rows


# ------------------------------------------------------------------------------ workflow runs

def _stem(path) -> str:
    name = str(path or "").rsplit("/", 1)[-1]
    return re.sub(r"\.ya?ml$", "", name)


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
            "workflow": _stem(run.get("path")), "workflow_file": str(run.get("path") or "")[:200] or None,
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


def _archive(api, repo: str, run_id) -> dict | None:
    name = f"harness-run-pr-gate-{run_id}"
    try:
        arts = [a for a in pages(api, f"/repos/{repo}/actions/runs/{run_id}/artifacts?name={name}&per_page=10",
                                 "artifacts", max_pages=1) if a.get("name") == name and not a.get("expired")]
    except CollectError:
        return None
    if not arts:
        return None
    art = max(arts, key=lambda a: int(a.get("id") or 0))
    if int(art.get("size_in_bytes") or 0) > MAX_ARTIFACT_BYTES or not isinstance(art.get("id"), int):
        return None
    data = api.download(f"/repos/{repo}/actions/artifacts/{art['id']}/zip", MAX_ARTIFACT_BYTES)
    return parse_archive(data) if data else None


def run_rows(api, repo: str, now: datetime) -> tuple[list[dict], list[str]]:
    """workflow_run rows, and pr_run and pr_check rows for pr-gate runs; plus notes."""
    since = (now - timedelta(days=WINDOW_DAYS)).strftime("%Y-%m-%d")
    runs = list(pages(api, f"/repos/{repo}/actions/runs?status=completed&created=%3E%3D{since}&per_page=100",
                      "workflow_runs", max_pages=MAX_RUNS // 100 + 1))
    notes = []
    runs.sort(key=lambda r: int(r.get("id") or 0), reverse=True)
    if len(runs) > MAX_RUNS:
        notes.append(f"workflow_run rows: the newest {MAX_RUNS} of {len(runs)} runs")
        runs = runs[:MAX_RUNS]
    own = os.environ.get("GITHUB_RUN_ID")
    rows, archives = [], 0
    for run in runs:
        if not isinstance(run.get("id"), int) or str(run["id"]) == own:
            continue
        attempt = int(run.get("run_attempt") or 1)
        try:
            jobs = list(pages(api, f"/repos/{repo}/actions/runs/{run['id']}/attempts/{attempt}/jobs?per_page=100",
                              "jobs", max_pages=2))
        except CollectError:
            jobs = None
        w = workflow_run_row(repo, run, jobs)
        rows.append(w)
        if w["workflow"] != PR_GATE or run.get("event") not in ("pull_request", "push"):
            continue
        a = None
        if archives < MAX_ARCHIVES:
            archives += 1
            a = _archive(api, repo, run["id"])
        elif archives == MAX_ARCHIVES:
            archives += 1
            notes.append(f"pr_run rows: archives read for the newest {MAX_ARCHIVES} pr-gate runs only")
        base = {"repo": repo, "workflow": PR_GATE, "run_id": w["run_id"], "attempt": attempt, "pr_number": w["pr_number"],
                "event": w["event"], "started_at": w["started_at"], "commit": w["commit"], "run_url": w["run_url"]}
        # Mode and conclusion from the Actions API (the caller's outer job), never from the archive,
        # which the pull request could have written. The dashboard shows PASS only for a "Final
        # verdict" job that succeeded and an archive that says PASS in full mode.
        api_mode, vjob = _gate_job(jobs)
        overall = a["overall"] if a else "MISSING"        # no readable archive: never a pass
        mode = api_mode if api_mode in ("full", "draft") else None
        if api_mode == "old":
            overall = "OLD_CALLER"
        elif api_mode is None or (a and a["mode"] != api_mode):
            overall = "MISSING"                            # no outer job we know, or the archive disagrees
        conclusion = vjob.get("conclusion") if api_mode == "full" else ("draft" if api_mode == "draft" else None)
        rows.append({"RecordType": PR_RUN, **base, "conclusion": conclusion, "duration_s": w["duration_s"],
                     "billable_minutes": w["billable_minutes"], "overall": overall, "mode": mode,
                     "warnings": a["warnings"] if a else None, "harness_version": a["harness_version"] if a else None})
        if overall in ("MISSING", "OLD_CALLER"):
            continue                                       # check rows only from an archive the API agrees with
        for c in (a or {}).get("checks", []):
            rows.append({"RecordType": PR_CHECK, **base, "check_id": c["check_id"], "outcome": c["outcome"],
                         "reason": c["reason"], "mode": mode})
    return rows, notes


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
    if notify.schema_level(env) < 2:
        return 0, "collector rows not sent: HARNESS_AZURE_SCHEMA is below 2 (run harness/azure/setup.sh)"
    ok, why = notify.azure_configured(env, env.get("GITHUB_EVENT_NAME", ""))
    if not ok:
        return 0, f"collector rows not sent: Azure Monitor {why}"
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


# ------------------------------------------------------------------------------ CLI

def _write(out: Path, rows: list[dict]) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")


def _collect(name: str, fn, repo: str, out: Path) -> int:
    try:
        rows, notes = fn()
    except (CollectError, tokens.TokenRejected) as exc:
        _write(out, [marker(name, repo, "INFRA", 0, str(exc))])
        print(f"::error title=collector {name}::{exc}")
        return 2
    except Exception as exc:  # anything unexpected: INFRA, never a quiet pass
        _write(out, [marker(name, repo, "INFRA", 0, f"{type(exc).__name__}: {exc}")])
        print(f"::error title=collector {name}::{type(exc).__name__}: {exc}")
        return 2
    for n in notes:
        print(f"::notice::{n}")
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
    a = ap.parse_args(argv)
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    now = datetime.now(timezone.utc)
    if a.cmd in ("prs", "runs"):
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            print("::error::GITHUB_REPOSITORY is not set")
            return 2
        api = Api()
        if a.cmd == "prs":
            return _collect(SECURITY_PR, lambda: (security_pr_rows(api, repo, now), []), repo, Path(a.out))
        return _collect(WORKFLOW_RUN, lambda: run_rows(api, repo, now), repo, Path(a.out))
    files = sorted(Path(a.rows).rglob("*.jsonl")) if Path(a.rows).is_dir() else []
    rows = read_rows(files)
    sources = {r.get("source") for r in rows if r["RecordType"] == SNAPSHOT}
    # A collector job that failed before writing its marker still leaves one: "did not run" shows.
    for res in a.result:
        name, _, result = res.partition("=")
        source = {"prs": SECURITY_PR, "runs": WORKFLOW_RUN}.get(name)
        if source and source not in sources:
            rows.append(clean_row(marker(source, repo, "INFRA", 0, f"collector job {name}: {result or 'no result'}, no rows")))
    code, msg = send(rows, dict(os.environ))
    print(msg if code == 0 else f"::error title=collector send::{msg}")
    return code


if __name__ == "__main__":
    sys.exit(main())
