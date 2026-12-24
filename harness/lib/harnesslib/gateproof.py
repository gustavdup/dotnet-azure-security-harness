"""GH-GATEPROOF: every merge and every main commit had a real gate run (3.3.1, G1, F-NEW-1, F-NEW-2).

The required check "Final verdict" is a name. Any workflow with `checks: write` can post a check
of that name, and a workflow on another branch is not in the pull request's diff, so WF-01 and the
CODEOWNERS floor never see it. It counts whenever the real check is absent: the head commit says
`[skip ci]`, the gate run was cancelled or deleted, or the fake lands before the real one exists
(harness/README.md, required check trust). A merge or squash commit with `[skip ci]` likewise
starts no push run on the default branch, so the main-branch alert rules never see it.

This nightly check reads the Actions API (actions: read, contents: read, pull-requests: read; the
nightly's job token has all three), never the check list, so a posted check proves nothing here:

- Every pull request merged into the default branch in the window: the newest pr-gate run
  (event pull_request) for its head commit must have exactly one outer job "Final verdict" that
  succeeded. None (no run, a draft run only, a red or cancelled run, no "Final verdict" job) is
  FAIL final_verdict_not_from_gate: the green check that let it merge did not come from the gate,
  or an administrator merged past a red one. A run counts only when it was made for a pull request
  into the default branch (3.3.1 F-03): a run whose pull_requests field names another base branch,
  or one created before the pull request's last base change (issue event base_ref_changed), is left
  out, because a pull_request run takes its workflow file from the base branch and another branch
  is not protected. Only such runs is FAIL final_verdict_not_from_gate too.
  4.0.0-beta.5 (TODO 41, 42): only runs on the pull request's own head branch and head repository
  count (another branch or a fork at the same commit proves nothing). The run's pull_requests field
  lists the pull requests open NOW from that head, not the one the run was made for, so it can only
  leave a run out when it names the merged pull request itself with another base (a hotfix head that
  also has an open pull request into develop keeps its real run). Since nothing in a run says which
  base branch's workflow file it ran, the run that decides PASS must be older than every other pull
  request from the same head into a branch other than the default (pulls?head=, created_at; one now
  into the default branch counts when it ever changed base). Such a pull request's runs, from a
  workflow file nobody protects, could carry a fake "Final verdict" that looks exactly like the real
  one, and a closed pull request can still start runs (closed, labeled, edited), so its close time
  bounds nothing. Otherwise FAIL final_verdict_not_from_gate, naming that pull request.
- Every update of the default branch in the window (the repository activity list: push, force
  push, pull request merge, merge queue merge; its `after` commit) must have a pr-gate push run on
  that branch, any conclusion (a red one is the main-verdict-failed alert's business). None is FAIL
  main_commit_without_gate_run. One exception: a pull request merge made by auto-merge that the
  job token armed (actor github-actions[bot]) starts no workflow at all (GitHub does not start
  runs for events of the job token), so its push run is never there; it passes when that pull
  request's own head has a real green "Final verdict", and the detail notes it.
- 4.0.0-beta.5 (FR12-3): in a product repo, a harness pin on the default branch older (by its version
  comment) than before the window's first update is named in the detail as a warning; it changes no
  status (the pin check and WF-01 refuse a downgrade at pull request time).
- A window with nothing merged and nothing pushed is PASS 1 of 1 (the window was read; 3.3.1 F-02).
- A run that has not finished yet counts as present; updates from the last SETTLE_MINUTES are left
  for the next night.
- Anything GitHub does not answer (an HTTP error, an unexpected body, more than MAX_ITEMS in the
  window, a list longer than MAX_PAGES pages) is ERROR github_api_error, never a pass. A FAIL wins over it and says "also ERROR".

The harness repo's own gate is gate.yml (collect._gate_stems). The gate workflow is matched by its
file path, never by its display name.

    python -m harnesslib.gateproof [--days 2]

Locked (policy.LOCKED): rollout.yml can never make it warn.
"""
from __future__ import annotations

import argparse
import os
import sys
import urllib.parse
from datetime import datetime, timedelta, timezone

from . import collect
from .scanners import Outcome

CHECK_ID = "GH-GATEPROOF"
WINDOW_DAYS = 2            # two nights, so one missed night loses nothing (as the collector)
SETTLE_MINUTES = 15        # updates this new may not have their run listed yet: next night
MAX_ITEMS = 150            # merged pull requests, and default-branch updates, per night (4 or more calls a pull request)
MAX_PAGES = 10
UPDATE_TYPES = ("push", "force_push", "pr_merge", "merge_queue_merge")
JOB_TOKEN_ACTOR = "github-actions[bot]"
FINAL = collect.FINAL_CHECK


class Unreadable(Exception):
    """A GitHub answer the check cannot use: ERROR, never PASS."""


def _ts(s) -> datetime | None:
    return collect._ts(s)


def _pages(get_page, path: str, key: str | None = None):
    """Every item of a GitHub list (Link pagination), at most MAX_PAGES pages. A list with more pages
    than that is Unreadable (3.3.1 F-05): the items not read may be the ones that matter. A caller that
    has what it needs stops reading early and never gets here."""
    n, first = 0, path.split("?")[0]
    while path and n < MAX_PAGES:
        status, body, nxt = get_page(path)
        items = body.get(key) if (key and isinstance(body, dict)) else body
        if status != 200 or not isinstance(items, list):
            raise Unreadable(f"GET {path.split('?')[0]}: HTTP {status}")
        yield from (i for i in items if isinstance(i, dict))
        path, n = nxt, n + 1
    if path:
        raise Unreadable(f"GET {first}: more than {MAX_PAGES} pages (the page cap); the rest of the list was not read")


def _gate_runs(get_page, repo: str, sha: str, event: str) -> list[dict]:
    """The gate's runs for one commit and event, newest first."""
    q = urllib.parse.urlencode({"head_sha": sha, "event": event, "per_page": 100})
    status, body, _ = get_page(f"/repos/{repo}/actions/runs?{q}")
    if status != 200 or not isinstance(body, dict) or not isinstance(body.get("workflow_runs"), list):
        raise Unreadable(f"runs of {sha[:12]}: HTTP {status}")
    runs = [r for r in body["workflow_runs"] if isinstance(r, dict) and r.get("event") == event
            and r.get("head_sha") == sha and collect._stem(r.get("path")) in collect._gate_stems()]
    return sorted(runs, key=lambda r: (int(r.get("id") or 0), int(r.get("run_attempt") or 1)), reverse=True)


def _for_other_base(run: dict, branch: str, number) -> bool:
    """The run says it was made for a pull request into another branch (3.3.1 F-03). GitHub fills
    pull_requests with the pull requests open now from the run's head (empty after the merge), not
    the one the run was made for. So only an entry naming the merged pull request itself counts: an
    entry for another open pull request from the same head (a hotfix head with a pull request into
    develop, TODO 42) says nothing about this run. That other pull request is judged by its creation
    time instead (_sibling_before)."""
    prs = [p for p in (run.get("pull_requests") or []) if isinstance(p, dict)]
    mine = [p for p in prs if number is None or p.get("number") == number]
    return bool(mine) and not any(str((p.get("base") or {}).get("ref") or "") == branch for p in mine)


def _head_of(pr: dict) -> tuple[str, str, str]:
    """(head ref, head repository, head label) of a pull request; Unreadable when GitHub left one out
    (a head repository deleted after the merge included: its runs cannot be matched)."""
    head = pr.get("head") if isinstance(pr.get("head"), dict) else {}
    ref = str(head.get("ref") or "")
    full = str((head.get("repo") or {}).get("full_name") or "") if isinstance(head.get("repo"), dict) else ""
    label = str(head.get("label") or "") or (f"{full.split('/')[0]}:{ref}" if full and ref else "")
    if not ref or not full or ":" not in label:
        raise Unreadable(f"#{pr.get('number')}: no head branch or head repository")
    return ref, full, label


def _on_head(run: dict, ref: str, full: str) -> bool:
    """The run was made on the pull request's own head branch in its own head repository (TODO 41).
    A run on another branch, or a fork's branch of the same name, at the same commit proves nothing."""
    repo = run.get("head_repository")
    return (run.get("head_branch") == ref and isinstance(repo, dict)
            and str(repo.get("full_name") or "").lower() == full.lower())


def _siblings(get_page, repo: str, label: str, number, branch: str) -> list[dict]:
    """The other pull requests from the same head (any state) that are, or ever were, into a branch
    other than `branch`: one into `branch` now counts when it ever changed base (base_ref_changed),
    since it may have run another branch's workflow file in between."""
    q = urllib.parse.urlencode({"state": "all", "head": label, "per_page": 100})
    out = []
    for p in _pages(get_page, f"/repos/{repo}/pulls?{q}"):
        if p.get("number") == number or str((p.get("head") or {}).get("label") or label) != label:
            continue
        if str((p.get("base") or {}).get("ref") or "") != branch or _last_retarget(get_page, repo, p.get("number")) is not None:
            out.append(p)
    return out


def _sibling_before(siblings: list[dict], run: dict) -> dict | None:
    """The first other pull request from the same head that existed when the run was made (created
    at or before it). Its close time bounds nothing: a closed pull request still starts runs (closed,
    labeled, edited). A run or pull request without a creation time is taken as overlapping: never a
    pass on a guess."""
    at = _ts(run.get("created_at"))
    for p in siblings:
        opened = _ts(p.get("created_at"))
        if at is None or opened is None or opened <= at:
            return p
    return None


def _last_retarget(get_page, repo: str, number) -> datetime | None:
    """When the pull request's base branch last changed (issue event base_ref_changed), or None."""
    last = None
    for e in _pages(get_page, f"/repos/{repo}/issues/{number}/events?per_page=100"):
        if e.get("event") == "base_ref_changed":
            at = _ts(e.get("created_at"))
            if at is None:
                raise Unreadable(f"events of #{number}: a base change without a time")
            last = at if last is None or at > last else last
    return last


def head_verdict(get_page, repo: str, sha: str, branch: str | None = None, number=None, pr: dict | None = None,
                 why: list[str] | None = None) -> str:
    """The real "Final verdict" of a pull request head, from the Actions jobs of its newest gate run:
    PASS, or what it was instead (NONE no gate run, OTHER_BASE only runs for another base branch,
    RUNNING, DRAFT, MISSING no outer job we know, FAIL, CANCELLED, ...).

    With branch and number (the nightly): a run counts only when it was made for a pull request into
    `branch` (3.3.1 F-03). On a pull_request event GitHub takes the workflow file from the base
    branch, and a branch other than the default branch is not protected, so a run made while the
    pull request targeted another branch (then retargeted to the default branch, which starts no run)
    proves nothing. Such a run is left out when its pull_requests field names another base, or when
    it was created before the pull request's last base change.

    With pr as well (the nightly, 4.0.0-beta.5 TODO 41 and 42): only runs on the pull request's own
    head branch and repository count, and a PASS needs its deciding run older than every other pull
    request from that head into another branch (SIBLING; `why` gets that pull request)."""
    runs = _gate_runs(get_page, repo, sha, "pull_request")
    if not runs:
        return "NONE"
    head = _head_of(pr) if (branch is not None and pr is not None) else None
    if branch is not None:
        found = len(runs)
        if head is not None:
            runs = [r for r in runs if _on_head(r, head[0], head[1])]
            if not runs:
                return "OTHER_HEAD"
        runs = [r for r in runs if not _for_other_base(r, branch, number)]
        if number is not None and runs:
            moved = _last_retarget(get_page, repo, number)
            if moved is not None:
                # A run with no creation time cannot be placed after the change: left out.
                runs = [r for r in runs if (_ts(r.get("created_at")) or moved) > moved]
        if not runs:
            return "OTHER_BASE" if found else "NONE"
    # Since 3.4.0 a pull request into any branch starts a gate run, so one head can have a run for a
    # pull request into another branch next to the one into this branch, and the other one can be
    # newer (3.4.0 S11). That run reports "Branch verdict" (a listed base) or "Draft verdict" (the
    # light check on any other base). Only a run whose outer job is "Final verdict" decides: the
    # newest such run among the next few; when none has one, the newest run's verdict stands.
    first = None
    for run in runs[:MAX_BRANCH_SKIP + 1]:
        verdict = _run_verdict(get_page, repo, run)
        if first is None:
            first = verdict
        if verdict not in NOT_FINAL:
            if verdict == "PASS" and head is not None:
                other = _sibling_before(_siblings(get_page, repo, head[2], number, branch), run)
                if other is not None:
                    if why is not None:
                        why.append(f"#{other.get('number')} into {(other.get('base') or {}).get('ref')}")
                    return "SIBLING"
            return verdict
    return first


# Outer jobs other than "Final verdict" ("Draft verdict", "Branch verdict"): passed over.
NOT_FINAL = ("DRAFT", "OTHER_BASE")


MAX_BRANCH_SKIP = 4


def _run_verdict(get_page, repo: str, run: dict) -> str:
    if run.get("status") != "completed":
        return "RUNNING"
    attempt = int(run.get("run_attempt") or 1)
    jobs = list(_pages(get_page, f"/repos/{repo}/actions/runs/{run['id']}/attempts/{attempt}/jobs?per_page=100", "jobs"))
    mode, job = collect._gate_job(jobs)
    if mode == "draft":
        return "DRAFT"
    if mode == "branch":
        return "OTHER_BASE"   # 3.4.0 "Branch verdict": a run for another base branch proves nothing here
    if job is None:
        return "MISSING"
    return collect.CONCLUSIONS.get(str(job.get("conclusion")), "UNKNOWN")


def _push_run(get_page, repo: str, sha: str, branch: str) -> bool:
    return any(r.get("head_branch") == branch for r in _gate_runs(get_page, repo, sha, "push"))


def push_run_shas(get_page, repo: str, branch: str, since: datetime) -> tuple[set[str], bool]:
    """(commits with a gate push run on branch created since `since`, complete). One listing instead
    of a lookup per commit (the job token has 1000 calls an hour for the whole nightly). complete is
    False when the list was longer than MAX_PAGES pages: the commits not found are then looked up
    one by one."""
    q = urllib.parse.urlencode({"event": "push", "branch": branch, "created": f">={since:%Y-%m-%d}", "per_page": 100})
    path, n, shas = f"/repos/{repo}/actions/runs?{q}", 0, set()
    while path and n < MAX_PAGES:
        status, body, path = get_page(path)
        if status != 200 or not isinstance(body, dict) or not isinstance(body.get("workflow_runs"), list):
            raise Unreadable(f"push runs of {branch}: HTTP {status}")
        shas |= {str(r.get("head_sha")) for r in body["workflow_runs"] if isinstance(r, dict) and r.get("event") == "push"
                 and r.get("head_branch") == branch and collect._stem(r.get("path")) in collect._gate_stems()}
        n += 1
    return shas, not path


WHY = {"NONE": "no gate run",
       "OTHER_BASE": "its only gate runs were made for another base branch (the pull request was retargeted after them)",
       "OTHER_HEAD": "its only gate runs on that commit were made on another branch or repository",
       "SIBLING": ("its deciding gate run was made after another pull request from the same head into a branch "
                   "other than the default was opened, and that pull request's runs take their workflow file from "
                   "a branch nobody protects, so the green verdict may be its"),
       "RUNNING": "gate still running", "DRAFT": "a draft run only, never the full gate",
       "MISSING": f"no '{FINAL}' job in the gate run", "FAIL": f"the gate's '{FINAL}' failed",
       "CANCELLED": "the gate run was cancelled", "SKIPPED": f"the gate's '{FINAL}' was skipped"}


def pin_moved_back(get_page, repo: str, updates: list[dict], source: str) -> str:
    """4.0.0-beta.5 (FR12-3), a warning in the detail only: a harness pin on the default branch older,
    by its version comment, than before the window's first update (the oldest `before` against the
    newest `after`; two commits, read through the git database API). '' when none; a note when they
    cannot be read (the pin check and WF-01 are what refuse a downgrade; this only makes one visible)."""
    if not source or not updates:
        return ""
    newest, oldest = str(updates[0].get("after") or ""), str(updates[-1].get("before") or "")
    if len(newest) != 40 or len(oldest) != 40 or newest == oldest:
        return ""
    from . import guards, pincheck

    def get(path):
        status, body, _ = get_page(path)
        return status, body
    try:
        after, before = pincheck.workflow_files(get, repo, newest), pincheck.workflow_files(get, repo, oldest)
    except pincheck.CheckFailed as exc:
        return f"pin warning: the workflows could not be read ({exc})"
    probs = guards.pin_downgrade_problems(after, before, source)
    return ("warning, a harness pin moved back: " + "; ".join(str(p) for p in probs[:2])) if probs else ""


def check(get_page, repo: str, now: datetime, days: int = WINDOW_DAYS, source: str = "") -> Outcome:
    """get_page(path) -> (status, JSON, next path or None). source: the harness source (a product repo),
    for the pin warning."""
    cutoff = now - timedelta(days=days)
    settled = now - timedelta(minutes=SETTLE_MINUTES)
    notes: list[str] = []
    try:
        status, info, _ = get_page(f"/repos/{repo}")
        branch = info.get("default_branch") if status == 200 and isinstance(info, dict) else None
        if not branch:
            raise Unreadable(f"repository: HTTP {status}")
        # Pull requests merged into the default branch in the window (updated_at >= merged_at, so
        # the first page older than the window ends the list).
        merged: list[dict] = []
        q = urllib.parse.urlencode({"state": "closed", "base": branch, "sort": "updated", "direction": "desc", "per_page": 100})
        for p in _pages(get_page, f"/repos/{repo}/pulls?{q}"):
            if (_ts(p.get("updated_at")) or now) < cutoff:
                break
            at = _ts(p.get("merged_at"))
            if at and cutoff <= at <= settled:
                merged.append(p)
        # Updates of the default branch in the window, newest first.
        updates: list[dict] = []
        q = urllib.parse.urlencode({"ref": f"refs/heads/{branch}", "direction": "desc", "per_page": 100})
        for a in _pages(get_page, f"/repos/{repo}/activity?{q}"):
            at = _ts(a.get("timestamp"))
            if at is None:
                raise Unreadable("activity: an entry without a timestamp")
            if at < cutoff:
                break
            if a.get("activity_type") in UPDATE_TYPES and at <= settled:
                updates.append(a)
        if len(merged) > MAX_ITEMS or len(updates) > MAX_ITEMS:
            raise Unreadable(f"{len(merged)} merged pull requests and {len(updates)} updates of {branch} in {days} days; "
                             f"at most {MAX_ITEMS} of each are checked a night")
    except Unreadable as exc:
        return Outcome("ERROR", "github_api_error", detail=f"{exc}. The gate runs could not be checked; never a pass")

    infra: list[str] = []
    not_from_gate: list[str] = []
    no_run: list[str] = []
    green_heads: dict[str, bool] = {}   # merge commit -> its pull request head had a real green verdict
    checked = 0
    for p in merged:
        sha = str((p.get("head") or {}).get("sha") or "")
        num = p.get("number")
        if not sha:
            infra.append(f"pull request #{num}: no head commit")
            continue
        why: list[str] = []
        try:
            v = head_verdict(get_page, repo, sha, branch, num, p, why)
        except Unreadable as exc:
            infra.append(f"pull request #{num}: {exc}")
            continue
        checked += 1
        if p.get("merge_commit_sha"):
            green_heads[str(p["merge_commit_sha"])] = v == "PASS"
        if v == "PASS":
            continue
        if v == "RUNNING":
            notes.append(f"#{num} merged while its gate run was still running; checked again next night")
            continue
        not_from_gate.append(f"#{num} head {sha[:12]} merged {str(p.get('merged_at'))[:16]}: {WHY.get(v, v.lower())}"
                             + (f" ({why[0]})" if why else ""))
    try:
        with_run, complete = push_run_shas(get_page, repo, branch, cutoff - timedelta(days=1)) if updates else (set(), True)
    except Unreadable as exc:
        infra.append(str(exc))
        updates, with_run, complete = [], set(), True
    for a in updates:
        sha = str(a.get("after") or "")
        if not sha:
            infra.append("activity: an update without its commit")
            continue
        try:
            ok = sha in with_run or (not complete and _push_run(get_page, repo, sha, branch))
        except Unreadable as exc:
            infra.append(f"{branch} {sha[:12]}: {exc}")
            continue
        checked += 1
        if ok:
            continue
        actor = str((a.get("actor") or {}).get("login") or "?")
        kind = str(a.get("activity_type"))
        if kind == "pr_merge" and actor == JOB_TOKEN_ACTOR and green_heads.get(sha):
            notes.append(f"{branch} {sha[:12]}: merged by auto-merge armed with the job token (GitHub starts no run for "
                         "it); its pull request head had a real green verdict")
            continue
        no_run.append(f"{branch} {sha[:12]} ({kind.replace('_', ' ')} by {actor}, {str(a.get('timestamp'))[:16]})")
    moved = pin_moved_back(get_page, repo, updates, source)
    if moved:
        notes.insert(0, moved)
    total = checked + len(infra)
    head = f"{len(merged)} merged pull requests and {len(updates)} updates of {branch} in the last {days} days"
    tail = ("; " + "; ".join(notes[:3])) if notes else ""
    if not_from_gate or no_run:
        parts = []
        if not_from_gate:
            parts.append(f"merged without a real '{FINAL}' from the gate: " + "; ".join(not_from_gate[:4]))
        if no_run:
            parts.append(f"no gate run on {branch}: " + "; ".join(no_run[:4]))
        reason = "final_verdict_not_from_gate" if not_from_gate else "main_commit_without_gate_run"
        detail = ". ".join(parts) + f". {head}{tail}" + (f" (also ERROR: {'; '.join(infra[:3])})" if infra else "")
        bad = len(not_from_gate) + len(no_run)
        return Outcome("FAIL", reason, total - bad - len(infra), total, new_findings=bad, detail=detail,
                       findings=[{"file": None, "line": None, "rule": "final_verdict_not_from_gate", "message": m}
                                 for m in not_from_gate]
                       + [{"file": None, "line": None, "rule": "main_commit_without_gate_run", "message": m} for m in no_run])
    if infra:
        return Outcome("ERROR", "github_api_error", detail=("; ".join(infra[:4]) + f". {head}")[:400])
    if checked == 0:
        # A quiet window (3.3.1 F-02): nothing merged or pushed. Both listings were read, so the window
        # itself is the one thing checked: PASS 1 of 1 (result.finish refuses a PASS of 0 of 0).
        return Outcome("PASS", "ok", 1, 1, detail=f"nothing merged into or pushed to {branch} in the last {days} days{tail}")
    return Outcome("PASS", "ok", checked, checked, detail=f"{head}: each had a real gate run{tail}")


def main(argv=None) -> int:
    """python -m harnesslib.gateproof [--days N]: one GH-GATEPROOF run (job token, GH_API_TOKEN)."""
    from . import __main__ as M

    ap = argparse.ArgumentParser(prog="harnesslib.gateproof")
    ap.add_argument("--days", type=int, default=WINDOW_DAYS, help=f"look back this many days (default {WINDOW_DAYS})")
    a = ap.parse_args(argv)
    if not 1 <= a.days <= 30:
        ap.error("--days must be 1 to 30")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    from . import paths
    source = "" if paths.is_central() else paths.source()
    return M._with_start(CHECK_ID, lambda: check(M.gh_get_page, repo, datetime.now(timezone.utc), a.days, source))


if __name__ == "__main__":
    sys.exit(main())
