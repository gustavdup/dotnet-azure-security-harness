"""fakegh routes of group C1: workflow runs and jobs (the gate runs the controller judges), and
re-running a run. State: fake.repo(name)["actions"] = {"runs": {id: run}, "jobs": {id: [job]}}.

add_run() is a helper for tests and plants (not a route): it records one run the way GitHub
reports it (head_sha, head_branch, path, event, status, conclusion, run_attempt, times)."""
from __future__ import annotations

R = "/repos/{owner}/{repo}"


def _actions(f, p):
    name = f"{p['owner']}/{p['repo']}"
    if name not in f.state["repos"]:
        return None
    return f.state["repos"][name].setdefault("actions", {"runs": {}, "jobs": {}})


def add_run(fake, repo: str, head_sha: str, head_branch: str, conclusion: str | None = "success",
            path: str = ".github/workflows/pr-gate.yml", event: str = "pull_request", minutes: int = 10,
            pr_number: int | None = None, jobs: list | None = None, run_attempt: int = 1) -> dict:
    """Record a finished (or, with conclusion None, running) run; returns it."""
    from datetime import datetime, timedelta, timezone
    a = fake.repo(repo).setdefault("actions", {"runs": {}, "jobs": {}})
    rid = fake.new_id()
    start = datetime.strptime(fake.now(), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    end = (start + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    run = {"id": rid, "name": "Security gate", "path": path, "head_sha": head_sha, "head_branch": head_branch,
           "event": event, "status": "completed" if conclusion is not None else "in_progress", "conclusion": conclusion,
           "run_attempt": run_attempt, "created_at": fake.now(), "run_started_at": fake.now(), "updated_at": end,
           "pull_requests": [{"number": pr_number}] if pr_number else []}
    a["runs"][str(rid)] = run
    a["jobs"][str(rid)] = list(jobs or [])
    fake.tick(60)
    return run


def list_runs(f, p, body, q):
    a = _actions(f, p)
    if a is None:
        return 404, {"message": "Not Found"}
    runs = sorted(a["runs"].values(), key=lambda r: -int(r["id"]))
    for k in ("head_sha", "event", "status"):
        if q.get(k):
            runs = [r for r in runs if r.get(k) == q[k] or (k == "status" and r.get("conclusion") == q[k])]
    if q.get("branch"):
        runs = [r for r in runs if r.get("head_branch") == q["branch"]]
    page, per = int(q.get("page", 1)), int(q.get("per_page", 30))
    return 200, {"total_count": len(runs), "workflow_runs": runs[(page - 1) * per: page * per]}


def get_run(f, p, body, q):
    a = _actions(f, p)
    run = a and a["runs"].get(p["run_id"])
    return (200, run) if run else (404, {"message": "Not Found"})


def run_jobs(f, p, body, q):
    a = _actions(f, p)
    if not a or p["run_id"] not in a["runs"]:
        return 404, {"message": "Not Found"}
    jobs = a["jobs"].get(p["run_id"], [])
    return 200, {"total_count": len(jobs), "jobs": jobs}


def rerun(f, p, body, q):
    a = _actions(f, p)
    run = a and a["runs"].get(p["run_id"])
    if not run:
        return 404, {"message": "Not Found"}
    if run["status"] != "completed":
        return 403, {"message": "This workflow run is not completed"}
    run.update(status="queued", conclusion=None, run_attempt=int(run["run_attempt"]) + 1, updated_at=f.now())
    return 201, {}


def get_workflow(f, p, body, q):
    """A workflow file of the repo (SI3-7). Every file is there unless the repo state lists it under
    actions.missing_workflows (a test of a repo without it)."""
    a = _actions(f, p)
    if a is None or p["file"] in a.get("missing_workflows", []):
        return 404, {"message": "Not Found"}
    return 200, {"id": 1, "name": p["file"], "path": f".github/workflows/{p['file']}", "state": "active"}


ROUTES = [
    ("GET", R + "/actions/workflows/{file}", get_workflow),
    ("GET", R + "/actions/runs", list_runs),
    ("GET", R + "/actions/runs/{run_id}", get_run),
    ("GET", R + "/actions/runs/{run_id}/jobs", run_jobs),
    ("POST", R + "/actions/runs/{run_id}/rerun", rerun),
]
