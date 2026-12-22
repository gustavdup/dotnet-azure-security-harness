"""fakegh routes of group A3: the Copilot cloud agent (a fake Copilot API).

State: fake.repo(name)["agents"] = {"enabled": True, "assignments": [...], "tasks": [...]},
fake.repo(name)["blobs"] = {sha: base64 text}, and the held runs in fake.repo(name)["actions"]["runs"]
(the same shape as group C1's c1_actions.add_run, so either file can list them).

- GET  /user                                   the token's user (fake.user(): a login ending [bot] is a Bot)
- POST /repos/{o}/{r}/issues/{n}/assignees     assigning copilot-swe-agent[bot] records the agent_assignment;
                                               a Bot actor gets 403 (C3: no App or workflow token); with the
                                               agent disabled GitHub leaves it out of the answer (201)
- POST /repos/{o}/{r}/actions/runs/{id}/approve  approves a run held for approval (403 otherwise)
- GET  /repos/{o}/{r}/git/blobs/{sha}
- GET  /agents/repos/{o}/{r}/tasks             the agent tasks list (C4); 403 when state says unreadable
- GET  /repos/{o}/{r}/actions/runs             only while group C1's c1_actions.py is not in this folder
                                               (a route may live in one file only)

hold_run() is a helper for tests and plants (not a route): one run held for approval.
"""
from __future__ import annotations

import base64
import hashlib
from pathlib import Path

R = "/repos/{owner}/{repo}"
AGENT = "copilot-swe-agent[bot]"


def _repo(f, p):
    return f.state["repos"].get(f"{p['owner']}/{p['repo']}")


def _agents(r):
    return r.setdefault("agents", {"enabled": True, "assignments": [], "tasks": []})


def _actions(r):
    return r.setdefault("actions", {"runs": {}, "jobs": {}})


def hold_run(fake, repo: str, head_sha: str, head_branch: str, path: str = ".github/workflows/pr-gate.yml",
             pr_number: int | None = None) -> dict:
    """A pull_request run of head_sha waiting for "Approve and run workflows" (C12)."""
    a = _actions(fake.repo(repo))
    rid = fake.new_id()
    run = {"id": rid, "name": "Security gate", "path": path, "head_sha": head_sha, "head_branch": head_branch,
           "event": "pull_request", "status": "completed", "conclusion": "action_required", "run_attempt": 1,
           "created_at": fake.now(), "run_started_at": fake.now(), "updated_at": fake.now(),
           "pull_requests": [{"number": pr_number}] if pr_number else []}
    a["runs"][str(rid)] = run
    a["jobs"][str(rid)] = []
    return run


def add_blob(fake, repo: str, content: bytes | str) -> str:
    data = content.encode() if isinstance(content, str) else content
    sha = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
    fake.repo(repo).setdefault("blobs", {})[sha] = base64.b64encode(data).decode()
    return sha


def get_user(f, p, body, q):
    return 200, f.user()


def add_assignees(f, p, body, q):
    r = _repo(f, p)
    issue = r and r["issues"].get(p["number"])
    if not issue:
        return 404, {"message": "Not Found"}
    body = body or {}
    want = list(body.get("assignees") or [])
    ag = _agents(r)
    if AGENT in want:
        if f.user()["type"] != "User":
            return 403, {"message": "Copilot cloud agent can only be assigned with a user token"}
        if ag.get("enabled", True):
            ag["assignments"].append({"issue": int(p["number"]), "by": f.actor,
                                      "agent_assignment": dict(body.get("agent_assignment") or {})})
        else:
            want = [w for w in want if w != AGENT]
    for login in want:
        if login not in issue.setdefault("assignees", []):
            issue["assignees"].append(login)
    out = dict(issue)
    out["labels"] = [{"name": n} for n in issue["labels"]]
    out["assignees"] = [{"login": a} for a in issue["assignees"]]
    return 201, out


def approve_run(f, p, body, q):
    r = _repo(f, p)
    run = r and _actions(r)["runs"].get(p["run_id"])
    if not run:
        return 404, {"message": "Not Found"}
    if r.get("agents", {}).get("approve_refused"):
        return 403, {"message": "Resource not accessible by personal access token"}
    if "action_required" not in (run.get("status"), run.get("conclusion")):
        return 403, {"message": "This run is not waiting for approval"}
    run.update(status="queued", conclusion=None, updated_at=f.now(), approved_by=f.actor)
    return 201, {}


def get_blob(f, p, body, q):
    r = _repo(f, p)
    content = r and r.get("blobs", {}).get(p["sha"])
    if content is None:
        return 404, {"message": "Not Found"}
    return 200, {"sha": p["sha"], "encoding": "base64", "content": content}


def list_tasks(f, p, body, q):
    r = _repo(f, p)
    if r is None:
        return 404, {"message": "Not Found"}
    ag = _agents(r)
    if ag.get("tasks_unreadable"):
        return 403, {"message": "Agent tasks need Copilot Business or Enterprise"}
    return 200, list(ag["tasks"])


def list_runs(f, p, body, q):
    r = _repo(f, p)
    if r is None:
        return 404, {"message": "Not Found"}
    runs = sorted(_actions(r)["runs"].values(), key=lambda x: -int(x["id"]))
    for k in ("head_sha", "event", "status"):
        if q.get(k):
            runs = [x for x in runs if x.get(k) == q[k] or (k == "status" and x.get("conclusion") == q[k])]
    page, per = int(q.get("page", 1)), int(q.get("per_page", 30))
    return 200, {"total_count": len(runs), "workflow_runs": runs[(page - 1) * per: page * per]}


ROUTES = [
    ("GET", "/user", get_user),
    ("POST", R + "/issues/{number}/assignees", add_assignees),
    ("POST", R + "/actions/runs/{run_id}/approve", approve_run),
    ("GET", R + "/git/blobs/{sha}", get_blob),
    ("GET", "/agents/repos/{owner}/{repo}/tasks", list_tasks),
]
if not (Path(__file__).resolve().parent / "c1_actions.py").exists():
    ROUTES.append(("GET", R + "/actions/runs", list_runs))
