"""fakegh routes of group D2: what the Dependabot and deprecation detectors read.

- GET /repos/{owner}/{repo}/actions/workflows/{workflow_id}/runs: runs of one workflow (the latest gate
  run on the default branch). Same state as C1's runs: fake.repo(name)["actions"]["runs"] = {id: run};
  a run matches by its workflow_id, or by the file name at the end of its path.
- GET /repos/{owner}/{repo}/releases/latest: fake.repo(name)["releases_latest"] = {"tag_name": ...}.
- GET /repos/{owner}/{repo}/check-runs/{id}/annotations: fake.repo(name)["annotations"] = {id: [...]}.

Helpers for tests and plants (not routes): add_workflow_run(), add_dependabot_pr()."""
from __future__ import annotations

R = "/repos/{owner}/{repo}"
DEPENDABOT = "dependabot[bot]"


def _repo(f, p):
    return f.state["repos"].get(f"{p['owner']}/{p['repo']}")


def workflow_runs(f, p, body, q):
    r = _repo(f, p)
    if r is None:
        return 404, {"message": "Not Found"}
    wid = str(p["workflow_id"])
    runs = [x for x in r.setdefault("actions", {"runs": {}, "jobs": {}})["runs"].values()
            if str(x.get("workflow_id", "")) == wid or str(x.get("path", "")).rsplit("/", 1)[-1] == wid]
    if q.get("branch"):
        runs = [x for x in runs if x.get("head_branch") == q["branch"]]
    if q.get("status"):
        runs = [x for x in runs if x.get("status") == q["status"] or x.get("conclusion") == q["status"]]
    runs.sort(key=lambda x: -int(x["id"]))
    page, per = int(q.get("page", 1)), int(q.get("per_page", 30))
    return 200, {"total_count": len(runs), "workflow_runs": runs[(page - 1) * per: page * per]}


def latest_release(f, p, body, q):
    r = _repo(f, p)
    rel = r and r.get("releases_latest")
    return (200, rel) if rel else (404, {"message": "Not Found"})


def annotations(f, p, body, q):
    r = _repo(f, p)
    if r is None:
        return 404, {"message": "Not Found"}
    return 200, list(r.get("annotations", {}).get(str(p["id"]), []))


ROUTES = [
    ("GET", R + "/actions/workflows/{workflow_id}/runs", workflow_runs),
    ("GET", R + "/releases/latest", latest_release),
    ("GET", R + "/check-runs/{id}/annotations", annotations),
]


# ---------------------------------------------------------------- helpers (not routes)


def add_workflow_run(fake, repo: str, head_sha: str, head_branch: str, conclusion: str = "success",
                     event: str = "push", workflow_id: int = 7, path: str = ".github/workflows/harness-gate.yml",
                     run_attempt: int = 1, pr_number: int | None = None) -> dict:
    a = fake.repo(repo).setdefault("actions", {"runs": {}, "jobs": {}})
    rid = fake.new_id()
    run = {"id": rid, "name": "Security gate", "workflow_id": workflow_id, "path": path, "head_sha": head_sha,
           "head_branch": head_branch, "event": event, "status": "completed", "conclusion": conclusion,
           "run_attempt": run_attempt, "created_at": fake.now(), "html_url": f"https://github.com/{repo}/actions/runs/{rid}",
           "pull_requests": [{"number": pr_number}] if pr_number else []}
    a["runs"][str(rid)] = run
    a.setdefault("jobs", {})[str(rid)] = []
    fake.tick(60)
    return run


def dependabot_commit(sha: str, message: str, author: str = DEPENDABOT, verified: bool = True) -> dict:
    return {"sha": sha, "author": {"login": author}, "committer": {"login": "web-flow" if author == DEPENDABOT else author},
            "commit": {"message": message, "verification": {"verified": verified}}}


def add_dependabot_pr(fake, repo: str, head_sha: str, ref: str, title: str, commits: list, base: str = "main",
                      author: str = DEPENDABOT) -> int:
    """A pull request opened by `author` (Dependabot by default) with the given head and commits."""
    fake.repo(repo)
    pr = fake.as_actor(author).request("POST", f"/repos/{repo}/pulls",
                                       {"title": title, "head": ref, "base": base, "_head_sha": head_sha})
    n = pr["number"]
    stored = fake.repo(repo)["pulls"][str(n)]
    stored["commits"] = list(commits)
    stored["html_url"] = f"https://github.com/{repo}/pull/{n}"
    return n
