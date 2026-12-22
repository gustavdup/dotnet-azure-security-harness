"""fakegh routes for outcomes (group L1): a pull request's reviews, and GitHub's own revert
(GraphQL revertPullRequest, read by C1's dispatcher through the GRAPHQL list below).

State: pulls[n]["reviews"] = [{"id", "user": {"login", "type"}, "state", "submitted_at"}] (tests add them
with add_review); pulls[n]["_revert_fails"] = "message" makes the revert answer an error, as GitHub does
when the revert does not apply cleanly."""
from __future__ import annotations

import importlib.util
from pathlib import Path

_core_spec = importlib.util.spec_from_file_location("fakegh_l1_core", Path(__file__).resolve().parent / "core.py")
core = importlib.util.module_from_spec(_core_spec)
_core_spec.loader.exec_module(core)

R = "/repos/{owner}/{repo}"


def add_review(fake, repo: str, pr: int, login: str, state: str = "CHANGES_REQUESTED") -> dict:
    p = fake.repo(repo)["pulls"][str(pr)]
    rv = {"id": fake.new_id(), "user": fake.user(login), "state": state, "submitted_at": fake.now()}
    p.setdefault("reviews", []).append(rv)
    return rv


def list_reviews(f, p, body, q):
    r = f.state["repos"].get(f"{p['owner']}/{p['repo']}")
    pr = r and r["pulls"].get(p["number"])
    if not pr:
        return 404, {"message": "Not Found"}
    page, per = int(q.get("page", 1)), int(q.get("per_page", 30))
    return 200, list(pr.get("reviews", []))[(page - 1) * per: page * per]


def revert(f, v, q):
    node = str(v.get("id", ""))
    if not node.startswith("fakepr:"):
        return 200, {"errors": [{"message": "Could not resolve to a node"}]}
    repo, number = node[len("fakepr:"):].rsplit("#", 1)
    r = f.state["repos"].get(repo)
    pr = r and r["pulls"].get(number)
    if not pr:
        return 200, {"errors": [{"message": "Could not resolve to a node"}]}
    if not pr.get("merged"):
        return 200, {"errors": [{"message": "Pull request is not merged"}]}
    if pr.get("_revert_fails"):
        return 200, {"errors": [{"message": str(pr["_revert_fails"])}]}
    owner, name = repo.split("/", 1)
    st, out = core.create_pull(f, {"owner": owner, "repo": name},
                               {"title": v.get("title") or f"Revert #{number}", "body": v.get("body", ""),
                                "head": f"revert-{number}-{pr['head']['ref']}", "base": pr["base"]["ref"],
                                "draft": bool(v.get("draft", False))}, {})
    if st != 201:
        return 200, {"errors": [{"message": out.get("message", "revert failed")}]}
    return 200, {"data": {"revertPullRequest": {"revertPullRequest": {
        "number": out["number"], "url": f"https://github.com/{repo}/pull/{out['number']}"}}}}


ROUTES = [("GET", R + "/pulls/{number}/reviews", list_reviews)]
GRAPHQL = [("revertPullRequest(", revert)]
