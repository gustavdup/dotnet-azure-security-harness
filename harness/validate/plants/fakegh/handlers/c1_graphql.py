"""fakegh GraphQL (group C1): POST /graphql, dispatched by what the query asks for.

GitHub has no REST call for these, so the harness uses GraphQL:
  - an issue's edit history (userContentEdits: who edited the body and when; goahead.py)
  - a pull request's node id, then markPullRequestReadyForReview / convertPullRequestToDraft

Other groups that need GraphQL in the fake do not add a second POST /graphql route (the loader
refuses it): they define GRAPHQL = [(substring of the query, fn(fake, variables, query) -> (status, data))]
in their own handlers/<group>_<topic>.py; this dispatcher reads every handler file's GRAPHQL list.
An unknown query answers {"errors": [...]}, as GitHub does."""
from __future__ import annotations

import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _repo(f, v):
    return f.state["repos"].get(f"{v.get('owner')}/{v.get('name')}")


def _node(owner, name, number):
    return f"fakepr:{owner}/{name}#{int(number)}"


def _pull_by_node(f, node):
    if not str(node).startswith("fakepr:"):
        return None, None
    repo, number = str(node)[len("fakepr:"):].rsplit("#", 1)
    r = f.state["repos"].get(repo)
    return (r, r["pulls"].get(number)) if r else (None, None)


def edits(f, v, q):
    r = _repo(f, v)
    i = r and r["issues"].get(str(v.get("number")))
    if not i:
        return 200, {"data": {"repository": {"issue": None}}}
    # GraphQL shape, as GitHub answers it: a bot's login has no "[bot]" suffix; __typename says Bot (LIVE4-5).
    nodes = [{"editedAt": e["at"], "editor": {"__typename": "Bot" if e["actor"].endswith("[bot]") else "User",
                                              "login": e["actor"].removesuffix("[bot]")}} for e in i.get("_edits", [])]
    return 200, {"data": {"repository": {"issue": {"userContentEdits": {"nodes": nodes}}}}}


def _comment_by_node(f, node):
    if not str(node).startswith("fakecomment:"):
        return None
    cid = str(node)[len("fakecomment:"):]
    for r in f.state["repos"].values():
        if cid in r["comments"]:
            return r["comments"][cid]
    return None


def comment_edits(f, v, q):
    """nodes(ids:) { ... on IssueComment { databaseId lastEditedAt } }: null lastEditedAt when the text was
    never edited (a hidden comment has a later updated_at but no edit)."""
    out = []
    for node in v.get("ids") or []:
        c = _comment_by_node(f, node)
        out.append({"databaseId": int(c["id"]), "lastEditedAt": c.get("_last_edited_at")} if c else None)
    return 200, {"data": {"nodes": out}}


def minimize(f, v, q):
    """minimizeComment (hide): the text stays; GitHub moves updated_at, not lastEditedAt."""
    c = _comment_by_node(f, v.get("id"))
    if not c:
        return 200, {"errors": [{"message": "Could not resolve to a node"}]}
    c["updated_at"], c["_minimized"] = f.now(), True
    return 200, {"data": {"minimizeComment": {"minimizedComment": {"isMinimized": True}}}}


def pr_id(f, v, q):
    r = _repo(f, v)
    pr = r and r["pulls"].get(str(v.get("number")))
    return 200, {"data": {"repository": {"pullRequest": {"id": _node(v["owner"], v["name"], v["number"])} if pr else None}}}


def _set_draft(f, v, draft: bool, event: str):
    r, pr = _pull_by_node(f, v.get("id"))
    if not pr:
        return 200, {"errors": [{"message": "Could not resolve to a node"}]}
    pr["draft"] = draft
    r["timeline"].setdefault(str(pr["number"]), []).append(
        {"event": event, "actor": f.user(), "created_at": f.now(), "id": f.new_id()})
    return 200, {"data": {"pr": {"pullRequest": {"isDraft": draft}}}}


def ready(f, v, q):
    return _set_draft(f, v, False, "ready_for_review")


def draft(f, v, q):
    return _set_draft(f, v, True, "convert_to_draft")


GRAPHQL = [
    ("lastEditedAt", comment_edits),
    ("minimizeComment", minimize),
    ("userContentEdits", edits),
    ("markPullRequestReadyForReview", ready),
    ("convertPullRequestToDraft", draft),
    ("pullRequest(number:", pr_id),
]


def _all_queries():
    out = []
    for path in sorted(HERE.glob("*.py")):
        if path.name.startswith("_"):
            continue
        if path.resolve() == Path(__file__).resolve():
            out += GRAPHQL
            continue
        spec = importlib.util.spec_from_file_location(f"fakegh_graphql_{path.stem}", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        out += list(getattr(mod, "GRAPHQL", []))
    return out


def graphql(f, p, body, q):
    body = body or {}
    query, variables = str(body.get("query", "")), dict(body.get("variables") or {})
    for needle, fn in _all_queries():
        if needle in query:
            return fn(f, variables, query)
    return 200, {"errors": [{"message": "fakegh: no GraphQL handler for this query"}]}


ROUTES = [("POST", "/graphql", graphql)]
