"""fakegh core routes (group F0): repos, issues, labels, comments, timeline, permissions, variables,
pull requests. Shapes follow the GitHub REST API closely enough for the harness's own readers;
only the fields the harness reads are filled in. Wave-1 groups add routes in their own files."""
from __future__ import annotations

R = "/repos/{owner}/{repo}"


def _repo(f, p):
    name = f"{p['owner']}/{p['repo']}"
    if name not in f.state["repos"]:
        return None
    return f.state["repos"][name]


def _nf():
    return 404, {"message": "Not Found"}


def _event(f, r, number, event, **extra):
    r["timeline"].setdefault(str(number), []).append(
        {"event": event, "actor": f.user(), "created_at": f.now(), "id": f.new_id(), **extra})


def get_repo(f, p, body, q):
    r = _repo(f, p)
    if not r:
        return _nf()
    out = {"full_name": f"{p['owner']}/{p['repo']}", "default_branch": r["default_branch"]}
    # Optional facts a scenario sets: archived (D2's deprecation detector), the owner (its type).
    out.update({k: r[k] for k in ("archived", "owner") if k in r})
    return 200, out


# ---------------------------------------------------------------- issues
def _issue_out(r, i):
    out = dict(i)
    out["labels"] = [{"name": n} for n in i["labels"]]
    out["assignees"] = [{"login": a} for a in i.get("assignees", [])]
    return out


def list_issues(f, p, body, q):
    r = _repo(f, p)
    if r is None:
        return _nf()
    state = q.get("state", "open")
    want = [x for x in str(q.get("labels", "")).split(",") if x]
    out = []
    for n in sorted(r["issues"], key=int):
        i = r["issues"][n]
        if state != "all" and i["state"] != state:
            continue
        if want and not set(want) <= set(i["labels"]):
            continue
        if q.get("creator") and i["user"]["login"] != q["creator"]:
            continue
        out.append(_issue_out(r, i))
    page, per = int(q.get("page", 1)), int(q.get("per_page", 30))
    return 200, out[(page - 1) * per: page * per]


def _new_number(r):
    n = r["next_number"]
    r["next_number"] += 1
    return n


def create_issue(f, p, body, q):
    r = _repo(f, p)
    if r is None:
        return _nf()
    body = body or {}
    if not str(body.get("title", "")).strip():
        return 422, {"message": "title is required"}
    n = _new_number(r)
    r["issues"][str(n)] = {"number": n, "title": body["title"], "body": body.get("body", ""), "state": "open",
                           "state_reason": None, "labels": [], "assignees": list(body.get("assignees", [])),
                           "user": f.user(), "created_at": f.now(), "updated_at": f.now(), "closed_at": None,
                           "html_url": f"https://github.com/{p['owner']}/{p['repo']}/issues/{n}", "_edits": []}
    for name in body.get("labels", []):
        _add_label(f, r, n, name)
    return 201, _issue_out(r, r["issues"][str(n)])


def get_issue(f, p, body, q):
    r = _repo(f, p)
    i = r and r["issues"].get(p["number"])
    return (200, _issue_out(r, i)) if i else _nf()


def update_issue(f, p, body, q):
    r = _repo(f, p)
    i = r and r["issues"].get(p["number"])
    if not i:
        return _nf()
    body = body or {}
    if "body" in body and body["body"] != i["body"]:
        i["_edits"].append({"actor": f.actor, "at": f.now()})
        i["body"] = body["body"]
    if "title" in body:
        i["title"] = body["title"]
    if "state" in body and body["state"] != i["state"]:
        i["state"] = body["state"]
        i["state_reason"] = body.get("state_reason") or ("completed" if body["state"] == "closed" else "reopened")
        i["closed_at"] = f.now() if body["state"] == "closed" else None
        _event(f, r, i["number"], "closed" if body["state"] == "closed" else "reopened", state_reason=i["state_reason"])
    if "labels" in body:
        for name in [x for x in i["labels"] if x not in body["labels"]]:
            _remove_label(f, r, i["number"], name)
        for name in body["labels"]:
            _add_label(f, r, i["number"], name)
    if "assignees" in body:
        i["assignees"] = list(body["assignees"])
    i["updated_at"] = f.now()
    return 200, _issue_out(r, i)


# ---------------------------------------------------------------- labels
def _add_label(f, r, number, name):
    i = r["issues"][str(number)]
    if name not in i["labels"]:
        i["labels"].append(name)
        _event(f, r, number, "labeled", label={"name": name})


def _remove_label(f, r, number, name):
    i = r["issues"][str(number)]
    if name in i["labels"]:
        i["labels"].remove(name)
        _event(f, r, number, "unlabeled", label={"name": name})
        return True
    return False


def add_labels(f, p, body, q):
    r = _repo(f, p)
    if not r or p["number"] not in r["issues"]:
        return _nf()
    for name in (body or {}).get("labels", []):
        _add_label(f, r, p["number"], name)
    return 200, [{"name": n} for n in r["issues"][p["number"]]["labels"]]


def remove_label(f, p, body, q):
    r = _repo(f, p)
    if not r or p["number"] not in r["issues"]:
        return _nf()
    if not _remove_label(f, r, p["number"], p["name"]):
        return 404, {"message": "Label does not exist"}
    return 200, [{"name": n} for n in r["issues"][p["number"]]["labels"]]


def list_issue_labels(f, p, body, q):
    r = _repo(f, p)
    i = r and r["issues"].get(p["number"])
    return (200, [{"name": n} for n in i["labels"]]) if i else _nf()


def list_repo_labels(f, p, body, q):
    r = _repo(f, p)
    return (200, [dict(v, name=k) for k, v in sorted(r["labels"].items())]) if r else _nf()


def create_repo_label(f, p, body, q):
    r = _repo(f, p)
    if r is None:
        return _nf()
    name = (body or {}).get("name", "")
    if name in r["labels"]:
        return 422, {"message": "already_exists"}
    r["labels"][name] = {"color": (body or {}).get("color", "ededed"), "description": (body or {}).get("description", "")}
    return 201, dict(r["labels"][name], name=name)


# ---------------------------------------------------------------- comments and timeline
def list_comments(f, p, body, q):
    r = _repo(f, p)
    if not r or p["number"] not in r["issues"]:
        return _nf()
    out = [c for c in r["comments"].values() if str(c["issue_number"]) == p["number"]]
    return 200, sorted(out, key=lambda c: c["id"])


def create_comment(f, p, body, q):
    r = _repo(f, p)
    if not r or p["number"] not in r["issues"]:
        return _nf()
    cid = f.new_id()
    c = {"id": cid, "issue_number": int(p["number"]), "body": (body or {}).get("body", ""), "user": f.user(),
         "created_at": f.now(), "updated_at": f.now(), "author_association": (body or {}).get("_association", "NONE")}
    r["comments"][str(cid)] = c
    _event(f, r, p["number"], "commented", comment_id=cid)
    return 201, c


def get_comment(f, p, body, q):
    r = _repo(f, p)
    c = r and r["comments"].get(p["id"])
    return (200, c) if c else _nf()


def update_comment(f, p, body, q):
    r = _repo(f, p)
    c = r and r["comments"].get(p["id"])
    if not c:
        return _nf()
    c["body"] = (body or {}).get("body", c["body"])
    c["updated_at"] = f.now()
    return 200, c


def timeline(f, p, body, q):
    r = _repo(f, p)
    if not r or p["number"] not in r["issues"]:
        return _nf()
    ev = r["timeline"].get(p["number"], [])
    page, per = int(q.get("page", 1)), int(q.get("per_page", 30))
    return 200, ev[(page - 1) * per: page * per]


# ---------------------------------------------------------------- people and variables
def permission(f, p, body, q):
    r = _repo(f, p)
    if r is None:
        return _nf()
    role = r["collaborators"].get(p["login"])
    if role is None:
        return 404, {"message": "Not a collaborator"}
    perm = {"maintain": "write", "triage": "read"}.get(role, role)
    return 200, {"permission": perm, "role_name": role, "user": {"login": p["login"]}}


def get_variable(f, p, body, q):
    r = _repo(f, p)
    if r is None or p["name"] not in r["variables"]:
        return _nf()
    out = {"name": p["name"], "value": r["variables"][p["name"]]}
    when = (r.get("variable_times") or {}).get(p["name"])
    if when:
        out["updated_at"] = when          # when it was last set (a scenario sets it)
    return 200, out


# ---------------------------------------------------------------- pull requests
def _pr_out(r, pr):
    out = dict(pr)
    i = r["issues"][str(pr["number"])]
    out.update(title=i["title"], body=i["body"], state=i["state"], user=i["user"],
               labels=[{"name": n} for n in i["labels"]])
    out.setdefault("changed_files", len(pr.get("files") or []))     # as GitHub counts them
    return out


def list_pulls(f, p, body, q):
    r = _repo(f, p)
    if r is None:
        return _nf()
    state = q.get("state", "open")
    out = [_pr_out(r, pr) for _, pr in sorted(r["pulls"].items(), key=lambda kv: int(kv[0]))]
    out = [x for x in out if state == "all" or x["state"] == state]
    if q.get("head"):
        out = [x for x in out if f"{p['owner']}:{x['head']['ref']}" == q["head"]]
    page, per = int(q.get("page", 1)), int(q.get("per_page", 30))
    return 200, out[(page - 1) * per: page * per]


def create_pull(f, p, body, q):
    r = _repo(f, p)
    if r is None:
        return _nf()
    body = body or {}
    for k in ("title", "head", "base"):
        if not body.get(k):
            return 422, {"message": f"{k} is required"}
    st, issue = create_issue(f, p, {"title": body["title"], "body": body.get("body", "")}, q)
    n = issue["number"]
    r["issues"][str(n)]["pull_request"] = {"url": f"/repos/{p['owner']}/{p['repo']}/pulls/{n}"}
    r["pulls"][str(n)] = {"number": n, "draft": bool(body.get("draft", False)), "merged": False, "merged_at": None,
                          "merged_by": None, "head": {"ref": body["head"], "sha": body.get("_head_sha", "0" * 40),
                                   "repo": {"full_name": body.get("_head_repo") or f"{p['owner']}/{p['repo']}"}},
                          "base": {"ref": body["base"]}, "requested_reviewers": [], "files": [], "commits": []}
    return 201, _pr_out(r, r["pulls"][str(n)])


def get_pull(f, p, body, q):
    r = _repo(f, p)
    pr = r and r["pulls"].get(p["number"])
    return (200, _pr_out(r, pr)) if pr else _nf()


def update_pull(f, p, body, q):
    r = _repo(f, p)
    pr = r and r["pulls"].get(p["number"])
    if not pr:
        return _nf()
    body = body or {}
    rest = {k: v for k, v in body.items() if k in ("title", "body", "state")}
    if rest:
        update_issue(f, p, rest, q)
    if "base" in body:
        pr["base"] = {"ref": body["base"]}
    return 200, _pr_out(r, pr)


def pull_files(f, p, body, q):
    r = _repo(f, p)
    pr = r and r["pulls"].get(p["number"])
    return (200, list(pr["files"])) if pr else _nf()


def pull_commits(f, p, body, q):
    r = _repo(f, p)
    pr = r and r["pulls"].get(p["number"])
    return (200, list(pr["commits"])) if pr else _nf()


def compare(f, p, body, q):
    """base...head: "behind" when head is on the base branch (a scenario lists the default branch's
    commits in the repo's default_commits), "identical" when equal, else "diverged"."""
    r = _repo(f, p)
    if not r:
        return _nf()
    base, sep, head = p["basehead"].partition("...")
    if not sep:
        return 404, {"message": "Not Found"}
    if base == head:
        return 200, {"status": "identical"}
    return 200, {"status": "behind" if head in r.get("default_commits", []) else "diverged"}


def request_reviewers(f, p, body, q):
    r = _repo(f, p)
    pr = r and r["pulls"].get(p["number"])
    if not pr:
        return _nf()
    for login in (body or {}).get("reviewers", []):
        if login not in pr["requested_reviewers"]:
            pr["requested_reviewers"].append(login)
    return 201, _pr_out(r, pr)


ROUTES = [
    ("GET", R, get_repo),
    ("GET", R + "/issues", list_issues),
    ("POST", R + "/issues", create_issue),
    ("GET", R + "/issues/{number}", get_issue),
    ("PATCH", R + "/issues/{number}", update_issue),
    ("GET", R + "/issues/{number}/labels", list_issue_labels),
    ("POST", R + "/issues/{number}/labels", add_labels),
    ("DELETE", R + "/issues/{number}/labels/{name}", remove_label),
    ("GET", R + "/issues/{number}/comments", list_comments),
    ("POST", R + "/issues/{number}/comments", create_comment),
    ("GET", R + "/issues/comments/{id}", get_comment),
    ("PATCH", R + "/issues/comments/{id}", update_comment),
    ("GET", R + "/issues/{number}/timeline", timeline),
    ("GET", R + "/labels", list_repo_labels),
    ("POST", R + "/labels", create_repo_label),
    ("GET", R + "/collaborators/{login}/permission", permission),
    ("GET", R + "/actions/variables/{name}", get_variable),
    ("GET", R + "/pulls", list_pulls),
    ("POST", R + "/pulls", create_pull),
    ("GET", R + "/pulls/{number}", get_pull),
    ("PATCH", R + "/pulls/{number}", update_pull),
    ("GET", R + "/pulls/{number}/files", pull_files),
    ("GET", R + "/pulls/{number}/commits", pull_commits),
    ("GET", R + "/compare/{basehead}", compare),
    ("POST", R + "/pulls/{number}/requested_reviewers", request_reviewers),
]
