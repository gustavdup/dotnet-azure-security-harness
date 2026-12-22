"""fakegh routes for the Git Data API (group A2, engine runner): refs, commits, blobs and trees.

Backed by a real bare git repository, so the shas the fake answers are real commits a test can
check out and the pushed content can be read back with git:

    a2_git.attach(fake, "acme/app", "/tmp/origin.git")     # state: repos[acme/app]["git"]["dir"]

Branch names with one slash (harness-si/<n>-<slug>) and without (main) are routed. A ref update
without force must move the branch forward from its current head, as GitHub requires.
"""
from __future__ import annotations

import base64
import os
import subprocess
import tempfile

R = "/repos/{owner}/{repo}"
ZERO = "0" * 40


def attach(fake, repo: str, git_dir: str) -> None:
    fake.repo(repo).setdefault("git", {})["dir"] = str(git_dir)
    fake.save()


def _dir(f, p):
    r = f.state["repos"].get(f"{p['owner']}/{p['repo']}")
    return (r or {}).get("git", {}).get("dir"), r


def _git(d, *args, input_=None, env=None):
    e = {**os.environ, "GIT_TERMINAL_PROMPT": "0", **(env or {})}
    return subprocess.run(["git", "--git-dir", d, *args], input=input_, capture_output=True, env=e, check=False)


def _branch(p):
    return "/".join(x for x in (p.get("prefix"), p["name"]) if x)


def _sha_of(d, ref):
    out = _git(d, "rev-parse", "--verify", "-q", f"refs/heads/{ref}^{{commit}}")
    return out.stdout.decode().strip() if out.returncode == 0 else None


def get_ref(f, p, body, q):
    d, _ = _dir(f, p)
    if not d:
        return 404, {"message": "Not Found"}
    b = _branch(p)
    sha = _sha_of(d, b)
    if not sha:
        return 404, {"message": "Not Found"}
    return 200, {"ref": f"refs/heads/{b}", "object": {"sha": sha, "type": "commit"}}


def _follow_prs(r, branch, sha):
    for pr in (r.get("pulls") or {}).values():
        if (pr.get("head") or {}).get("ref") == branch:
            pr["head"]["sha"] = sha


def create_ref(f, p, body, q):
    d, r = _dir(f, p)
    body = body or {}
    ref, sha = str(body.get("ref", "")), str(body.get("sha", ""))
    if not d or not ref.startswith("refs/heads/"):
        return 422, {"message": "Reference name must start with refs/heads/"}
    if _git(d, "cat-file", "-e", f"{sha}^{{commit}}").returncode != 0:
        return 422, {"message": "Object does not exist"}
    if _sha_of(d, ref[len("refs/heads/"):]):
        return 422, {"message": "Reference already exists"}
    _git(d, "update-ref", ref, sha, ZERO)
    _follow_prs(r, ref[len("refs/heads/"):], sha)
    return 201, {"ref": ref, "object": {"sha": sha, "type": "commit"}}


def update_ref(f, p, body, q):
    d, r = _dir(f, p)
    b = _branch(p)
    old = _sha_of(d, b) if d else None
    if not old:
        return 422, {"message": "Reference does not exist"}
    sha = str((body or {}).get("sha", ""))
    if _git(d, "cat-file", "-e", f"{sha}^{{commit}}").returncode != 0:
        return 422, {"message": "Object does not exist"}
    if not (body or {}).get("force") and _git(d, "merge-base", "--is-ancestor", old, sha).returncode != 0:
        return 422, {"message": "Update is not a fast forward"}
    _git(d, "update-ref", f"refs/heads/{b}", sha, old)
    _follow_prs(r, b, sha)
    return 200, {"ref": f"refs/heads/{b}", "object": {"sha": sha, "type": "commit"}}


def get_commit(f, p, body, q):
    d, _ = _dir(f, p)
    out = _git(d, "show", "-s", "--format=%T%n%P%n%B", p["sha"]) if d else None
    if not out or out.returncode != 0:
        return 404, {"message": "Not Found"}
    tree, parents, *msg = out.stdout.decode().split("\n")
    return 200, {"sha": p["sha"], "tree": {"sha": tree}, "parents": [{"sha": x} for x in parents.split() if x],
                 "message": "\n".join(msg).strip()}


def create_blob(f, p, body, q):
    d, _ = _dir(f, p)
    body = body or {}
    if not d:
        return 404, {"message": "Not Found"}
    data = base64.b64decode(body.get("content", "")) if body.get("encoding") == "base64" else str(body.get("content", "")).encode()
    out = _git(d, "hash-object", "-w", "--stdin", input_=data)
    return 201, {"sha": out.stdout.decode().strip()}


def create_tree(f, p, body, q):
    d, _ = _dir(f, p)
    body = body or {}
    if not d:
        return 404, {"message": "Not Found"}
    with tempfile.TemporaryDirectory() as t:
        env = {"GIT_INDEX_FILE": os.path.join(t, "index")}
        if body.get("base_tree"):
            if _git(d, "read-tree", body["base_tree"], env=env).returncode != 0:
                return 422, {"message": "base_tree does not exist"}
        lines = []
        for e in body.get("tree", []):
            if e.get("sha") is None:
                lines.append(f"0 {ZERO}\t{e['path']}")          # mode 0: remove the path
            else:
                lines.append(f"{e['mode']} {e['sha']}\t{e['path']}")
        res = _git(d, "update-index", "--add", "--index-info", input_=("\n".join(lines) + "\n").encode(), env=env)
        if res.returncode != 0:
            return 422, {"message": "tree entry refused"}
        out = _git(d, "write-tree", env=env)
    return 201, {"sha": out.stdout.decode().strip()}


def create_commit(f, p, body, q):
    d, _ = _dir(f, p)
    body = body or {}
    if not d:
        return 404, {"message": "Not Found"}
    args = ["commit-tree", str(body.get("tree", ""))]
    for parent in body.get("parents", []):
        args += ["-p", parent]
    when = f.now().replace("T", " ").replace("Z", " +0000")
    who = f.actor.replace("[bot]", "-bot")
    env = {"GIT_AUTHOR_NAME": f.actor, "GIT_AUTHOR_EMAIL": f"{who}@users.noreply.github.com",
           "GIT_COMMITTER_NAME": f.actor, "GIT_COMMITTER_EMAIL": f"{who}@users.noreply.github.com",
           "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when}
    out = _git(d, *args, input_=str(body.get("message", "")).encode(), env=env)
    if out.returncode != 0:
        return 422, {"message": "commit refused"}
    return 201, {"sha": out.stdout.decode().strip(), "author": {"name": f.actor}}


ROUTES = [
    ("GET", R + "/git/ref/heads/{name}", get_ref),
    ("GET", R + "/git/ref/heads/{prefix}/{name}", get_ref),
    ("POST", R + "/git/refs", create_ref),
    ("PATCH", R + "/git/refs/heads/{name}", update_ref),
    ("PATCH", R + "/git/refs/heads/{prefix}/{name}", update_ref),
    ("GET", R + "/git/commits/{sha}", get_commit),
    ("POST", R + "/git/blobs", create_blob),
    ("POST", R + "/git/trees", create_tree),
    ("POST", R + "/git/commits", create_commit),
]
