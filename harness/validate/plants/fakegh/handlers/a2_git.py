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


# The committer GitHub writes on the commits it makes through the API (its web-flow identity).
WEB_FLOW_EMAIL = "noreply" + "@" + "github.com"


def get_commit(f, p, body, q):
    d, _ = _dir(f, p)
    out = _git(d, "show", "-s", "--format=%T%n%P%n%an%n%ae%n%cn%n%ce%n%B", p["sha"]) if d else None
    if not out or out.returncode != 0:
        return 404, {"message": "Not Found"}
    tree, parents, name, email, cname, cemail, *msg = out.stdout.decode().split("\n")
    # GitHub signs the commits it makes through the API (committer GitHub): verified. A pushed commit
    # here carries no signature: not verified.
    signed = cname == "GitHub" and cemail == WEB_FLOW_EMAIL
    return 200, {"sha": p["sha"], "tree": {"sha": tree}, "parents": [{"sha": x} for x in parents.split() if x],
                 "author": {"name": name, "email": email}, "committer": {"name": cname, "email": cemail},
                 "verification": {"verified": signed, "reason": "valid" if signed else "unsigned"},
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
    # As GitHub makes an API commit: the actor's no-reply address (<id>+<login>), committer GitHub.
    env = {"GIT_AUTHOR_NAME": f.actor, "GIT_AUTHOR_EMAIL": f"1000+{f.actor}@users.noreply.github.com",
           "GIT_COMMITTER_NAME": "GitHub", "GIT_COMMITTER_EMAIL": WEB_FLOW_EMAIL,
           "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when}
    out = _git(d, *args, input_=str(body.get("message", "")).encode(), env=env)
    if out.returncode != 0:
        return 422, {"message": "commit refused"}
    return 201, {"sha": out.stdout.decode().strip(), "author": {"name": f.actor}}


def compare(f, p, body, q):
    """GET compare/{base}...{head}: status (identical, ahead, behind, diverged) and the files the head
    changed since the merge base, as GitHub answers them (filename, status, previous_filename)."""
    d, r = _dir(f, p)
    base, sep, head = p["basehead"].partition("...")
    if not d and sep and r is not None:
        # A repo with no git store (the API-only plants): the files recorded for that head commit in
        # "commit_files", else those of the open pull request whose head it is (what GitHub's compare of
        # the pull request's base with its head lists). Each file keeps its blob sha.
        files = (r.get("commit_files") or {}).get(head)
        if files is None:
            files = next((list(pr.get("files") or []) for pr in (r.get("pulls") or {}).values()
                          if (pr.get("head") or {}).get("sha") == head), None)
        if files is None:
            return 404, {"message": "Not Found"}
        return 200, {"status": "ahead", "files": [dict(x) for x in files], "ahead_by": 1, "behind_by": 0}
    if not d or not sep:
        return 404, {"message": "Not Found"}
    for c in (base, head):
        if _git(d, "cat-file", "-e", f"{c}^{{commit}}").returncode != 0:
            return 404, {"message": "Not Found"}
    if _git(d, "rev-parse", base).stdout == _git(d, "rev-parse", head).stdout:
        status = "identical"
    elif _git(d, "merge-base", "--is-ancestor", base, head).returncode == 0:
        status = "ahead"
    elif _git(d, "merge-base", "--is-ancestor", head, base).returncode == 0:
        status = "behind"
    else:
        status = "diverged"
    mb = _git(d, "merge-base", base, head).stdout.decode().strip()
    files = []
    if mb:
        out = _git(d, "diff", "--name-status", "-M", mb, head).stdout.decode()
        kinds = {"A": "added", "D": "removed", "M": "modified", "R": "renamed", "T": "changed", "C": "copied"}
        for line in out.splitlines():
            parts = line.split("\t")
            e = {"filename": parts[-1], "status": kinds.get(parts[0][:1], "modified")}
            if not parts[0].startswith("D"):
                blob = _git(d, "rev-parse", f"{head}:{parts[-1]}").stdout.decode().strip()
                if blob:
                    e["sha"] = blob
            if parts[0].startswith(("R", "C")):
                e["previous_filename"] = parts[1]
            files.append(e)
    return 200, {"status": status, "merge_base_commit": {"sha": mb}, "files": files,
                 "ahead_by": int(_git(d, "rev-list", "--count", f"{base}..{head}").stdout or 0),
                 "behind_by": int(_git(d, "rev-list", "--count", f"{head}..{base}").stdout or 0)}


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
    ("GET", R + "/compare/{basehead}", compare),
]
