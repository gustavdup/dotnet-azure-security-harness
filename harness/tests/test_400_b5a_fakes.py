"""Shared fakes for the beta.5 PR A tests (test_400_b5a_*.py) and the b5a plants: a read-only
GitHub API made of routes, an event builder, and a small git repo with a merge commit."""
from __future__ import annotations

import base64
import hashlib
import os
import subprocess
from pathlib import Path

from harnesslib.selfimprove.gh import GitHubError

REPO = "acme/harness"
HEAD = "a" * 40
MERGE = "c" * 40
BASE = "b" * 40
AGENT = "harness-si-test[bot]"


class FakeGh:
    """routes: path -> value | Exception | callable(params) | list (paged by page/per_page)."""

    def __init__(self, routes: dict | None = None):
        self.routes = dict(routes or {})
        self.calls: list = []

    def request(self, method, path, body=None, params=None, headers=None):
        if method.upper() != "GET":
            raise AssertionError(f"write {method} {path}: the integrity code never writes")
        self.calls.append((path, dict(params or {})))
        r = self.routes.get(path)
        if r is None:
            raise GitHubError(404, "not found", path)
        if isinstance(r, Exception):
            raise r
        if callable(r):
            return r(dict(params or {}))
        if isinstance(r, list):
            page, per = int((params or {}).get("page", 1)), int((params or {}).get("per_page", 100))
            return r[(page - 1) * per: page * per]
        return r


def event(author="alice", atype="User", head_ref="fix/thing", number=7, draft=False, base_ref="feature/v4",
          head_repo=REPO, head_sha=HEAD, default="main", repo=REPO):
    return {"repository": {"full_name": repo, "default_branch": default},
            "pull_request": {"number": number, "draft": draft, "user": {"login": author, "type": atype},
                             "head": {"ref": head_ref, "sha": head_sha, "repo": {"full_name": head_repo}},
                             "base": {"ref": base_ref, "sha": BASE}}}


def commit(sha="1" * 40, author="alice", committer="web-flow", verified=True):
    return {"sha": sha, "author": {"login": author} if author else None,
            "committer": {"login": committer} if committer else None,
            "commit": {"verification": {"verified": verified, "reason": "valid" if verified else "unsigned"}}}


def at_head(commits: list, head: str = HEAD) -> list:
    """GitHub's pulls/{n}/commits always holds the head commit (prclass.commits checks it, review of
    #345 S2): the fake's last commit is the event's head unless one already is."""
    if not isinstance(commits, list) or not commits or any((c or {}).get("sha") == head for c in commits):
        return commits
    return [*commits[:-1], {**commits[-1], "sha": head}]


def commits_route(gh: FakeGh, commits: list, number=7, repo=REPO):
    gh.routes[f"/repos/{repo}/pulls/{number}/commits"] = at_head(commits)


def rules_route(gh: FakeGh, ref: str, protected: bool, repo=REPO):
    rules = [{"type": "pull_request", "parameters": {}},
             {"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "Branch verdict"}]}}]
    gh.routes[f"/repos/{repo}/rules/branches/{ref}"] = rules if protected else [{"type": "deletion"}]


def accept_routes(gh: FakeGh, label: str, *, labeled_at="2026-12-24T10:05:00Z", actor="bob", actor_type="User",
                  role="write", runs=("2026-12-24T10:00:00Z",), on_pr=True, number=7, repo=REPO, head_sha=HEAD,
                  extra_events=()):
    gh.routes[f"/repos/{repo}/issues/{number}/labels"] = [{"name": label}] if on_pr else [{"name": "other"}]
    evs = [{"id": 1, "event": "labeled", "label": {"name": label}, "created_at": labeled_at,
            "actor": {"login": actor, "type": actor_type}}] if labeled_at else []
    gh.routes[f"/repos/{repo}/issues/{number}/events"] = evs + list(extra_events)
    gh.routes[f"/repos/{repo}/collaborators/{actor}/permission"] = {"permission": "write" if role != "triage" else "read",
                                                                    "role_name": role}
    gh.routes[f"/repos/{repo}/actions/workflows/gate.yml/runs"] = {
        "workflow_runs": [{"id": i + 1, "head_sha": head_sha, "event": "pull_request", "created_at": t}
                          for i, t in enumerate(runs)]}


def blob_sha(text: str) -> str:
    return hashlib.sha1(text.encode()).hexdigest()


def lock_routes(gh: FakeGh, base_files: dict, head_files: dict, *, merge=MERGE, base=BASE, head=HEAD, number=7,
                repo=REPO, truncated=False, parents=None, base_ref="feature/v4"):
    """The API answers the lock reads for a base tree and a merge tree (path -> text)."""
    gh.routes[f"/repos/{repo}/pulls/{number}"] = {"merge_commit_sha": merge, "mergeable": True}
    gh.routes[f"/repos/{repo}/git/commits/{merge}"] = {"parents": [{"sha": p} for p in (parents or [base, head])]}
    gh.routes[f"/repos/{repo}/compare/{base}...{base_ref}"] = {"status": "identical"}
    for sha, files in ((base, base_files), (merge, head_files)):
        gh.routes[f"/repos/{repo}/git/trees/{sha}"] = {
            "truncated": truncated,
            "tree": [{"path": p, "type": "blob", "mode": "100644", "sha": blob_sha(t)} for p, t in files.items()]}
        for t in files.values():
            gh.routes[f"/repos/{repo}/git/blobs/{blob_sha(t)}"] = {"encoding": "base64",
                                                                 "content": base64.b64encode(t.encode()).decode()}


def git(repo: Path, *args) -> str:
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env).stdout.strip()


def merge_repo(root: Path, base_files: dict, head_files: dict) -> Path:
    """A repo whose HEAD is a merge commit: first parent the base files, second parent the head files
    (path -> text, None deletes)."""
    root.mkdir(parents=True, exist_ok=True)
    git(root, "init", "-q", "-b", "main")
    git(root, "config", "commit.gpgsign", "false")
    for p, t in base_files.items():
        (root / p).parent.mkdir(parents=True, exist_ok=True)
        (root / p).write_text(t)
    git(root, "add", "-A")
    git(root, "commit", "-q", "--allow-empty", "-m", "base")
    git(root, "checkout", "-q", "-b", "topic")
    for p, t in head_files.items():
        if t is None:
            git(root, "rm", "-q", p)
            continue
        (root / p).parent.mkdir(parents=True, exist_ok=True)
        (root / p).write_text(t)
    git(root, "add", "-A")
    git(root, "commit", "-q", "--allow-empty", "-m", "head")
    git(root, "checkout", "-q", "main")
    git(root, "commit", "-q", "--allow-empty", "-m", "base moves on")
    git(root, "merge", "-q", "--no-ff", "--no-edit", "topic")
    return root


# ------------------------------------------------------------------ the fakes themselves (this file is a test
# file so the self-test keeps it on disk; HX-SELFTEST also wants a result from every added test file)


def test_the_fake_api_is_read_only_pages_lists_and_misses_like_github():
    import pytest
    gh = FakeGh({"/x": list(range(150))})
    assert gh.request("GET", "/x", params={"page": 2, "per_page": 100}) == list(range(100, 150))
    with pytest.raises(GitHubError):
        gh.request("GET", "/missing")
    with pytest.raises(AssertionError):
        gh.request("POST", "/x")


def test_merge_repo_makes_a_merge_commit_whose_first_parent_is_the_base(tmp_path):
    repo = merge_repo(tmp_path / "r", {"a.txt": "1\n"}, {"a.txt": "2\n"})
    parents = git(repo, "rev-list", "--parents", "-n", "1", "HEAD").split()
    assert len(parents) == 3
    assert git(repo, "show", f"{parents[1]}:a.txt").strip() == "1"
