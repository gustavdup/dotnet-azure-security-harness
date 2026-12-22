"""fakegh routes of the release checks (4.0.0 REL): what WF-01's release-pin check reads.

- GET /repos/{owner}/{repo}/git/ref/tags/{tag}: fake.repo(name)["tags"] = {tag: commit sha}
  (a lightweight tag: the ref points at the commit).
- GET /repos/{owner}/{repo}/releases/tags/{tag}: fake.repo(name)["releases"] = {tag: {"draft": bool,
  "prerelease": bool}}.

Helper for tests and plants (not a route): add_release()."""
from __future__ import annotations

R = "/repos/{owner}/{repo}"


def _repo(f, p):
    return f.state["repos"].get(f"{p['owner']}/{p['repo']}")


def tag_ref(f, p, body, q):
    r = _repo(f, p)
    sha = r and (r.get("tags") or {}).get(p["tag"])
    if not sha:
        return 404, {"message": "Not Found"}
    return 200, {"ref": f"refs/tags/{p['tag']}", "object": {"type": "commit", "sha": sha}}


def release_by_tag(f, p, body, q):
    r = _repo(f, p)
    rel = r and (r.get("releases") or {}).get(p["tag"])
    if rel is None:
        return 404, {"message": "Not Found"}
    return 200, {"tag_name": p["tag"], "draft": bool(rel.get("draft")), "prerelease": bool(rel.get("prerelease"))}


def add_release(fake, repo: str, tag: str, sha: str, draft: bool = False, prerelease: bool | None = None) -> None:
    """A published release: the tag on `sha` and its GitHub release (a beta tag is a pre-release)."""
    r = fake.repo(repo)
    r.setdefault("tags", {})[tag] = sha
    r.setdefault("releases", {})[tag] = {"draft": draft,
                                         "prerelease": ("-beta." in tag) if prerelease is None else prerelease}


ROUTES = [
    ("GET", R + "/git/ref/tags/{tag}", tag_ref),
    ("GET", R + "/releases/tags/{tag}", release_by_tag),
]
