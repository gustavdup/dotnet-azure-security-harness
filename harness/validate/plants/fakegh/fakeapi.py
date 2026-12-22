"""In-process fake of the GitHub REST API for self-improvement tests and plants (4.0.0, group F0).

    import fakeapi
    gh = fakeapi.FakeGitHub.empty(repo="acme/app")       # or FakeGitHub.load(path) / harnesslib gh.client()
    gh.as_actor("alice").request("POST", "/repos/acme/app/issues/1/labels", {"labels": ["harness-go-ahead"]})

The same interface as harnesslib.selfimprove.gh.HttpGitHub (request, paginate, graphql). State is
one JSON-able dict; every write is appended to state["_writes"] as [actor, method, path, body], so a
test or plant asserts exactly what would have been sent. load(path) saves the state back to that
file after every write, so a CLI subprocess and the test share it (env HARNESS_SI_FAKEGH=<path>).

Routes come from handlers/*.py: each module defines ROUTES = [(METHOD, "/repos/{owner}/{repo}/...", fn)],
fn(fake, params_from_path: dict, body, query: dict) -> (status, json). Placeholders match one path
segment. The same (METHOD, pattern) in two files is refused at load time: a group adds paths, it
never overrides another group's. Files: core.py (F0: repos, issues, labels, comments, timeline,
permissions, variables, pull requests), then one file per wave-1 group named <group>_<topic>.py.

The fake clock (state["_now"], ISO 8601 UTC) moves one second per write; set it to test time limits.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import re
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from harnesslib.selfimprove.gh import GitHubError, _Base, is_write

HERE = Path(__file__).resolve().parent
HANDLERS = HERE / "handlers"
DEFAULT_ACTOR = "github-actions[bot]"
START = "2026-12-22T00:00:00Z"


def _compile(pattern: str) -> re.Pattern:
    return re.compile("^" + re.sub(r"\\\{(\w+)\\\}", r"(?P<\1>[^/]+)", re.escape(pattern)) + "$")


def load_routes(folder: Path = HANDLERS) -> list[tuple[str, str, re.Pattern, object, str]]:
    routes, seen = [], {}
    for f in sorted(folder.glob("*.py")):
        if f.name.startswith("_"):
            continue
        spec = importlib.util.spec_from_file_location(f"fakegh_handlers_{f.stem}", f)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for method, pattern, fn in getattr(mod, "ROUTES", []):
            key = (method.upper(), pattern)
            if key in seen:
                raise ValueError(f"fakegh: {method} {pattern} is in both {seen[key]} and {f.name}")
            seen[key] = f.name
            routes.append((method.upper(), pattern, _compile(pattern), fn, f.name))
    return routes


_ROUTES = None


def routes():
    global _ROUTES
    if _ROUTES is None:
        _ROUTES = load_routes()
    return _ROUTES


class FakeGitHub(_Base):
    def __init__(self, state: dict | None = None, path: Path | None = None, read_only: bool = False,
                 actor: str = DEFAULT_ACTOR):
        self.state = state if state is not None else {}
        self.state.setdefault("repos", {})
        self.state.setdefault("_writes", [])
        self.state.setdefault("_now", START)
        self.state.setdefault("_next_id", 1000)
        self.path, self.read_only, self.actor = path, read_only, actor

    # -- construction
    @classmethod
    def load(cls, path: Path, read_only: bool = False) -> "FakeGitHub":
        path = Path(path)
        state = json.loads(path.read_text()) if path.exists() and path.stat().st_size else {}
        return cls(state, path, read_only, actor=state.get("_actor", DEFAULT_ACTOR))

    @classmethod
    def empty(cls, repo: str = "acme/app", default_branch: str = "main", **kw) -> "FakeGitHub":
        g = cls(**kw)
        g.repo(repo, default_branch)
        return g

    def as_actor(self, login: str) -> "FakeGitHub":
        """The same state, writes made by login (a person, a bot or the harness)."""
        return FakeGitHub(self.state, self.path, self.read_only, actor=login)

    def save(self) -> None:
        if self.path:
            self.path.write_text(json.dumps(self.state, indent=1, sort_keys=True))

    # -- state helpers for tests and handlers
    def repo(self, name: str, default_branch: str = "main") -> dict:
        return self.state["repos"].setdefault(name, {
            "default_branch": default_branch, "issues": {}, "comments": {}, "labels": {}, "timeline": {},
            "collaborators": {}, "variables": {}, "pulls": {}, "next_number": 1})

    def now(self) -> str:
        return self.state["_now"]

    def tick(self, seconds: int = 1) -> str:
        t = datetime.strptime(self.state["_now"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        self.state["_now"] = (t + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return self.state["_now"]

    def new_id(self) -> int:
        self.state["_next_id"] += 1
        return self.state["_next_id"]

    def user(self, login: str | None = None) -> dict:
        login = login or self.actor
        return {"login": login, "type": "Bot" if login.endswith("[bot]") else "User"}

    def writes(self, method: str | None = None) -> list:
        return [w for w in self.state["_writes"] if method is None or w[1] == method]

    # -- the GitHub interface
    def request(self, method, path, body=None, params=None, headers=None):
        method = method.upper()
        path = path.split("?", 1)[0]
        write = is_write(method, path, body)
        if write and self.read_only:
            raise GitHubError(0, "write refused: this client is read-only", path)
        for m, _pattern, rx, fn, _src in routes():
            if m != method:
                continue
            hit = rx.match(path)
            if not hit:
                continue
            status, data = fn(self, {k: urllib.parse.unquote(v) for k, v in hit.groupdict().items()}, body, dict(params or {}))
            if write:
                self.state["_writes"].append([self.actor, method, path, copy.deepcopy(body)])
                self.tick()
                self.save()
            if status >= 400:
                raise GitHubError(status, (data or {}).get("message", "error") if isinstance(data, dict) else "error", path)
            return copy.deepcopy(data)
        raise GitHubError(404, "Not Found (no fakegh handler)", path)
