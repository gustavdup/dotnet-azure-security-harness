"""The one GitHub client every self-improvement module uses (4.0.0, group F0).

    gh = client()                 # HttpGitHub (api.github.com) or, offline, the plants' FakeGitHub
    gh = GuardedGitHub(gh, check) # check() runs before every write: the kill switch (plan 3.9)
    gh.request("GET", "/repos/o/r/issues/5")
    gh.request("POST", "/repos/o/r/issues", {"title": ..., "body": ...})
    for item in gh.paginate("/repos/o/r/issues/5/timeline"): ...

No module builds its own urllib call or runs `gh`: a fake must see every call, and every write
must pass the switch. Paths are api.github.com paths ("/repos/..."); bodies and answers are JSON.

Offline: HARNESS_SI_FAKEGH=<state.json> makes client() return the in-process FakeGitHub from
harness/validate/plants/fakegh/fakeapi.py (handlers in fakegh/handlers/). It is refused inside
GitHub Actions (GITHUB_ACTIONS=true), so a workflow can never be pointed at a fake.

Binding contract: scratchpad naming-400.md section 6.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable, Iterator, Protocol

API = "https://api.github.com"
FAKE_ENV = "HARNESS_SI_FAKEGH"
TOKEN_ENV = "GH_API_TOKEN"
WRITE_METHODS = ("POST", "PATCH", "PUT", "DELETE")


def is_write(method: str, path: str, body=None) -> bool:
    """A call that changes something: POST, PATCH, PUT, DELETE, except a GraphQL query (a GraphQL
    mutation, or anything not plainly a query, counts as a write)."""
    if method.upper() not in WRITE_METHODS:
        return False
    if path == "/graphql" and isinstance(body, dict):
        q = str(body.get("query", "")).lstrip()
        return not (q.startswith("query") or q.startswith("{"))
    return True


class GitHubError(Exception):
    """GitHub answered with an error (status >= 400) or could not be reached (status 0)."""

    def __init__(self, status: int, message: str, path: str = ""):
        super().__init__(f"GitHub {status} on {path}: {message}"[:500])
        self.status, self.message, self.path = status, message, path


class GitHub(Protocol):
    def request(self, method: str, path: str, body: dict | list | None = None, params: dict | None = None,
                headers: dict | None = None): ...

    def paginate(self, path: str, params: dict | None = None, key: str | None = None,
                 max_pages: int = 10) -> Iterator[dict]: ...

    def graphql(self, query: str, variables: dict | None = None, headers: dict | None = None) -> dict: ...


class _Base:
    def paginate(self, path: str, params: dict | None = None, key: str | None = None, max_pages: int = 10):
        params = dict(params or {})
        params.setdefault("per_page", 100)
        for page in range(1, max_pages + 1):
            params["page"] = page
            data = self.request("GET", path, params=params)
            items = data.get(key, []) if key and isinstance(data, dict) else data
            if not isinstance(items, list):
                raise GitHubError(0, "expected a list", path)
            yield from items
            if len(items) < params["per_page"]:
                return

    def graphql(self, query: str, variables: dict | None = None, headers: dict | None = None) -> dict:
        data = self.request("POST", "/graphql", {"query": query, "variables": variables or {}}, headers=headers)
        if isinstance(data, dict) and data.get("errors"):
            raise GitHubError(200, "; ".join(str(e.get("message", e)) for e in data["errors"])[:300], "/graphql")
        return (data or {}).get("data") or {}


class HttpGitHub(_Base):
    """api.github.com with a token. read_only=True refuses every write before it is sent."""

    def __init__(self, token: str, read_only: bool = False, api: str = API, timeout: int = 30):
        self.token, self.read_only, self.api, self.timeout = token.strip(), read_only, api, timeout

    def request(self, method, path, body=None, params=None, headers=None):
        method = method.upper()
        if self.read_only and is_write(method, path, body):
            raise GitHubError(0, "write refused: this client is read-only", path)
        url = self.api + path + (("?" + urllib.parse.urlencode(params)) if params else "")
        h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
             "User-Agent": "harness-self-improve", "Authorization": f"Bearer {self.token}"}
        h.update(headers or {})
        data = json.dumps(body).encode() if body is not None else None
        if data is not None:
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 - fixed https host
                raw = r.read()
        except urllib.error.HTTPError as exc:
            try:
                msg = json.loads(exc.read() or b"{}").get("message", "")
            except (ValueError, AttributeError):
                msg = ""
            raise GitHubError(exc.code, msg or exc.reason or "error", path) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise GitHubError(0, type(exc).__name__, path) from None
        return json.loads(raw) if raw else None


class GuardedGitHub(_Base):
    """Calls check() before every write (POST, PATCH, PUT, DELETE other than a GraphQL read).
    check raises config.SwitchedOff (or anything else) to stop the write; reads pass through."""

    def __init__(self, inner, check: Callable[[], None]):
        self.inner, self.check = inner, check

    def request(self, method, path, body=None, params=None, headers=None):
        if is_write(method, path, body):
            self.check()
        return self.inner.request(method, path, body=body, params=params, headers=headers)


def fakegh_dir() -> Path:
    from .. import paths
    return paths.home() / "validate" / "plants" / "fakegh"


def client(env: dict | None = None, token_env: str = TOKEN_ENV, read_only: bool = False):
    """The client for this run. Offline (HARNESS_SI_FAKEGH set, never in Actions): the FakeGitHub."""
    env = os.environ if env is None else env
    fake = str(env.get(FAKE_ENV, "")).strip()
    if fake:
        if str(env.get("GITHUB_ACTIONS", "")).lower() == "true":
            raise GitHubError(0, f"{FAKE_ENV} is refused inside GitHub Actions", "")
        d = str(fakegh_dir())
        if d not in sys.path:
            sys.path.insert(0, d)
        import fakeapi  # noqa: PLC0415 - offline only
        return fakeapi.FakeGitHub.load(Path(fake), read_only=read_only)
    token = str(env.get(token_env, "")).strip()
    if not token:
        raise GitHubError(0, f"no token: {token_env} is not set", "")
    return HttpGitHub(token, read_only=read_only)


def read_variable(gh, repo: str, name: str):
    """A repo variable's value as GitHub has it now (None when it does not exist). Raises GitHubError
    when it cannot be read: callers treat that as the switch being off (fail closed)."""
    try:
        return (gh.request("GET", f"/repos/{repo}/actions/variables/{name}") or {}).get("value")
    except GitHubError as exc:
        if exc.status == 404:
            return None
        raise


VARS_TOKEN_ENV = "HARNESS_SI_VARS_TOKEN"


class SwitchUnreadable(GitHubError):
    """A switch variable could not be read live (FX-R1a, SI-2): nothing is written, and the command
    is red (exit 2), never "off and green"."""


def unwrap(gh):
    """The client under any GuardedGitHub wrappers (L47-2: a guarded App client is still a real client;
    seen as "not HttpGitHub", the switch was read through the API, which answers 403 in a job)."""
    seen = 0
    while isinstance(gh, GuardedGitHub) and seen < 10:
        gh, seen = gh.inner, seen + 1
    return gh


def live_variable(gh, repo: str, name: str, env: dict | None = None):
    """A switch or setting variable as fresh as this job can read it (None when not set).

    - HARNESS_SI_VARS_TOKEN set (a token that holds the Variables: read permission): read from
      GitHub now with that token.
    - Inside GitHub Actions (GITHUB_ACTIONS=true) with a real client (HttpGitHub: the job token or
      an App token): the job's environment, which the workflow fills from the `vars` context as the
      job starts. That token is never used for it: GitHub answers 403 to /actions/variables for a
      workflow token (FX-R1a live check), whatever its `actions:` scope, and
      actions/create-github-app-token cannot ask for Variables.
    - Elsewhere (a person's own token, the offline fake, a test's stub): through `gh`, read now.
    A live read that fails raises GitHubError; the callers fail closed and red."""
    env = os.environ if env is None else env
    token = str(env.get(VARS_TOKEN_ENV, "")).strip()
    if token:
        value = read_variable(HttpGitHub(token, read_only=True), repo, name)
        if value is None and str(env.get(name) or "").strip():
            # SEC5-8: the run started with a value, the repository has none: an organisation or
            # environment variable, which the reader token (repository variables only) cannot see.
            # Not "off" in silence: the job stops red and says so.
            raise GitHubError(404, f"{name} is not a repository variable (this run started with a value from an "
                                   "organisation or environment variable); the reader token reads repository "
                                   "variables only: keep the switch as a repository variable", "vars")
        return value
    if str(env.get("GITHUB_ACTIONS", "")).strip().lower() == "true" and isinstance(unwrap(gh), HttpGitHub):
        # `${{ vars.X }}` gives "" for an unset variable, so a name missing from the environment means
        # the workflow did not pass it: unknown, never "off" or "nobody" (SIGATE2-6).
        if name not in env:
            raise GitHubError(0, f"{name} was not passed by the workflow (env: ${{{{ vars.{name} }}}})", "env")
        return str(env.get(name))
    return read_variable(gh, repo, name)


def job_variable(gh, repo: str, name: str, env: dict | None = None):
    """A variable whose job-start value is enough (the agent logins): the job's environment when the
    workflow put it there, else as live_variable reads it."""
    env = os.environ if env is None else env
    if name in env:
        return str(env.get(name) or "")
    return live_variable(gh, repo, name, env)


def permission(gh, repo: str, login: str) -> str:
    """admin | maintain | write | triage | read | none, as GitHub reports it now (plan A8)."""
    try:
        data = gh.request("GET", f"/repos/{repo}/collaborators/{urllib.parse.quote(login)}/permission") or {}
    except GitHubError as exc:
        if exc.status == 404:
            return "none"
        raise
    return str(data.get("role_name") or data.get("permission") or "none")
