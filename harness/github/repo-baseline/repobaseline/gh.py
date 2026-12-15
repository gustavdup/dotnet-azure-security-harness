"""Thin wrapper around `gh api`.

Safety: GhRunner refuses any non-GET call unless it was built with
allow_writes=True, which only the --apply path does. GET calls always pass
`--method GET` and never pass -f/-F field flags (gh switches to POST when
fields are given).
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass

API_HEADERS = ["-H", "Accept: application/vnd.github+json", "-H", "X-GitHub-Api-Version: 2022-11-28"]


class WriteRefused(Exception):
    """A write was attempted on a read-only runner."""


@dataclass
class Response:
    status: int            # HTTP status, or 0 when gh itself failed (not installed, no auth, network)
    data: object = None    # parsed JSON body, or None
    error: str = ""
    path: str = ""         # the API path asked for (verify names the token permission it needs)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


def parse_include_output(text: str) -> tuple[int, str]:
    """Split `gh api --include` output into (status, body)."""
    if not text.startswith("HTTP/"):
        return 0, text
    first = text.split("\n", 1)[0]
    try:
        status = int(first.split()[1])
    except (IndexError, ValueError):
        return 0, text
    for sep in ("\r\n\r\n", "\n\n"):
        if sep in text:
            return status, text.split(sep, 1)[1]
    return status, ""


class GhRunner:
    def __init__(self, allow_writes: bool = False, timeout: int = 60):
        self.allow_writes = allow_writes
        self.timeout = timeout

    def _run(self, args: list[str], stdin: str | None = None, accept: str | None = None) -> Response:
        headers = API_HEADERS if accept is None else ["-H", f"Accept: {accept}", *API_HEADERS[2:]]
        try:
            proc = subprocess.run(["gh", "api", *args, *headers], input=stdin,
                                  capture_output=True, text=True, timeout=self.timeout)
        except FileNotFoundError:
            return Response(0, None, "gh CLI not found")
        except subprocess.TimeoutExpired:
            return Response(0, None, "gh api timed out")
        status, body = parse_include_output(proc.stdout)
        data = None
        if body.strip():
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                data = None
        err = proc.stderr.strip() if status == 0 or status >= 400 else ""
        return Response(status, data, err)

    def get(self, path: str, accept: str | None = None) -> Response:
        """GET path. accept replaces the default media type (some endpoints return more with their
        own type, for example the team repository permission check)."""
        r = self._run(["--method", "GET", "--include", path], accept=accept)
        r.path = path
        return r

    def graphql(self, query: str) -> Response:
        """Read-only GraphQL query. Mutations are refused on every runner: verify only reads."""
        if query.lstrip().lower().startswith("mutation"):
            raise WriteRefused("GraphQL mutation refused: GhRunner.graphql is read-only")
        r = self._run(["--include", "graphql", "-f", f"query={query}"])
        r.path = "graphql"
        return r

    def send(self, method: str, path: str, body: dict | None = None) -> Response:
        if method.upper() == "GET":
            return self.get(path)
        if not self.allow_writes:
            raise WriteRefused(f"refused {method} {path}: runner is read-only")
        args = ["--method", method.upper(), "--include", path]
        if body is None:
            return self._run(args)
        return self._run([*args, "--input", "-"], stdin=json.dumps(body))
