"""HTTP access for feeds.

Only hosts on the allowlist can be fetched, so a typo or a tampered config can
not turn the watcher into a client for some other endpoint. Network errors are
retried with backoff (fetches only, never a FAIL). Anything still failing raises
FeedError, which the runner reports as INFRA for that feed.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

USER_AGENT = "advisory-watch/0.1 (preventive security harness; +https://github.com)"

ALLOWED_HOSTS = {
    "www.cisa.gov",
    "filestore.fortinet.com",
    "api.msrc.microsoft.com",
    "api.github.com",
    "github.com",
    "builds.dotnet.microsoft.com",
    "services.nvd.nist.gov",
}


class FeedError(Exception):
    """A feed could not be reached or parsed. Always reported as INFRA."""


@dataclass
class HttpResponse:
    url: str
    status: int
    text: str
    headers: dict = field(default_factory=dict)  # lower-case keys

    def json(self):
        try:
            return json.loads(self.text)
        except json.JSONDecodeError as exc:
            raise FeedError(f"{self.url}: response is not valid JSON ({exc})") from exc


class Http:
    def __init__(self, timeout: float = 30.0, retries: int = 2, backoff: float = 2.0):
        import requests  # imported here so tests never need a real session

        self._session = requests.Session()
        self._session.headers["User-Agent"] = USER_AGENT
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff

    def get(self, url: str, params: dict | None = None, headers: dict | None = None) -> HttpResponse:
        import requests

        host = urlparse(url).hostname or ""
        if host not in ALLOWED_HOSTS:
            raise FeedError(f"host {host!r} is not on the feed allowlist")
        hdrs = dict(headers or {})
        if host == "api.github.com":
            token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
            if token:
                hdrs.setdefault("Authorization", f"Bearer {token}")
            hdrs.setdefault("Accept", "application/vnd.github+json")
            hdrs.setdefault("X-GitHub-Api-Version", "2022-11-28")
        if host == "services.nvd.nist.gov" and os.environ.get("NVD_API_KEY"):
            hdrs.setdefault("apiKey", os.environ["NVD_API_KEY"])
        last_exc: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                r = self._session.get(url, params=params, headers=hdrs, timeout=self.timeout)
            except requests.RequestException as exc:
                last_exc = exc
            else:
                if r.status_code < 400:
                    return HttpResponse(r.url, r.status_code, r.text, {k.lower(): v for k, v in r.headers.items()})
                last_exc = FeedError(f"{url}: HTTP {r.status_code}")
                if r.status_code < 500 and r.status_code not in (403, 429):
                    break  # a 4xx other than throttling will not fix itself
            if attempt < self.retries:
                time.sleep(self.backoff * (2**attempt))
        raise FeedError(f"{url}: {last_exc}")
