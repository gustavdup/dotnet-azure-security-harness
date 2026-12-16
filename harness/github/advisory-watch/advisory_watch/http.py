"""HTTP access for feeds.

Only hosts on the allowlist can be fetched, so a typo or a tampered config can
not turn the watcher into a client for some other endpoint. Redirects are
followed by hand (at most MAX_REDIRECTS hops) and every hop must be https and on
the allowlist; the token and API key headers are rebuilt per hop, so they only
ever go to their own host. A body larger than max_bytes (counted after
decompression) or a fetch that takes longer than deadline_seconds in all is
refused. Network errors are retried with backoff (fetches only, never a FAIL).
Anything still failing raises FeedError, which the runner reports as ERROR for
that feed. An off-list host, a non-https hop, too many redirects or an oversize
body is never retried and is named in the error.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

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


MAX_REDIRECTS = 5
DEFAULT_MAX_BYTES = 64 * 1024 * 1024     # the largest feed today (KEV) is about 2 MB
DEFAULT_DEADLINE_SECONDS = 120.0         # one fetch, all hops and the whole body
_CHUNK = 64 * 1024


class FeedError(Exception):
    """A feed could not be reached or parsed. Always reported as ERROR."""


class FeedRefused(FeedError):
    """The fetch broke a rule (host not on the allowlist, not https, too many redirects, body too
    large, too slow). Never retried: retrying cannot make it allowed."""


def check_url(url: str) -> str:
    """The host of url when it may be fetched; FeedRefused otherwise."""
    u = urlparse(url)
    host = u.hostname or ""
    if u.scheme != "https":
        raise FeedRefused(f"{url[:200]}: only https is allowed (scheme {u.scheme!r})")
    if host not in ALLOWED_HOSTS:
        raise FeedRefused(f"host {host!r} is not on the feed allowlist")
    if u.username or u.password or (u.port not in (None, 443)):
        raise FeedRefused(f"{host}: user info or a port other than 443 is not allowed")
    return host


def _headers_for(host: str, extra: dict | None) -> dict:
    """Request headers for one hop: credentials only for their own host."""
    hdrs = dict(extra or {})
    for k in [k for k in hdrs if k.lower() in ("authorization", "apikey", "cookie")]:
        del hdrs[k]
    if host == "api.github.com":
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        hdrs.setdefault("Accept", "application/vnd.github+json")
        hdrs.setdefault("X-GitHub-Api-Version", "2022-11-28")
    if host == "services.nvd.nist.gov" and os.environ.get("NVD_API_KEY"):
        hdrs["apiKey"] = os.environ["NVD_API_KEY"]
    return hdrs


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
    def __init__(self, timeout: float = 30.0, retries: int = 2, backoff: float = 2.0,
                 max_bytes: int = DEFAULT_MAX_BYTES, deadline: float = DEFAULT_DEADLINE_SECONDS, session=None):
        if session is None:
            import requests  # imported here so tests never need a real session

            session = requests.Session()
        self._session = session
        self._session.headers["User-Agent"] = USER_AGENT
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff
        self.max_bytes = int(max_bytes)
        self.deadline = float(deadline)

    def _read(self, r, url: str, t0: float) -> str:
        """The body as text, refusing more than max_bytes (decoded) or a read past the deadline."""
        declared = r.headers.get("Content-Length")
        if declared and declared.isdigit() and int(declared) > self.max_bytes:
            raise FeedRefused(f"{url}: response too large ({declared} bytes declared, limit {self.max_bytes})")
        buf = bytearray()
        for chunk in r.iter_content(chunk_size=_CHUNK):
            buf += chunk
            if len(buf) > self.max_bytes:
                raise FeedRefused(f"{url}: response too large (over {self.max_bytes} bytes)")
            if time.monotonic() - t0 > self.deadline:
                raise FeedRefused(f"{url}: fetch took longer than {self.deadline:g} s")
        enc = r.encoding or "utf-8"
        try:
            return bytes(buf).decode(enc, errors="replace")
        except LookupError:
            return bytes(buf).decode("utf-8", errors="replace")

    def _once(self, url: str, params: dict | None, headers: dict | None) -> HttpResponse:
        """One fetch: redirects followed by hand, each hop checked."""
        t0 = time.monotonic()
        current, cur_params = url, params
        for hop in range(MAX_REDIRECTS + 1):
            host = check_url(current)
            r = self._session.get(current, params=cur_params, headers=_headers_for(host, headers),
                                  timeout=self.timeout, allow_redirects=False, stream=True)
            try:
                if r.status_code in (301, 302, 303, 307, 308):
                    loc = r.headers.get("Location") or r.headers.get("location")
                    if not loc:
                        raise FeedError(f"{current}: HTTP {r.status_code} without a Location")
                    nxt = urljoin(r.url or current, loc)
                    try:
                        check_url(nxt)
                    except FeedRefused as exc:
                        raise FeedRefused(f"{url}: redirect hop {hop + 1} refused: {exc}") from None
                    current, cur_params = nxt, None   # the Location carries its own query
                    if time.monotonic() - t0 > self.deadline:
                        raise FeedRefused(f"{url}: fetch took longer than {self.deadline:g} s")
                    continue
                if r.status_code >= 400:
                    return HttpResponse(r.url or current, r.status_code, "", {k.lower(): v for k, v in r.headers.items()})
                text = self._read(r, url, t0)
                return HttpResponse(r.url or current, r.status_code, text, {k.lower(): v for k, v in r.headers.items()})
            finally:
                r.close()
        raise FeedRefused(f"{url}: more than {MAX_REDIRECTS} redirects")

    def get(self, url: str, params: dict | None = None, headers: dict | None = None) -> HttpResponse:
        check_url(url)
        last_exc: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                resp = self._once(url, params, headers)
            except FeedRefused:
                raise
            except (OSError, FeedError) as exc:   # requests.RequestException is an OSError
                last_exc = exc
            else:
                if resp.status < 400:
                    return resp
                last_exc = FeedError(f"{url}: HTTP {resp.status}")
                if resp.status < 500 and resp.status not in (403, 429):
                    break  # a 4xx other than throttling will not fix itself
            if attempt < self.retries:
                time.sleep(self.backoff * (2**attempt))
        raise FeedError(f"{url}: {last_exc}")
