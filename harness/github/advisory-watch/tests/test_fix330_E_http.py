"""M6 (3.3.0 review): the feed host allowlist holds on every redirect hop, credentials go only to
their own host, and a body over the size cap or a fetch past the deadline is refused (fail closed,
named, never retried)."""
import re

import pytest

from advisory_watch import http as H
from advisory_watch.http import FeedError, FeedRefused, Http

KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
GH = "https://api.github.com/advisories"


class FakeResp:
    def __init__(self, url, status=200, body=b"{}", headers=None, chunks=None):
        self.url = url
        self.status_code = status
        self.headers = dict(headers or {})
        self._body = body
        self._chunks = chunks
        self.encoding = "utf-8"
        self.closed = False

    def iter_content(self, chunk_size=1):
        if self._chunks is not None:
            yield from self._chunks
            return
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i:i + chunk_size]

    def close(self):
        self.closed = True


class FakeSession:
    """url -> FakeResp (or a list of them, served in order)."""

    def __init__(self, routes):
        self.routes = routes
        self.headers = {}
        self.calls = []

    def get(self, url, params=None, headers=None, timeout=None, allow_redirects=True, stream=False):
        assert allow_redirects is False and stream is True, "redirects must be followed by hand, bodies streamed"
        self.calls.append((url, dict(headers or {})))
        r = self.routes.get(url)
        if r is None:
            raise AssertionError(f"unexpected fetch {url}")
        return r.pop(0) if isinstance(r, list) else r


def mk(routes, **kw):
    kw.setdefault("retries", 2)
    kw.setdefault("backoff", 0)
    return Http(session=FakeSession(routes), **kw)


def test_plain_fetch_still_works():
    h = mk({KEV: FakeResp(KEV, body=b'{"ok": true}')})
    r = h.get(KEV)
    assert r.status == 200 and r.json() == {"ok": True}


def test_redirect_to_an_off_list_host_is_refused_and_not_retried():
    h = mk({GH: FakeResp(GH, 302, headers={"Location": "https://evil.example.net/feed.json"})})
    with pytest.raises(FeedRefused) as e:
        h.get(GH)
    msg = str(e.value)
    assert "redirect hop 1 refused" in msg and "not on the feed allowlist" in msg
    assert re.search(r"\bevil\.example\.net\b", msg), msg
    assert len(h._session.calls) == 1, "a refused redirect is never retried and never fetched"


def test_redirect_to_http_is_refused():
    h = mk({GH: FakeResp(GH, 301, headers={"Location": "http://api.github.com/advisories"})})
    with pytest.raises(FeedRefused, match="only https"):
        h.get(GH)


def test_relative_redirect_on_list_is_followed():
    target = "https://api.github.com/advisories?page=2"
    h = mk({GH: FakeResp(GH, 302, headers={"Location": "/advisories?page=2"}),
            target: FakeResp(target, body=b"[]")})
    assert h.get(GH).json() == []


def test_redirect_loop_is_capped():
    h = mk({GH: [FakeResp(GH, 302, headers={"Location": GH}) for _ in range(H.MAX_REDIRECTS + 2)]})
    with pytest.raises(FeedRefused, match="more than"):
        h.get(GH)


def test_token_goes_only_to_api_github_com(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "t0ken")
    dest = "https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json"
    h = mk({GH: FakeResp(GH, 302, headers={"Location": dest}), dest: FakeResp(dest, body=b"{}")})
    h.get(GH, headers={"Authorization": "Bearer caller-supplied"})
    (u1, h1), (u2, h2) = h._session.calls
    assert h1["Authorization"] == "Bearer t0ken"
    assert not any(k.lower() == "authorization" for k in h2), "the token must not follow a redirect to another host"


def test_first_url_off_list_is_refused():
    h = mk({})
    with pytest.raises(FeedRefused, match="not on the feed allowlist"):
        h.get("https://example.org/x.json")


def test_port_and_userinfo_are_refused():
    with pytest.raises(FeedRefused):
        mk({}).get("https://www.cisa.gov:8443/x.json")
    with pytest.raises(FeedRefused):
        mk({}).get("https://user:pw" + "@" + "www.cisa.gov/x.json")


def test_declared_oversize_body_is_refused_before_reading():
    r = FakeResp(KEV, headers={"Content-Length": str(10 * 1024 * 1024)}, chunks=[])
    h = mk({KEV: r}, max_bytes=1024 * 1024)
    with pytest.raises(FeedRefused, match="too large"):
        h.get(KEV)
    assert r.closed and len(h._session.calls) == 1


def test_streamed_oversize_body_is_refused():
    # No Content-Length (chunked, or a compressed body that expands): counted as it is read.
    h = mk({KEV: FakeResp(KEV, chunks=[b"x" * 600, b"x" * 600])}, max_bytes=1000)
    with pytest.raises(FeedRefused, match="over 1000 bytes"):
        h.get(KEV)


def test_slow_body_past_the_deadline_is_refused(monkeypatch):
    clock = iter([0.0] + [float(i * 100) for i in range(1, 50)])
    monkeypatch.setattr(H.time, "monotonic", lambda: next(clock))
    h = mk({KEV: FakeResp(KEV, chunks=[b"a", b"b", b"c"])}, deadline=150)
    with pytest.raises(FeedRefused, match="longer than 150 s"):
        h.get(KEV)


def test_server_error_is_retried_then_feed_error():
    h = mk({KEV: [FakeResp(KEV, 503), FakeResp(KEV, 503), FakeResp(KEV, 503)]})
    with pytest.raises(FeedError) as e:
        h.get(KEV)
    assert not isinstance(e.value, FeedRefused) and "HTTP 503" in str(e.value)
    assert len(h._session.calls) == 3


def test_refused_fetch_is_error_for_that_feed(tmp_path, components, rules):
    """End to end: a feed whose host redirects off the list is ERROR, named, never a pass."""
    from advisory_watch.feeds.base import FetchContext
    from advisory_watch.feeds.cisa_kev import CisaKev

    h = mk({KEV: FakeResp(KEV, 302, headers={"Location": "https://attacker.example/kev.json"})})
    with pytest.raises(FeedError, match="attacker.example"):
        CisaKev().fetch(FetchContext(http=h, components=components, cache={}, options={}))
