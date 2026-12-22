"""The common feed adapter interface."""
from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..http import FeedError, HttpResponse
from ..models import Advisory, Component

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


@dataclass
class FetchContext:
    http: object  # anything with get(url, params=None, headers=None) -> HttpResponse
    components: list[Component]
    cache: dict  # adapter-private, persisted in state
    baseline: bool = False
    options: dict = field(default_factory=dict)
    now: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    # The manifest changed since this feed's last good run (a new component or a corrected version):
    # feeds that read a lookback window read a long one this run (3.3.0 review M18).
    full_history: bool = False


@dataclass
class FeedResult:
    advisories: list[Advisory]
    items_fetched: int
    notes: list[str] = field(default_factory=list)


class FeedAdapter(ABC):
    """One public vulnerability feed.

    fetch() must either return a FeedResult or raise. Any exception, not only
    FeedError, is reported as ERROR for this feed and never as PASS. Adapters
    must check the shape of what they parse and raise FeedError when it is not
    what they expect, rather than return an empty list.
    """

    feed_id: str = ""
    description: str = ""
    # Minimum minutes between polls, for sources that ask for a slower cadence.
    min_interval_minutes: int = 0
    # The component attribute this feed matches on (for example dotnet_channel), when it matches on
    # one only. An estate run (--scope estate) in which no component has it does not read the feed:
    # NOT_CONFIGURED, with the reason, never ERROR (3.4.2). A repo run still fails closed (ERROR).
    match_field: str = ""

    @abstractmethod
    def fetch(self, ctx: FetchContext) -> FeedResult:
        raise NotImplementedError


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise FeedError(msg)


def cves_in(text: str) -> list[str]:
    return sorted({c.upper() for c in CVE_RE.findall(text or "")})


def get_json(ctx: FetchContext, url: str, **kw):
    r: HttpResponse = ctx.http.get(url, **kw)
    return r.json()
