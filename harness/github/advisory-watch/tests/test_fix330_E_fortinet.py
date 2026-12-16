"""I10 (3.3.0 review): a Fortinet advisory revised after it was first read is read again, so a
revision that adds FortiOS is matched."""
from datetime import timedelta

from advisory_watch.feeds import REGISTRY
from advisory_watch.feeds.base import FetchContext
from advisory_watch.matching import match_all

from .conftest import FIX, NOW, FakeHttp

URL_280 = "https://filestore.fortinet.com/fortiguard/psirt/csaf_path-confusion-vulnerability-in-gui_fg-ir-26-280.json"
RSS = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"
FORTIOS_CSAF = (FIX / "fortinet_csaf_26_288.json").read_text()   # a CSAF that lists FortiOS


def run(http, components, cache, now=NOW, **opt):
    ctx = FetchContext(http=http, components=components, cache=cache, options=opt, now=now)
    return REGISTRY["fortinet_psirt"]().fetch(ctx)


def _fg280(res, components):
    a = next(x for x in res.advisories if x.advisory_id == "FG-IR-26-280")
    return a, [m for m in match_all([a], components) if m.component.id == "fortigate-vpn" and m.confidence == "high"]


def test_revised_csaf_is_read_again_after_refresh_hours(components):
    cache = {}
    a1, m1 = _fg280(run(FakeHttp(), components, cache), components)
    assert "FortiOS" not in a1.title and not m1
    http2 = FakeHttp({URL_280: FORTIOS_CSAF})
    same_day = run(http2, components, cache, now=NOW + timedelta(hours=2))
    assert URL_280 not in http2.calls                  # within refresh_hours: the cached copy
    later = run(http2, components, cache, now=NOW + timedelta(hours=25))
    assert URL_280 in http2.calls
    _, m2 = _fg280(later, components)
    assert m2, "the revision that adds FortiOS must match"


def test_changed_rss_item_is_read_again_at_once(components):
    cache = {}
    run(FakeHttp(), components, cache)
    rss = (FIX / "fortinet_rss.xml").read_text().replace("FG-IR-26-280</title>", "FG-IR-26-280 (revised)</title>", 1)
    if rss == (FIX / "fortinet_rss.xml").read_text():
        # The fixture spells the title differently: change the item's pubDate instead.
        import re
        rss = re.sub(r"(<link>[^<]*26-280[^<]*</link>)", r"\1<pubDate>Mon, 14 Dec 2026 10:00:00 GMT</pubDate>", rss, count=1)
    http2 = FakeHttp({URL_280: FORTIOS_CSAF, RSS: rss})
    _, m = _fg280(run(http2, components, cache, now=NOW + timedelta(hours=1)), components)
    assert URL_280 in http2.calls and m


def test_baselined_item_is_read_when_revised(components):
    cache = {"items": {"FG-IR-26-280": {"status": "baselined", "sig": "old"}}}
    http = FakeHttp({URL_280: FORTIOS_CSAF})
    _, m = _fg280(run(http, components, cache), components)
    assert URL_280 in http.calls and m
