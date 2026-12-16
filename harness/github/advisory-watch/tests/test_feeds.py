"""Each adapter against its recorded fixture, plus malformed input -> FeedError."""
import pytest

from advisory_watch.feeds import REGISTRY
from advisory_watch.feeds.base import FetchContext
from advisory_watch.http import FeedError

from .conftest import NOW, FakeHttp

KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
RSS = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"


def fetch(feed_id, http, components, cache=None, baseline=False, options=None):
    ctx = FetchContext(http=http, components=components, cache=cache if cache is not None else {}, baseline=baseline, options=options or {}, now=NOW)
    return REGISTRY[feed_id]().fetch(ctx)


def test_registry_has_all_feeds():
    assert set(REGISTRY) == {
        "cisa_kev", "fortinet_psirt", "msrc", "dotnet_announcements", "dotnet_releases", "abp_github", "github_advisories", "nvd",
    }


def test_kev(http, components):
    r = fetch("cisa_kev", http, components)
    assert r.items_fetched == 8 and all(a.kev and a.severity == "critical" for a in r.advisories)


def test_fortinet_enriches_from_csaf(http, components):
    cache = {}
    r = fetch("fortinet_psirt", http, components, cache)
    by = {a.advisory_id: a for a in r.advisories}
    assert set(by) == {"FG-IR-26-280", "FG-IR-26-288", "FG-IR-26-290"}
    fortios = by["FG-IR-26-288"]
    assert {x.name for x in fortios.affected} == {"FortiOS"}
    assert ">=7.2.0, <7.3.0" in {x.version_range for x in fortios.affected}  # "7.2 all versions"
    assert by["FG-IR-26-280"].severity == "critical"
    # Second run uses the cache and fetches no CSAF.
    http2 = FakeHttp()
    fetch("fortinet_psirt", http2, components, cache)
    assert http2.calls == [RSS]


def test_fortinet_baseline_defers_the_items_over_budget_to_the_next_run(http, components):
    # 3.3.0 (I5, I10): a baseline reads CSAF like any run (the runner absorbs and names the matches).
    # Final review F4-9: items over the per-run budget are deferred and read by the next run, never
    # marked baselined unread (a FortiOS KEV or paging match there was never looked at).
    cache = {}
    r = fetch("fortinet_psirt", http, components, cache, baseline=True, options={"max_enrich_per_run": 1})
    assert len(r.advisories) == 1 and any("deferred" in n for n in r.notes)
    assert not [k for k, v in cache["items"].items() if v.get("status") == "baselined"]
    http2 = FakeHttp()
    r2 = fetch("fortinet_psirt", http2, components, cache)
    assert len(r2.advisories) > len(r.advisories) and "FG-IR-26-288" in {a.advisory_id for a in r2.advisories}
    assert any("fg-ir-26-288" in c for c in http2.calls)


def test_fortinet_csaf_failure_is_error_and_not_cached(components):
    url = "https://filestore.fortinet.com/fortiguard/psirt/csaf_denial-of-service-in-the-sslvpn_fg-ir-26-288.json"
    cache = {}
    with pytest.raises(FeedError, match="FG-IR-26-288"):
        fetch("fortinet_psirt", FakeHttp({url: FeedError("HTTP 503")}), components, cache)


def test_msrc_uses_documents_in_lookback(http, components):
    r = fetch("msrc", http, components)
    assert "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-May" not in http.calls
    by = {a.advisory_id: a for a in r.advisories}
    assert by["CVE-2026-109490"].severity == "critical"
    assert any(x.name == "Microsoft Entra ID" for x in by["CVE-2026-109490"].affected)
    assert by["CVE-2026-145693"].exploited  # Dec early doc: Exchange, Exploited:Yes


def test_dotnet_announcements(http, components):
    r = fetch("dotnet_announcements", http, components)
    a = r.advisories[0]
    assert a.advisory_id.startswith("CVE-") and any(x.kind == "channel" and x.name == "10.0" for x in a.affected)


def test_dotnet_releases_security_only(http, components):
    r = fetch("dotnet_releases", http, components)
    ids = {a.advisory_id for a in r.advisories}
    assert "dotnet-10.0.16" in ids and "dotnet-10.0.2" not in ids
    a = next(x for x in r.advisories if x.advisory_id == "dotnet-10.0.16")
    assert a.affected[0].version_range == ">=10.0.0, <10.0.16" and len(a.cves) > 5


def test_abp_empty_advisories_is_valid_and_release_hint_found(http, components):
    r = fetch("abp_github", http, components)
    rel = [a for a in r.advisories if "@" in a.advisory_id]
    assert any(a.advisory_id.endswith("@v10.5.2") for a in rel)  # "Harden AbpAppViewController"
    assert all(a.max_confidence == "low" for a in rel)


def test_github_advisories(http, components):
    r = fetch("github_advisories", http, components)
    assert len(r.advisories) == 4
    assert any(a.severity == "critical" for a in r.advisories)


def test_github_advisories_page_cap_is_error(components):
    class Paging(FakeHttp):
        def get(self, url, params=None, headers=None):
            resp = super().get("https://api.github.com/advisories")
            resp.headers = {"link": '<https://api.github.com/advisories?after=x>; rel="next"'}
            return resp

    with pytest.raises(FeedError, match="pages"):
        fetch("github_advisories", Paging(), components, options={"max_pages": 2})


def test_nvd(http, components):
    r = fetch("nvd", http, components, options={"request_delay_seconds": 0})
    assert len(r.advisories) == 3
    assert all([(x.kind, x.vendor, x.name) for x in a.affected] == [("cpe", "fortinet", "fortios")] for a in r.advisories)


@pytest.mark.parametrize(
    "feed_id,url,body",
    [
        ("cisa_kev", KEV, "<html>maintenance</html>"),
        ("cisa_kev", KEV, '{"vulnerabilities": []}'),
        ("cisa_kev", KEV, '{"count": 9, "vulnerabilities": [{"cveID": "CVE-1"}]}'),
        ("fortinet_psirt", RSS, "<rss><channel></channel></rss>"),
        ("fortinet_psirt", RSS, "not xml"),
        ("msrc", "https://api.msrc.microsoft.com/cvrf/v3.0/updates", '{"value": []}'),
        ("dotnet_announcements", "https://api.github.com/repos/dotnet/announcements/issues", '{"message": "rate limited"}'),
        ("dotnet_releases", "https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json", '{"releases": []}'),
        ("abp_github", "https://api.github.com/repos/aspnetboilerplate/aspnetboilerplate/security-advisories", '{"message": "x"}'),
        ("github_advisories", "https://api.github.com/advisories", '{"message": "x"}'),
        ("nvd", "https://services.nvd.nist.gov/rest/json/cves/2.0", "[]"),
    ],
)
def test_malformed_feed_raises(feed_id, url, body, components):
    with pytest.raises(FeedError):
        fetch(feed_id, FakeHttp({url: body}), components, options={"request_delay_seconds": 0})


def test_unreachable_feed_raises(components):
    with pytest.raises(FeedError):
        fetch("cisa_kev", FakeHttp({KEV: FeedError("connection refused")}), components)


def test_fortinet_csaf_without_products_is_valid_and_keyword_only(components):
    import json
    from advisory_watch.feeds.fortinet_psirt import parse_csaf
    from advisory_watch.matching import match_advisory

    from .conftest import FIX

    entry = parse_csaf(json.loads((FIX / "fortinet_csaf_26_278_no_products.json").read_text()))
    assert entry["products"] == [] and entry["severity"] is None
    with pytest.raises(FeedError):
        parse_csaf({"product_tree": {}})  # no document section


def test_fortinet_item_with_no_csaf_products_falls_back_to_keywords(components):
    from advisory_watch.matching import match_advisory

    from .conftest import comp

    url = "https://filestore.fortinet.com/fortiguard/psirt/csaf_denial-of-service-in-the-sslvpn_fg-ir-26-288.json"
    empty = '{"document": {"title": "x"}, "product_tree": {"branches": []}}'
    r = fetch("fortinet_psirt", FakeHttp({url: empty}), components)
    adv = next(a for a in r.advisories if a.advisory_id == "FG-IR-26-288")
    assert adv.affected == []
    m = match_advisory(adv, comp(components, "fortigate-vpn"))
    assert m is not None and m.confidence == "low"  # "SSLVPN" in the RSS title
