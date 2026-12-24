"""4.0.0-beta.5, SI-off readiness PR-2 (advisory watch accuracy).

D4: the dotnet-runtime KEV pattern matched ".NET Framework, SharePoint, Visual Studio" (CVE-2020-1147), so
a reseed of the test app's watch on 24 Dec 2026 paged it as critical. The shipped pattern now refuses any
".NET Framework", and the matcher tries a KEV pattern on each listed product, so seed manifests that keep
the old pattern are fixed too. The canary (CVE-2023-38180) and the other true .NET spellings still match.

D3: a vendor-managed item is closed as "no customer action" only when the vendor said No. An unknown
answer (an item from before 3.3.1, MSRC unreadable) keeps it open, and the run is ERROR when the feed
could not be read.
"""
import json
from datetime import timedelta
from pathlib import Path

import pytest

from advisory_watch import runner as R
from advisory_watch.feeds.base import FeedAdapter, FeedResult, FetchContext
from advisory_watch.feeds.cisa_kev import CisaKev
from advisory_watch.manifest import load_manifest
from advisory_watch.matching import match_all
from advisory_watch.models import Advisory, Affected
from advisory_watch.runner import EXIT_ERROR, EXIT_OK, RunOptions, run
from advisory_watch.tracking import TRACKED_SCHEMA

from .conftest import NOW, ROOT, FakeHttp
from .test_runner import Collect

REPO = ROOT.parents[2]
MANIFESTS = [ROOT / "stack-manifest.yml", REPO / "harness" / "templates" / "settings" / "stack-manifest.yml",
             REPO / ".harness" / "stack-manifest.yml"]
# The pattern every manifest shipped up to 4.0.0-beta.4, still in seed copies made from it.
OLD_PATTERN = r"(?<![\w.])\.NET\b(?! Framework$)"


def _kev_entry(cve, product, name="", vendor="Microsoft", added="2026-12-01", desc=""):
    return {"cveID": cve, "vendorProject": vendor, "product": product, "vulnerabilityName": name or f"{vendor} {product} Vulnerability",
            "dateAdded": added, "shortDescription": desc, "requiredAction": "Apply updates.", "dueDate": "2026-12-22"}


# Live KEV text (catalogue 2026.12.23). True: dotnet-runtime must match it. False: it must not.
KEV_CASES = [
    ("CVE-2023-38180", ".NET Core and Visual Studio", True),          # the template's kev_canary
    ("CVE-2026-90001", ".NET and Visual Studio", True),
    ("CVE-2026-90002", ".NET Framework and .NET", True),
    ("CVE-2026-90003", ".NET", True),
    ("CVE-2026-90004", "ASP.NET Core", True),
    ("CVE-2026-90005", "Kestrel", True),
    ("CVE-2020-1147", ".NET Framework, SharePoint, Visual Studio", False),   # the false page of 24 Dec
    ("CVE-2024-29059", ".NET Framework", False),
    ("CVE-2026-90006", "SharePoint, .NET Framework", False),
    ("CVE-2026-90007", "Visual Studio", False),
]


def _kev_advisories(entries):
    class H:
        def get(self, url, params=None, headers=None):
            class Resp:
                status = 200
                text = ""

                def json(_self):
                    return {"count": len(entries), "vulnerabilities": entries}
            return Resp()
    return CisaKev().fetch(FetchContext(http=H(), components=[], cache={}, options={})).advisories


def _dotnet_hits(advs, comps):
    return {m.advisory.advisory_id for m in match_all(advs, comps, "high") if m.component.id == "dotnet-runtime"}


# --------------------------------------------------------------------------- D4 matching


@pytest.mark.parametrize("path", MANIFESTS, ids=lambda p: str(p.relative_to(REPO)))
def test_shipped_manifests_match_dotnet_kev_text_but_not_dotnet_framework(path: Path):
    comps = load_manifest(path)
    advs = _kev_advisories([_kev_entry(cve, product) for cve, product, _ in KEV_CASES])
    assert _dotnet_hits(advs, comps) == {cve for cve, _, want in KEV_CASES if want}
    # The canary is one of the true matches, so EST-01's canary check still holds.
    assert "CVE-2023-38180" in next(c for c in comps if c.id == "dotnet-runtime").kev_canary


@pytest.mark.parametrize("path", MANIFESTS, ids=lambda p: str(p.relative_to(REPO)))
def test_shipped_manifests_do_not_carry_the_old_pattern(path: Path):
    rt = next(c for c in load_manifest(path) if c.id == "dotnet-runtime")
    assert OLD_PATTERN not in rt.kev_product_patterns
    assert any(r"(?!\s*Framework\b)" in p for p in rt.kev_product_patterns)


def test_a_seed_manifest_with_the_old_pattern_is_fixed_by_the_matcher(components):
    """A team's stack manifest is theirs (a seed file) and keeps the old pattern: the matcher alone must
    stop the false page, without losing the true matches."""
    rt = next(c for c in components if c.id == "dotnet-runtime")
    rt.kev_product_patterns = [OLD_PATTERN, r"\bASP\.NET Core\b", r"\bKestrel\b"]
    advs = _kev_advisories([_kev_entry(cve, product) for cve, product, _ in KEV_CASES])
    assert _dotnet_hits(advs, [rt]) == {cve for cve, _, want in KEV_CASES if want}


@pytest.mark.parametrize("path", MANIFESTS, ids=lambda p: str(p.relative_to(REPO)))
def test_multiple_products_text_names_dotnet_framework_only(path: Path):
    """KEV "Multiple Products" entries offer their name and description as product text."""
    comps = load_manifest(path)
    advs = _kev_advisories([
        _kev_entry("CVE-2026-90010", "Multiple Products", "Microsoft .NET Framework Remote Code Execution Vulnerability",
                   desc="Microsoft .NET Framework contains a deserialization vulnerability."),
        _kev_entry("CVE-2026-90011", "Multiple Products", "Microsoft .NET and Visual Studio Denial-of-Service Vulnerability",
                   desc="Microsoft .NET and Visual Studio contain a denial-of-service vulnerability."),
    ])
    assert _dotnet_hits(advs, comps) == {"CVE-2026-90011"}


def test_other_vendors_spelling_asp_net_never_match(components):
    advs = _kev_advisories([
        _kev_entry("CVE-2021-23758", "Ajax.NET Professional", vendor="Ajax.NET Professional"),
        _kev_entry("CVE-2019-18935", "Telerik UI for ASP.NET AJAX", vendor="Progress"),
        _kev_entry("CVE-2026-90012", "ASP.NET AJAX", vendor="Microsoft"),
    ])
    assert _dotnet_hits(advs, components) == set()


def test_fortigate_kev_text_still_matches(components):
    advs = _kev_advisories([_kev_entry("CVE-2018-13379", "FortiOS", vendor="Fortinet"),
                            _kev_entry("CVE-2026-90013", "FortiOS, FortiProxy, and FortiSwitchManager", vendor="Fortinet")])
    hits = {(m.advisory.advisory_id, m.component.id) for m in match_all(advs, components, "high")}
    assert {("CVE-2018-13379", "fortigate-vpn"), ("CVE-2026-90013", "fortigate-vpn")} <= hits


class _Kev(FeedAdapter):
    feed_id = "cisa_kev"
    entries: list = []

    def fetch(self, ctx):
        advs = _kev_advisories(type(self).entries)
        return FeedResult(advs, len(advs))


def test_a_reseed_pages_the_canary_but_not_dotnet_framework(tmp_path, components, rules, monkeypatch):
    """The 24 Dec reseed: no state, --baseline-if-missing. KEV matches are never absorbed (I5), so the
    canary still pages once (by design: EST-01 needs it alerted); CVE-2020-1147 no longer matches."""
    monkeypatch.setitem(R.FEEDS, "cisa_kev", _Kev)
    _Kev.entries = [_kev_entry("CVE-2023-38180", ".NET Core and Visual Studio", added="2023-08-09"),
                    _kev_entry("CVE-2020-1147", ".NET Framework, SharePoint, Visual Studio", added="2021-11-03")]
    sink = Collect()
    run(components, rules, tmp_path / "state.json", [sink], FakeHttp(),
        RunOptions(feeds={"cisa_kev": {"enabled": True}}, baseline_if_missing=True, scope="repo"), now=NOW)
    got = [(a["advisory_id"], a["component_id"], a["page"]) for a in sink.alerts() if a["advisory_id"]]
    assert got == [("CVE-2023-38180", "dotnet-runtime", True)]


# --------------------------------------------------------------------------- D3 vendor items


class _Fake(FeedAdapter):
    feed_id = "fake"
    advisories: list = []
    error: Exception | None = None

    def fetch(self, ctx):
        if type(self).error:
            raise type(self).error
        return FeedResult(list(type(self).advisories), len(type(self).advisories))


@pytest.fixture
def fake(monkeypatch):
    monkeypatch.setitem(R.FEEDS, "fake", _Fake)
    _Fake.advisories, _Fake.error = [], None
    return _Fake


KEY = "repo-watch:fake:CVE-2026-109484:app-service"


def _old_item(tmp_path, **extra):
    """An app-service (managed_by: vendor) item tracked before 3.3.1: no customer_action key."""
    doc = {"schema": TRACKED_SCHEMA, "items": {KEY: {
        "check_id": "repo-watch", "feed": "fake", "advisory_id": "CVE-2026-109484", "component_id": "app-service",
        "severity": "critical", "title": "CVE-2026-109484", "kev": False, "url": None, "rule": "critical-internet-facing",
        "first_seen": "2026-12-10T12:00:00Z", "due": "2026-12-11T12:00:00Z", **extra}}}
    (tmp_path / "tracked.json").write_text(json.dumps(doc))


def _app_service(action):
    return Advisory(feed="fake", advisory_id="CVE-2026-109484", title="CVE-2026-109484 Azure App Service Elevation of Privilege",
                    severity="critical", customer_action=action, cves=["CVE-2026-109484"],
                    affected=[Affected(kind="product", vendor="Microsoft", name="Azure App Service")])


def _go(tmp_path, components, rules, now=NOW):
    sink = Collect()
    code, summary = run(components, rules, tmp_path / "state.json", [sink], FakeHttp(),
                        RunOptions(feeds={"fake": {"enabled": True}}, open_items_file=tmp_path / "items.json",
                                   result_file=tmp_path / "result.env"), now=now)
    items = json.loads((tmp_path / "items.json").read_text())["items"]
    return code, summary, items


def test_vendor_item_is_not_retired_when_msrc_cannot_be_read(tmp_path, components, rules, fake):
    _old_item(tmp_path)
    fake.error = RuntimeError("MSRC CVRF: HTTP 503")
    code, summary, items = _go(tmp_path, components, rules)
    assert [(i["advisory_id"], i["state"], i["due"]) for i in items] == [("CVE-2026-109484", "Open", "2026-12-11T12:00:00Z")]
    assert "could not be read in this run (ERROR)" in items[0]["summary"]
    assert "asks no customer action" not in items[0]["summary"]
    assert summary["retired_items"] == []
    assert code == EXIT_ERROR and summary["overall"] == "ERROR"
    assert "STATUS=ERROR" in (tmp_path / "result.env").read_text() and "REASON=feed_error" in (tmp_path / "result.env").read_text()
    assert KEY in json.loads((tmp_path / "tracked.json").read_text())["items"]


def test_vendor_item_with_no_answer_yet_stays_open(tmp_path, components, rules, fake):
    """MSRC was read but no longer lists the advisory (past the 45-day lookback): still unknown."""
    _old_item(tmp_path)
    code, summary, items = _go(tmp_path, components, rules)
    assert [i["state"] for i in items] == ["Open"] and "Customer Action Required answer" in items[0]["summary"]
    assert code == EXIT_OK and summary["retired_items"] == []


def test_vendor_item_closes_once_when_the_vendor_says_no(tmp_path, components, rules, fake):
    _old_item(tmp_path)
    fake.advisories = [_app_service(False)]
    _, summary, items = _go(tmp_path, components, rules)
    assert [(i["state"], i["due"]) for i in items] == [("Resolved", "2026-12-11T12:00:00Z")]
    assert "asks no customer action" in items[0]["summary"] and summary["retired_items"] == [KEY]
    _, _, items2 = _go(tmp_path, components, rules, now=NOW + timedelta(hours=4))
    assert items2 == []


def test_vendor_item_stored_as_not_stated_takes_a_later_answer(tmp_path, components, rules, fake):
    _old_item(tmp_path, customer_action=None)
    fake.advisories = [_app_service(None)]
    _, _, items = _go(tmp_path, components, rules)
    assert [i["state"] for i in items] == ["Open"] and "does not say whether customer action" in items[0]["summary"]
    fake.advisories = [_app_service(False)]
    _, _, items = _go(tmp_path, components, rules, now=NOW + timedelta(hours=4))
    assert [i["state"] for i in items] == ["Resolved"]


def test_vendor_item_that_needs_action_stays_open_without_the_unknown_note(tmp_path, components, rules, fake):
    _old_item(tmp_path, customer_action=True)
    _, _, items = _go(tmp_path, components, rules)
    assert [i["state"] for i in items] == ["Open"] and "Customer Action Required" not in items[0]["summary"]


# --------------------------------------------------------------------------- review of #335, S3


@pytest.mark.parametrize("pattern, product, want", [
    (r"\bSQL Server and Azure\b", "SQL Server and Azure SQL Database", True),   # spans " and "
    (r"\bSharePoint, Visual Studio\b", ".NET Framework, SharePoint, Visual Studio", True),   # spans ", "
    (r"Exchange.*Outlook", "Exchange Server, Outlook", True),   # spans a separator through a wildcard
    (r"\bSharePoint\b", ".NET Framework, SharePoint, Visual Studio", True),   # one product
    (r"(?<![\w.])\.NET\b(?! Framework$)", ".NET Framework, SharePoint, Visual Studio", False),   # the old pattern: no span
    (r"\bAzure SQL\b", "SQL Server and Azure Kubernetes", False),
])
def test_a_team_pattern_that_spans_products_still_matches(components, pattern, product, want):
    rt = next(c for c in components if c.id == "dotnet-runtime")
    rt.kev_product_patterns = [pattern]
    advs = _kev_advisories([_kev_entry("CVE-2026-90020", product)])
    assert bool(_dotnet_hits(advs, [rt])) is want
