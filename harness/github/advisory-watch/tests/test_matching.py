from dataclasses import replace

from advisory_watch.feeds.base import FetchContext
from advisory_watch.feeds.cisa_kev import CisaKev
from advisory_watch.matching import match_advisory, match_all
from advisory_watch.models import Advisory, Affected
from advisory_watch.rules import notify_rule, should_page
from advisory_watch.runner import _match_payload

from .conftest import NOW, comp


def kev_advisories(http, components):
    return CisaKev().fetch(FetchContext(http=http, components=components, cache={}, now=NOW)).advisories


def by_id(advs, aid):
    return next(a for a in advs if a.advisory_id == aid)


def test_kev_fortios_exact_product_is_high_and_pages(http, components, rules):
    fg = comp(components, "fortigate-vpn")
    adv = by_id(kev_advisories(http, components), "CVE-2025-68686")  # product FortiOS
    m = match_advisory(adv, fg, rules.unknown_version_confidence)
    assert m.confidence == "high" and "version not evaluated" in m.basis
    assert should_page(m, rules) == (True, "kev-any-component")


def test_kev_pattern_catches_fortios_and_fortiproxy(http, components, rules):
    adv = by_id(kev_advisories(http, components), "CVE-2025-24472")
    m = match_advisory(adv, comp(components, "fortigate-vpn"))
    assert m.confidence == "high"


def test_kev_dotnet_framework_decoy_does_not_page(http, components, rules):
    adv = by_id(kev_advisories(http, components), "CVE-2026-142748")  # .NET Framework
    for c in components:
        m = match_advisory(adv, c, rules.unknown_version_confidence)
        assert m is None or (m.confidence == "low" and not should_page(m, rules)[0])


def test_kev_multiple_products_names_fortios_in_text_is_high(http, components, rules):
    adv = by_id(kev_advisories(http, components), "CVE-2025-61624")  # Fortinet "Multiple Products"
    assert "FortiOS" in adv.text
    m = match_advisory(adv, comp(components, "fortigate-vpn"))
    assert m.confidence == "high" and "vendor text" in m.basis
    assert should_page(m, rules) == (True, "kev-any-component")


def test_kev_multiple_products_text_match_can_be_switched_off(http, components, rules):
    advs = CisaKev().fetch(FetchContext(http=http, components=components, cache={}, now=NOW, options={"multiple_products_text_match": False})).advisories
    # 3.3.1 (K2): with the text match off, the product field ("Multiple Products") decides; the
    # description that names FortiOS no longer makes a keyword match.
    assert match_advisory(by_id(advs, "CVE-2025-61624"), comp(components, "fortigate-vpn")) is None


def test_kev_multiple_products_needs_vendor_match(components):
    adv = Advisory(feed="cisa_kev", advisory_id="CVE-X", title="Other vendor product mentions FortiOS", kev=True, severity="critical",
                   affected=[Affected(kind="product", vendor="SonicWall", name="SonicWall Multiple Products: works with FortiOS")])
    # 3.3.1 (K2): another vendor's product field: no match at all (it was a low keyword hit).
    assert match_advisory(adv, comp(components, "fortigate-vpn")) is None


def test_unrelated_kev_entry_matches_nothing(http, components):
    adv = by_id(kev_advisories(http, components), "CVE-2026-7273")  # Zyxel switch
    assert all(match_advisory(adv, c) is None for c in components)


def test_unknown_version_confidence_low_stops_kev_page(http, components, rules):
    low_rules = replace(rules, unknown_version_confidence="low")
    adv = by_id(kev_advisories(http, components), "CVE-2025-68686")
    m = match_advisory(adv, comp(components, "fortigate-vpn"), low_rules.unknown_version_confidence)
    assert m.confidence == "low"
    assert should_page(m, low_rules) == (False, None)


def _fortios_adv(rng, severity="critical"):
    return Advisory(
        feed="fortinet_psirt", advisory_id="FG-IR-TEST", title="Heap overflow in sslvpnd", severity=severity,
        affected=[Affected(kind="product", vendor="Fortinet", name="FortiOS", version_range=rng)],
    )


def test_product_and_version_in_range_is_high(components):
    fg = replace(comp(components, "fortigate-vpn"), version="7.4.8")
    m = match_advisory(_fortios_adv(">=7.4.0|<=7.4.12"), fg)
    assert m.confidence == "high" and "in >=7.4.0" in m.basis


def test_product_named_but_version_outside_range_is_not_a_match(components):
    fg = replace(comp(components, "fortigate-vpn"), version="7.4.13")
    # The title contains "sslvpnd" but the product is named and excluded, so no keyword fallback.
    assert match_advisory(_fortios_adv(">=7.4.0|<=7.4.12"), fg) is None


def test_keyword_only_is_low(components):
    adv = Advisory(feed="x", advisory_id="X-1", title="Issue in the FortiGate SSL-VPN portal", severity="critical")
    m = match_advisory(adv, comp(components, "fortigate-vpn"))
    assert m.confidence == "low" and m.basis == "keyword 'FortiGate'"


def test_keyword_does_not_match_inside_other_words(components):
    adv = Advisory(feed="x", advisory_id="X-2", title="Problem in MyFortiOSWrapper", severity="high")
    assert match_advisory(adv, comp(components, "fortigate-vpn")) is None


def test_package_version_match_and_exclusion(components):
    rt = comp(components, "dotnet-runtime")
    adv = Advisory(
        feed="github_advisories", advisory_id="GHSA-x", title="t", severity="critical",
        affected=[Affected(kind="package", ecosystem="nuget", name="Microsoft.NETCore.App.Runtime.win-x64", version_range=">= 10.0.0, <= 10.0.15")],
        keyword_matching=False,
    )
    assert match_advisory(adv, replace(rt, version="10.0.15")).confidence == "high"
    assert match_advisory(adv, replace(rt, version="10.0.16")) is None


def test_confidence_cap_keeps_release_hints_low(components):
    abp = replace(comp(components, "abp-framework"), version="10.5.1")
    adv = Advisory(
        feed="abp_github", advisory_id="r", title="release", severity="medium", keyword_matching=False, max_confidence="low",
        affected=[Affected(kind="repo", name="aspnetboilerplate/aspnetboilerplate", version_range="<10.5.2")],
    )
    assert match_advisory(adv, abp).confidence == "low"
    assert match_advisory(adv, replace(abp, version="10.5.2")) is None


def test_critical_internet_facing_notifies_with_escalation_but_never_pages(components, rules):
    """G4: only KEV pages. A critical advisory on an internet-facing component goes to Teams with a
    24-hour escalation (notify_when), and an internal one is an ordinary Teams match."""
    adv = Advisory(feed="msrc", advisory_id="CVE-1", title="t", severity="critical",
                   affected=[Affected(kind="product", vendor="Microsoft", name="Azure SQL Database")])
    sql = comp(components, "azure-sql")  # internet_facing: false
    m = match_advisory(adv, sql)
    assert m.confidence == "high" and should_page(m, rules) == (False, None) and notify_rule(m, rules) is None
    m2 = match_advisory(adv, replace(sql, internet_facing=True))
    assert should_page(m2, rules) == (False, None)
    rule = notify_rule(m2, rules)
    assert rule["name"] == "critical-internet-facing" and rule["escalate_if_open_hours"] == 24
    p = _match_payload(m2, "advisory-watch", False, None, None, rule)
    assert p["page"] is False and "Escalates (with Azure) if still open after 24 h" in p["summary"] and "Pages" not in p["summary"]


def test_high_severity_internet_facing_does_not_page(components, rules):
    adv = Advisory(feed="msrc", advisory_id="CVE-2", title="t", severity="high",
                   affected=[Affected(kind="product", vendor="Microsoft", name="Microsoft Entra ID")])
    m = match_advisory(adv, comp(components, "entra-id"))
    assert m.confidence == "high" and should_page(m, rules) == (False, None)


def test_low_confidence_never_pages_even_if_rules_say_so(components, rules):
    loose = replace(rules, page_when=[{"name": "everything"}])
    adv = Advisory(feed="x", advisory_id="X-3", title="FortiGate bug", severity="critical", kev=True)
    m = match_advisory(adv, comp(components, "fortigate-vpn"))
    assert m.confidence == "low" and should_page(m, loose) == (False, None)


def test_match_all_over_kev_fixture(http, components):
    matches = match_all(kev_advisories(http, components), components)
    ids = {(m.advisory.advisory_id, m.component.id, m.confidence) for m in matches}
    assert ("CVE-2025-68686", "fortigate-vpn", "high") in ids
    # ".NET Framework" alone is not the .NET runtime; KEV's ".NET Core and Visual Studio" is (3.3.0 I11).
    assert not any(a == "CVE-2026-142748" and cid == "dotnet-runtime" for a, cid, _ in ids)
    assert ("CVE-2023-38180", "dotnet-runtime", "high") in ids
