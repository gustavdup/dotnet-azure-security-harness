"""3.3.1 group K2 (alert review 17-21 Dec): the advisory watch matches the affected product, not
free text (CVE-2026-146567, SSSD on Linux, matched entra-id); a vendor-managed service's advisory is
informational unless KEV or customer action is required; estate components are tracked once, by
the estate owner repo; items this repo no longer tracks are resolved once and dropped."""
import json
from datetime import timedelta
from pathlib import Path

import pytest
import yaml

from advisory_watch import runner as R
from advisory_watch.cli import estate_owner
from advisory_watch.feeds.base import FeedAdapter, FeedResult
from advisory_watch.feeds.msrc import parse_cvrf
from advisory_watch.manifest import ConfigError, load_manifest
from advisory_watch.matching import match_all
from advisory_watch.models import Advisory, Affected
from advisory_watch.runner import EXIT_OK, RunOptions, run

from .conftest import FIX, NOW, ROOT, FakeHttp
from .test_runner import Collect

REPO = ROOT.parents[2]
SSSD_CVRF = {
    "ProductTree": {"FullProductName": [{"ProductID": "20001", "Value": "Azure Linux 3.0 x64"},
                                        {"ProductID": "20002", "Value": "Azure Linux 3.0 ARM"}]},
    "Vulnerability": [{
        "CVE": "CVE-2026-146567",
        "Title": {"Value": "sssd: idp provider maps entra id groups by displayname"},
        "Notes": [{"Type": 2, "Title": "Description",
                   "Value": "<p>The SSSD idp provider maps Entra ID (Azure AD) groups by display name, so a user can "
                            "be placed in a group of the same name.</p>"},
                  {"Type": 7, "Title": "Azure Linux", "Value": "Azure Linux"},
                  {"Type": 6, "Title": "Customer Action Required", "Value": "Yes"}],
        "ProductStatuses": [{"Type": 3, "ProductID": ["20001", "20002"]}],
        "Threats": [{"Type": 3, "Description": {"Value": "Important"}, "ProductID": ["20001"]}],
    }],
}


# --------------------------------------------------------------------------- 1. product, not text


def test_sssd_advisory_that_mentions_entra_id_matches_nothing(components):
    advs = parse_cvrf(SSSD_CVRF, "msrc")
    assert "entra id" in advs[0].text.lower()
    assert match_all(advs, components) == []


def test_a_real_entra_id_msrc_advisory_still_matches_on_its_product(components):
    advs = parse_cvrf(json.loads((FIX / "msrc_cvrf_2026_nov.json").read_text()), "msrc")
    got = [m for m in match_all(advs, components) if m.advisory.advisory_id == "CVE-2026-109490"]
    assert [(m.component.id, m.confidence) for m in got] == [("entra-id", "high")]
    assert got[0].basis.startswith("product 'Microsoft Entra ID'")


def test_keywords_still_work_for_an_advisory_that_names_no_product(components):
    adv = Advisory(feed="fortinet_psirt", advisory_id="FG-IR-26-999", title="FortiOS heap overflow in sslvpnd", affected=[])
    got = match_all([adv], components)
    assert [(m.component.id, m.confidence) for m in got] == [("fortigate-vpn", "low")]


def test_msrc_customer_action_required_is_read():
    dec = {a.advisory_id: a for a in parse_cvrf(json.loads((FIX / "msrc_cvrf_2026_dec.json").read_text()), "msrc")}
    nov = {a.advisory_id: a for a in parse_cvrf(json.loads((FIX / "msrc_cvrf_2026_nov.json").read_text()), "msrc")}
    assert dec["CVE-2026-139934"].customer_action is True
    assert dec["CVE-2026-118743"].customer_action is False
    assert nov["CVE-2026-109490"].customer_action is False     # the live November value
    assert nov["CVE-2026-105544"].customer_action is None      # no note: unknown


# --------------------------------------------------------------------------- runner helpers


class _Fake(FeedAdapter):
    feed_id = "fake"
    advisories: list = []

    def fetch(self, ctx):
        return FeedResult(list(type(self).advisories), len(type(self).advisories))


@pytest.fixture
def fake(monkeypatch):
    monkeypatch.setitem(R.FEEDS, "fake", _Fake)
    return _Fake


def _entra(adv_id="CVE-2026-109489", sev="critical", action=None, kev=False):
    return Advisory(feed="fake", advisory_id=adv_id, title=f"{adv_id} Microsoft Entra ID Elevation of Privilege", severity=sev,
                    kev=kev, customer_action=action, cves=[adv_id],
                    affected=[Affected(kind="product", vendor="Microsoft", name="Microsoft Entra ID")])


def _go(tmp_path, components, rules, advs, fake, now=NOW, **opt):
    fake.advisories = advs
    sink = Collect()
    code, summary = run(components, rules, tmp_path / "state.json", [sink], FakeHttp(),
                        RunOptions(feeds={"fake": {"enabled": True}}, open_items_file=tmp_path / "items.json", **opt), now=now)
    items = json.loads((tmp_path / "items.json").read_text())["items"]
    return code, summary, sink, items


# --------------------------------------------------------------------------- 2. vendor-managed


def test_vendor_managed_critical_without_customer_action_is_informational(tmp_path, components, rules, fake):
    code, summary, sink, items = _go(tmp_path, components, rules, [_entra()], fake)
    assert sink.alerts() == [] and items == []
    listed = [p for p in sink.statuses() if p["advisory_id"] == "CVE-2026-109489"]
    assert len(listed) == 1 and listed[0]["severity"] == "info" and listed[0]["status"] == "FAIL"
    assert "Vendor severity critical" in listed[0]["summary"] and "no due date" in listed[0]["summary"]
    assert code == EXIT_OK and summary["overall"] == "PASS" and summary["alerts"] == 0
    assert summary["informational"] == ["fake CVE-2026-109489 entra-id"]
    assert not json.loads((tmp_path / "tracked.json").read_text())["items"]
    # Listed once, like an alert: the next run sends nothing.
    _, _, sink2, _ = _go(tmp_path, components, rules, [_entra()], fake)
    assert [p for p in sink2.statuses() if p["advisory_id"]] == []


def test_vendor_says_no_customer_action(tmp_path, components, rules, fake):
    _, _, sink, items = _go(tmp_path, components, rules, [_entra(action=False)], fake)
    assert items == [] and "says no customer action" in sink.statuses()[0]["summary"]


def test_customer_action_required_stays_a_tracked_finding(tmp_path, components, rules, fake):
    _, summary, sink, items = _go(tmp_path, components, rules, [_entra(action=True)], fake)
    assert [(a["severity"], a["page"]) for a in sink.alerts()] == [("critical", False)]
    assert [(i["advisory_id"], i["state"], i["due"]) for i in items] == [("CVE-2026-109489", "Open", "2026-12-15T12:00:00Z")]
    assert summary["alerts"] == 1 and summary["informational"] == []


def test_kev_on_a_vendor_managed_component_still_pages(tmp_path, components, rules, fake):
    adv = Advisory(feed="cisa_kev", advisory_id="CVE-2026-1", title="CVE-2026-1 Microsoft Entra ID", severity="critical", kev=True,
                   cves=["CVE-2026-1"], affected=[Affected(kind="kev_product", vendor="Microsoft", name="Entra ID")])
    comps = [c for c in components if c.id == "entra-id"]
    comps[0].products.append("Entra ID")
    _, summary, sink, _ = _go(tmp_path, comps, rules, [adv], fake)
    assert [(a["component_id"], a["page"], a["severity"]) for a in sink.alerts()] == [("entra-id", True, "critical")]
    assert summary["pages"] == 1


def test_customer_action_added_later_is_sent_again_as_a_finding(tmp_path, components, rules, fake):
    _go(tmp_path, components, rules, [_entra()], fake)
    _, _, sink, items = _go(tmp_path, components, rules, [_entra(action=True)], fake, now=NOW + timedelta(hours=4))
    assert [a["severity"] for a in sink.alerts()] == ["critical"] and "Now high (was info)" in sink.alerts()[0]["summary"]
    assert [i["state"] for i in items] == ["Open"]


def test_team_managed_component_is_unchanged(tmp_path, components, rules, fake):
    adv = Advisory(feed="fake", advisory_id="CVE-2026-2", title="CVE-2026-2 .NET", severity="critical", cves=["CVE-2026-2"],
                   affected=[Affected(kind="product", vendor="Microsoft", name=".NET")])
    _, _, sink, items = _go(tmp_path, components, rules, [adv], fake)
    assert [a["component_id"] for a in sink.alerts()] == ["dotnet-runtime"] and [i["state"] for i in items] == ["Open"]


# --------------------------------------------------------------------------- 3. estate scope


def test_a_repo_that_is_not_the_estate_owner_skips_non_kev_estate_matches(tmp_path, components, rules, fake):
    for c in components:
        if c.id == "entra-id":
            c.managed_by = "team"   # a finding when owned: the skip, not the vendor rule, must hide it
    dotnet = Advisory(feed="fake", advisory_id="CVE-2026-2", title=".NET", severity="critical", cves=["CVE-2026-2"],
                      affected=[Affected(kind="product", vendor="Microsoft", name=".NET")])
    _, summary, sink, items = _go(tmp_path, components, rules, [_entra(), dotnet], fake, estate_owner=False)
    assert [a["component_id"] for a in sink.alerts()] == ["dotnet-runtime"]
    assert [i["component_id"] for i in items] == ["dotnet-runtime"]
    assert summary["estate_not_owned"] == ["fake CVE-2026-109489 entra-id"]
    # The owner tracks it.
    _, _, sink2, items2 = _go(tmp_path / "owner", components, rules, [_entra(), dotnet], fake, estate_owner=True)
    assert sorted(a["component_id"] for a in sink2.alerts()) == ["dotnet-runtime", "entra-id"]


def test_kev_on_an_estate_component_still_pages_in_every_repo(tmp_path, components, rules, http):
    code, summary = run(components, rules, tmp_path / "state.json", [sink := Collect()], http,
                        RunOptions(feeds={"cisa_kev": {"enabled": True}}, estate_owner=False), now=NOW)
    pages = [a for a in sink.alerts() if a["page"]]
    assert any(a["component_id"] == "fortigate-vpn" and a["advisory_id"] == "CVE-2025-68686" for a in pages)


@pytest.mark.parametrize("cfg,env,want", [
    ({}, {"GITHUB_REPOSITORY": "o/harness", "HARNESS_CENTRAL": "1"}, True),
    ({}, {"GITHUB_REPOSITORY": "o/app", "HARNESS_CENTRAL": "0"}, False),
    ({"estate_owner_repo": "o/app"}, {"GITHUB_REPOSITORY": "O/App", "HARNESS_CENTRAL": "0"}, True),
    ({"estate_owner_repo": "o/app"}, {"GITHUB_REPOSITORY": "o/harness", "HARNESS_CENTRAL": "1"}, False),
    ({"estate_owner_repo": ""}, {}, True),               # a local run tracks everything
    ({}, {"GITHUB_REPOSITORY": "o/app"}, False),
])
def test_estate_owner_is_decided_from_config_and_github(cfg, env, want):
    assert estate_owner(cfg, env) is want


def test_a_bad_estate_owner_repo_is_a_configuration_error():
    with pytest.raises(ConfigError, match="owner/name"):
        estate_owner({"estate_owner_repo": "just-a-name"}, {})


def test_shipped_config_leaves_the_estate_to_the_harness_repo():
    assert yaml.safe_load((ROOT / "config.yml").read_text())["estate_owner_repo"] == ""


# --------------------------------------------------------------------------- items no longer tracked here


def _tracked(tmp_path, *items):
    doc = {"schema": 1, "items": {}}
    for adv, comp, kev in items:
        doc["items"][f"advisory-watch:fake:{adv}:{comp}"] = {
            "check_id": "advisory-watch", "feed": "fake", "advisory_id": adv, "component_id": comp, "severity": "critical",
            "title": adv, "kev": kev, "url": None, "rule": "critical-internet-facing",
            "first_seen": "2026-12-10T12:00:00Z", "due": "2026-12-11T12:00:00Z"}
    (tmp_path / "tracked.json").write_text(json.dumps(doc))


def test_open_items_this_repo_no_longer_tracks_are_resolved_once(tmp_path, components, rules, fake):
    comps = [c for c in components if c.id != "fortigate-vpn"]   # FortiGate removed from the manifest
    _tracked(tmp_path, ("CVE-2026-109489", "entra-id", False), ("CVE-2026-109484", "app-service", False),
             ("FG-IR-26-267", "fortigate-vpn", False), ("CVE-2026-5", "entra-id", True),
             ("GHSA-x", "dotnet-runtime", False))
    _, summary, _, items = _go(tmp_path, comps, rules, [], fake)
    got = {i["advisory_id"]: (i["state"], i["due"]) for i in items}
    assert got == {"CVE-2026-109489": ("Resolved", "2026-12-11T12:00:00Z"), "CVE-2026-109484": ("Resolved", "2026-12-11T12:00:00Z"),
                   "FG-IR-26-267": ("Resolved", "2026-12-11T12:00:00Z"), "CVE-2026-5": ("Open", "2026-12-11T12:00:00Z"),
                   "GHSA-x": ("Open", "2026-12-11T12:00:00Z")}
    assert "no longer in the stack manifest" in next(i["summary"] for i in items if i["advisory_id"] == "FG-IR-26-267")
    assert "managed_by: vendor" in next(i["summary"] for i in items if i["advisory_id"] == "CVE-2026-109484")
    assert len(summary["retired_items"]) == 3
    _, _, _, items2 = _go(tmp_path, comps, rules, [], fake, now=NOW + timedelta(hours=4))
    assert sorted(i["advisory_id"] for i in items2) == ["CVE-2026-5", "GHSA-x"]


def test_estate_items_are_resolved_in_a_repo_that_is_not_the_owner(tmp_path, components, rules, fake):
    _tracked(tmp_path, ("CVE-2026-7", "azure-functions", False), ("CVE-2026-8", "dotnet-runtime", False))
    _, _, _, items = _go(tmp_path, components, rules, [], fake, estate_owner=False)
    got = {i["advisory_id"]: i["state"] for i in items}
    assert got == {"CVE-2026-7": "Resolved", "CVE-2026-8": "Open"}
    assert "estate owner repo" in next(i["summary"] for i in items if i["advisory_id"] == "CVE-2026-7")


def test_an_old_item_that_still_needs_customer_action_is_not_resolved(tmp_path, components, rules, fake):
    _tracked(tmp_path, ("CVE-2026-109489", "entra-id", False))
    _, _, _, items = _go(tmp_path, components, rules, [_entra(action=True)], fake)
    assert [(i["state"], i["due"]) for i in items] == [("Open", "2026-12-11T12:00:00Z")]


# --------------------------------------------------------------------------- manifests


def test_manifest_refuses_unknown_managed_by_and_scope(tmp_path):
    base = yaml.safe_load((ROOT / "stack-manifest.yml").read_text())
    for key, bad in (("managed_by", "microsoft"), ("scope", "global")):
        doc = json.loads(json.dumps(base))
        doc["components"][0][key] = bad
        (tmp_path / "m.yml").write_text(yaml.safe_dump(doc))
        with pytest.raises(ConfigError, match=key):
            load_manifest(tmp_path / "m.yml")


@pytest.mark.parametrize("path", [REPO / ".harness" / "stack-manifest.yml", REPO / "harness" / "templates" / "settings" / "stack-manifest.yml",
                                  ROOT / "stack-manifest.yml"])
def test_shipped_manifests_mark_vendor_and_estate_components(path: Path):
    comps = {c.id: c for c in load_manifest(path)}
    assert comps["entra-id"].managed_by == "vendor" and comps["app-service"].managed_by == "vendor"
    assert comps["entra-id"].scope == "estate" and comps["app-service"].scope == "estate"
    assert comps["dotnet-runtime"].scope == "repo" and comps["dotnet-runtime"].managed_by == "team"
    assert any(c.kev_canary for c in comps.values())


def test_the_harness_repo_manifest_keeps_the_fortigate_as_a_team_estate_component():
    comps = {c.id: c for c in load_manifest(REPO / ".harness" / "stack-manifest.yml")}
    assert "entra-id" in comps and "fortigate-vpn" in comps
    fg = comps["fortigate-vpn"]
    assert fg.scope == "estate" and fg.managed_by == "team"
