"""I11 (3.3.0 review): KEV joins on CVE and on KEV-only product text; I10 second layer: a match
whose level rises (low -> high -> page) is sent again."""
import json

import pytest

from advisory_watch.manifest import load_manifest
from advisory_watch.matching import match_all
from advisory_watch.models import Advisory, Affected

from .conftest import KEV_URL, ROOT, FakeHttp
from .test_runner import go

GHSA_URL = "https://api.github.com/advisories"


@pytest.mark.parametrize("vendor,product,comp", [
    ("Microsoft", ".NET Core and Visual Studio", "dotnet-runtime"),
    ("Microsoft", ".NET and Visual Studio", "dotnet-runtime"),
    ("Microsoft", ".NET Framework and .NET", "dotnet-runtime"),
    ("Microsoft", "ASP.NET Core", "dotnet-runtime"),
    ("Microsoft", "Kestrel", "dotnet-runtime"),
    ("Fortinet", "FortiOS", "fortigate-vpn"),
    ("Fortinet", "FortiOS and FortiProxy", "fortigate-vpn"),
    ("Fortinet", "FortiGate", "fortigate-vpn"),
])
def test_real_kev_spellings_match_the_shipped_manifest(vendor, product, comp, components):
    a = Advisory(feed="cisa_kev", advisory_id="CVE-2099-0001", title="t", kev=True, keyword_matching=False,
                 affected=[Affected(kind="kev_product", vendor=vendor, name=product)])
    assert (comp, "high") in {(m.component.id, m.confidence) for m in match_all([a], components)}


@pytest.mark.parametrize("vendor,product", [("Microsoft", ".NET Framework"), ("Fortinet", "FortiWeb"), ("Microsoft", "Windows")])
def test_unrelated_kev_spellings_do_not_match(vendor, product, components):
    a = Advisory(feed="cisa_kev", advisory_id="CVE-2099-0002", title="t", kev=True, keyword_matching=False,
                 affected=[Affected(kind="kev_product", vendor=vendor, name=product)])
    assert not [m for m in match_all([a], components) if m.confidence == "high"]


def test_kev_patterns_do_not_widen_msrc(components):
    # An MSRC product named ".NET 8.0" is not the .NET 10 runtime: kev_product_patterns are KEV only.
    a = Advisory(feed="msrc", advisory_id="CVE-2099-0003", title="t", keyword_matching=False,
                 affected=[Affected(kind="product", vendor="Microsoft", name=".NET 8.0 installed on Linux")])
    assert not match_all([a], components)


def _kev_with(cve, product):
    kev = json.loads((ROOT / "tests/fixtures/cisa_kev.json").read_text())
    kev["vulnerabilities"].append({"cveID": cve, "vendorProject": "Microsoft", "product": product,
                                   "vulnerabilityName": "x", "dateAdded": "2026-12-13", "shortDescription": "s",
                                   "requiredAction": "a", "dueDate": "2026-12-27"})
    kev["count"] = len(kev["vulnerabilities"])
    return json.dumps(kev)


def test_kev_join_on_cve_pages_for_an_unknown_product_spelling(tmp_path, components, rules):
    ghsa = json.loads((ROOT / "tests/fixtures/github_advisories_nuget.json").read_text())
    hit = next(a for a in ghsa if a.get("cve_id"))
    cve = hit["cve_id"]
    go(tmp_path, components, rules)   # run 1: the GHSA advisory matches by package; CVE indexed
    state = json.loads((tmp_path / "state.json").read_text())
    assert any(cve in idx for idx in state["cve_index"].values())
    _, summary, sink = go(tmp_path, components, rules, http=FakeHttp({KEV_URL: _kev_with(cve, "Some Odd Product Name")}))
    pages = [a for a in sink.alerts() if a["source"] == "cisa_kev" and a["advisory_id"] == cve]
    assert pages and pages[0]["page"], "a KEV entry whose CVE already matched pages, whatever the product text"
    assert "already matched through" in pages[0]["summary"]
    assert summary["feeds"]["cisa_kev"]["cve_join_alerts"] >= 1


def test_level_upgrade_is_sent_again(tmp_path, components, rules):
    go(tmp_path, components, rules)
    st = json.loads((tmp_path / "state.json").read_text())
    # Pretend one alerted high match had only been low before.
    f = next(f for f in st["feeds"].values() if any(v == "high" for v in f.get("levels", {}).values()))
    key = next(k for k, v in f["levels"].items() if v == "high")
    f["levels"][key] = "low"
    (tmp_path / "state.json").write_text(json.dumps(st))
    _, _, sink = go(tmp_path, components, rules)
    again = [a for a in sink.alerts() if a["dedup_key"].startswith(key)]
    assert len(again) == 1 and again[0]["dedup_key"] == f"{key}:high" and "was low" in again[0]["summary"]
    _, _, sink2 = go(tmp_path, components, rules)
    assert not [a for a in sink2.alerts() if a["dedup_key"].startswith(key)], "sent once per rise"


def test_no_sink_for_the_route_is_never_seen(tmp_path, components, rules):
    from .test_runner import Collect
    sink = Collect(routes=("status",))
    code, summary, _ = go(tmp_path, components, rules, sink=sink)
    st = json.loads((tmp_path / "state.json").read_text())
    # 3.3.1 (K2): informational matches (vendor-managed, severity info) go to the status route, which
    # this sink takes: only those may be seen.
    listed = {f"advisory-watch:{x.replace(' ', ':')}" for x in summary["informational"]}
    assert all(set(f["seen"]) <= listed for f in st["feeds"].values()) and summary["delivery_failed"] > 0
