"""I5 (3.3.0 review): EST-01 counts only matches the advisory watch alerted as recorded. A KEV match
a baseline run absorbed (seen_baseline), or a state from before schema 2, never passes."""
from harnesslib import estate as E

from test_estate import MANIFEST, NOW, _all_keys, _kev


def _st(seen=None, absorbed=None, version=2):
    return {"schema_version": version, "feeds": {"cisa_kev": {"seen": dict(seen or {}), "seen_baseline": dict(absorbed or {})}}}


def test_kev_match_absorbed_by_baseline_fails():
    kev = _kev()
    keys = list(_all_keys(kev))
    assert keys
    o = E.kev_sweep(kev, MANIFEST, _st(absorbed={k: "x" for k in keys}), NOW, {})
    assert (o.status, o.reason) == ("FAIL", "kev_match_absorbed_by_baseline")
    assert o.new_findings == len(keys) and "absorbed by a baseline run" in o.detail
    assert "CVE-2025-68686 fortigate-vpn" in o.detail


def test_mixed_absorbed_and_missing_names_both():
    kev = _kev()
    keys = sorted(_all_keys(kev))
    if len(keys) < 2:
        return
    o = E.kev_sweep(kev, MANIFEST, _st(absorbed={keys[0]: "x"}), NOW, {})
    assert o.reason == "kev_match_absorbed_by_baseline" and o.new_findings == len(keys)
    assert f"{len(keys) - 1} never recorded" in o.detail


def test_alerted_matches_pass():
    kev = _kev()
    o = E.kev_sweep(kev, MANIFEST, _st(seen={k: "x" for k in _all_keys(kev)}), NOW, {})
    assert o.status == "PASS" and "alerted by the watch" in o.detail


def test_schema_1_state_is_infra_not_pass():
    kev = _kev()
    o = E.kev_sweep(kev, MANIFEST, _st(seen={k: "x" for k in _all_keys(kev)}, version=1), NOW, {})
    assert (o.status, o.reason) == ("INFRA", "advisory_watch_state_missing") and "schema 1" in o.detail


def test_zero_matches_is_infra_not_pass(tmp_path):
    """M32/I11: a mis-spelt manifest matches nothing; EST-01 never passes 1/1 on zero matches."""
    import yaml
    m = yaml.safe_load(MANIFEST.read_text())
    for c in m["components"]:
        c.pop("kev_canary", None)
        c["match"] = {"keywords": ["zzz-nothing"], "products": ["NoSuchProduct"], "vendors": ["NoSuchVendor"]}
    p = tmp_path / "m.yml"
    p.write_text(yaml.safe_dump(m))
    o = E.kev_sweep(_kev(), p, _st(), NOW, {})
    assert (o.status, o.reason) == ("INFRA", "kev_no_matches")


def test_canary_not_matched_is_infra(tmp_path):
    import yaml
    m = yaml.safe_load(MANIFEST.read_text())
    fg = next(c for c in m["components"] if c["id"] == "fortigate-vpn")
    fg["kev_canary"] = ["CVE-2099-99999"]
    p = tmp_path / "m.yml"
    p.write_text(yaml.safe_dump(m))
    o = E.kev_sweep(_kev(), p, _st(seen={k: "x" for k in _all_keys(_kev())}), NOW, {})
    assert (o.status, o.reason) == ("INFRA", "kev_canary_not_matched") and "CVE-2099-99999 fortigate-vpn" in o.detail


def test_cve_join_counts_as_a_match():
    """A KEV entry whose CVE the watch matched through another feed must be alerted too."""
    kev = _kev()
    kev["vulnerabilities"].append({"cveID": "CVE-2026-777777", "vendorProject": "Microsoft", "product": "Odd Name",
                                   "vulnerabilityName": "x", "dateAdded": "2026-12-01", "shortDescription": "",
                                   "requiredAction": "", "dueDate": ""})
    kev["count"] = len(kev["vulnerabilities"])
    st = _st(seen={k: "x" for k in _all_keys(kev)})
    st["cve_index"] = {"dotnet-runtime": {"CVE-2026-777777": "github_advisories GHSA-x"}}
    o = E.kev_sweep(kev, MANIFEST, st, NOW, {})
    assert o.status == "FAIL" and "CVE-2026-777777 dotnet-runtime" in o.detail
