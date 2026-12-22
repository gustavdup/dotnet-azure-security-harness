"""I5 (3.3.0 review): EST-01 counts only matches the advisory watch alerted as recorded. A KEV match
a baseline run absorbed (seen_baseline), or a state from before schema 2, never passes."""
from harnesslib import estate as E

from test_estate import MANIFEST, NOW, _all_keys, _kev


def _st(seen=None, absorbed=None, version=3):
    return {"schema_version": version, "feeds": {"cisa_kev": {"seen": dict(seen or {}), "seen_baseline": dict(absorbed or {})}}}


def _estate_keys(kev):
    """The KEV keys of the manifest's scope: estate components (3.4.0: EST-01-ESTATE sweeps these;
    the fixture's FortiGate matches are estate ones)."""
    from advisory_watch.manifest import load_manifest
    estate = {c.id for c in load_manifest(MANIFEST) if c.scope == "estate"}
    return [k for k in _all_keys(kev) if k.rsplit(":", 1)[-1] in estate]


def test_kev_match_absorbed_by_baseline_fails():
    kev = _kev()
    keys = _estate_keys(kev)
    assert keys
    o = E.kev_sweep(kev, MANIFEST, _st(absorbed={k: "x" for k in keys}), NOW, {}, scope="estate")
    assert (o.status, o.reason) == ("FAIL", "kev_match_absorbed_by_baseline")
    assert o.new_findings == len(keys) and "absorbed by a baseline run" in o.detail
    assert "CVE-2025-68686 fortigate-vpn" in o.detail


def test_mixed_absorbed_and_missing_names_both():
    kev = _kev()
    keys = sorted(_estate_keys(kev))
    assert len(keys) >= 2, "the fixture must have two KEV matches, or this test checks nothing"
    o = E.kev_sweep(kev, MANIFEST, _st(absorbed={keys[0]: "x"}), NOW, {}, scope="estate")
    assert o.reason == "kev_match_absorbed_by_baseline" and o.new_findings == len(keys)
    assert f"{len(keys) - 1} never recorded" in o.detail


def test_alerted_matches_pass():
    kev = _kev()
    o = E.kev_sweep(kev, MANIFEST, _st(seen={k: "x" for k in _all_keys(kev)}), NOW, {})
    assert o.status == "PASS" and "alerted by the advisory watch" in o.detail
    o = E.kev_sweep(kev, MANIFEST, _st(seen={k: "x" for k in _all_keys(kev)}), NOW, {}, scope="estate")
    assert o.status == "PASS" and "alerted by the estate advisory watch" in o.detail


def test_schema_1_state_is_error_not_pass():
    kev = _kev()
    o = E.kev_sweep(kev, MANIFEST, _st(seen={k: "x" for k in _all_keys(kev)}, version=1), NOW, {})
    assert (o.status, o.reason) == ("ERROR", "advisory_watch_state_missing") and "schema 1" in o.detail


def test_zero_matches_is_error_not_pass(tmp_path):
    """M32/I11: a mis-spelt manifest matches nothing; EST-01 never passes 1/1 on zero matches."""
    import yaml
    m = yaml.safe_load(MANIFEST.read_text())
    for c in m["components"]:
        c.pop("kev_canary", None)
        c["match"] = {"keywords": ["zzz-nothing"], "products": ["NoSuchProduct"], "vendors": ["NoSuchVendor"]}
    p = tmp_path / "m.yml"
    p.write_text(yaml.safe_dump(m))
    o = E.kev_sweep(_kev(), p, _st(), NOW, {})
    # 3.3.0 final review F4-2: a manifest with no kev_canary at all is named first.
    assert (o.status, o.reason) == ("ERROR", "kev_canary_missing")


def test_canary_not_matched_is_error(tmp_path):
    import yaml
    m = yaml.safe_load(MANIFEST.read_text())
    fg = next(c for c in m["components"] if c["id"] == "fortigate-vpn")
    fg["kev_canary"] = ["CVE-2099-99999"]
    p = tmp_path / "m.yml"
    p.write_text(yaml.safe_dump(m))
    o = E.kev_sweep(_kev(), p, _st(seen={k: "x" for k in _all_keys(_kev())}), NOW, {}, scope="estate")
    assert (o.status, o.reason) == ("ERROR", "kev_canary_not_matched") and "CVE-2099-99999 fortigate-vpn" in o.detail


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


# --------------------------------------------------------------------------- M32: EST-07 and EST-05


def _alerts_fixture():
    import json as _j
    from pathlib import Path as _P
    return _j.loads((_P(__file__).parent / "fixtures" / "est07-dependabot-alerts.json").read_text())


def test_est07_kev_unreadable_with_open_alerts_is_error():
    alerts = _alerts_fixture()
    get = lambda p: (200, alerts) if "dependabot" in p else (200, [])  # noqa: E731
    gql = lambda q, v: (200, {"data": {"repository": {"vulnerabilityAlerts": {"pageInfo": {"hasNextPage": False}, "nodes": []}}}})  # noqa: E731
    from datetime import timedelta
    now = NOW + timedelta(days=1)
    for kev in (None, {"vulnerabilities": []}, {"vulnerabilities": "x"}):
        o = E.github_alerts(get, "o/r", {}, now, {}, set(), gh_graphql=gql, kev_json=kev)
        assert o.status in ("ERROR", "FAIL") and o.status != "PASS", kev
        if o.status == "ERROR":
            assert o.reason == "kev_join_unavailable"


def test_est07_kev_unreadable_without_open_alerts_still_passes():
    o = E.github_alerts(lambda p: (200, []), "o/r", {}, NOW, {}, set(), kev_json=None)
    assert o.status == "PASS"


def test_est05_missing_expected_runtime_is_error():
    cfg = {"enabled": True, "apps": [{"name": "web", "resource_group": "rg", "repo": "o/r"}]}
    o = E.deployed_runtime(cfg, lambda args: {}, lambda p: (200, []), ["o/r"], True)
    assert (o.status, o.reason) == ("ERROR", "expected_runtime_missing") and "web" in o.detail


def test_fetch_kev_refuses_an_off_list_redirect():
    from advisory_watch.http import FeedRefused, Http

    class Resp:
        def __init__(self, url, status, headers=None):
            self.url, self.status_code, self.headers, self.encoding = url, status, headers or {}, "utf-8"

        def iter_content(self, chunk_size=1):
            yield b"{}"

        def close(self):
            pass

    class Sess:
        headers = {}

        def get(self, url, **kw):
            return Resp(url, 302, {"Location": "https://kev.example.net/x.json"})

    import pytest as _pt
    with _pt.raises(FeedRefused):
        E.fetch_kev("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                    http=Http(session=Sess(), retries=0))
