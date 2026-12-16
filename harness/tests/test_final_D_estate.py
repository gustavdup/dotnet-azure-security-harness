"""3.3.0 final review, bucket D: EST-01 with no kev_canary (F4-2) and EST-04 sections found in neither
backup (R2-I8 = R1-M3, owner default 10: the fail-closed part only)."""
from datetime import timedelta

import yaml

from harnesslib import estate as E

from test_estate import MANIFEST, NOW, OLD_CFG, Src, _all_keys, _kev

CFG = {"enabled": True, "storage_account": "sa", "watched_sections": ["system admin", "vpn ssl settings"], "max_age_hours": 26}
T = NOW - timedelta(hours=2)


def _state(seen):
    return {"schema_version": 2, "feeds": {"cisa_kev": {"seen": dict(seen), "seen_baseline": {}}}}


def test_manifest_without_any_kev_canary_is_error(tmp_path):
    """An upgraded repo's manifest (no kev_canary, no kev_product_patterns) still matches FortiOS, so
    EST-01 used to PASS without proving the KEV spelling of .NET matched anything."""
    m = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    for c in m["components"]:
        c.pop("kev_canary", None)
        (c.get("match") or {}).pop("kev_product_patterns", None)
    p = tmp_path / "m.yml"
    p.write_text(yaml.safe_dump(m), encoding="utf-8")
    kev = _kev()
    o = E.kev_sweep(kev, p, _state({k: "x" for k in _all_keys(kev)}), NOW, {})
    assert (o.status, o.reason) == ("ERROR", "kev_canary_missing") and "kev_canary" in o.detail


def test_manifest_with_a_canary_still_passes():
    kev = _kev()
    o = E.kev_sweep(kev, MANIFEST, _state({k: "x" for k in _all_keys(kev)}), NOW, {})
    assert o.status == "PASS"


def test_watched_section_in_neither_backup_is_error():
    cfg = {**CFG, "watched_sections": ["system admin", "system admn"]}   # a typo
    o = E.fortigate_diff(cfg, Src([("b2", T, OLD_CFG), ("b1", T - timedelta(days=1), OLD_CFG)]), NOW, set(), True)
    assert (o.status, o.reason) == ("ERROR", "watched_section_missing") and "system admn" in o.detail


def test_multi_vdom_backup_is_error_not_pass():
    """config global / config vdom wrap every section: nothing was compared, a new admin included."""
    def wrap(text):
        body = "\n".join("    " + line for line in text.splitlines()[1:])
        return text.splitlines()[0] + "\nconfig global\n" + body + "\nend\n"
    old = wrap(OLD_CFG)
    new = wrap(OLD_CFG.replace('    next\nend\nconfig vpn', '    next\n    edit "backdoor"\n        set accprofile "super_admin"\n    next\nend\nconfig vpn'))
    o = E.fortigate_diff(CFG, Src([("b2", T, new), ("b1", T - timedelta(days=1), old)]), NOW, set(), True)
    assert o.status != "PASS" and o.reason == "watched_section_missing"


def test_section_added_or_removed_is_still_a_change():
    """Only a section in neither backup is ERROR; one side only is a difference (FAIL)."""
    gone = OLD_CFG.replace("config vpn ssl settings\n    set port 443\nend\n", "")
    o = E.fortigate_diff(CFG, Src([("b2", T, gone), ("b1", T - timedelta(days=1), OLD_CFG)]), NOW, set(), True)
    assert (o.status, o.reason) == ("FAIL", "unapproved_config_change") and "vpn ssl settings" in o.detail
