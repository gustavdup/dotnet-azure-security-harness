"""3.3.0 final review, bucket D: the advisory watch's own fixes (F4-6, F4-9)."""
import copy
from datetime import date

import pytest

from advisory_watch import cli
from advisory_watch.manifest import ConfigError, load_manifest
from advisory_watch.runner import RunOptions, run
from advisory_watch.tracking import load_decisions

from .conftest import NOW, ROOT
from .test_fix330_E_manifest_change import OldOnly
from .test_runner import Collect


def _ghsa(tmp_path, comps, rules, **opt):
    sink = Collect()
    _, summary = run(comps, rules, tmp_path / "state.json", [sink], OldOnly(),
                     RunOptions(feeds={"github_advisories": {"enabled": True}}, **opt), now=NOW)
    return summary, sink


def test_baseline_after_a_manifest_change_still_reads_the_long_history(tmp_path, components, rules):
    """F4-6: manifest A, then manifest B with a manual baseline (as the docs say), then an ordinary
    run. The old critical GHSA on the internet-facing component must be alerted or tracked."""
    before = copy.deepcopy(components)
    rt = next(c for c in before if c.id == "dotnet-runtime")
    rt.packages = rt.packages[:1]
    _ghsa(tmp_path, before, rules)
    s2, sink2 = _ghsa(tmp_path, components, rules, baseline=True)
    s3, sink3 = _ghsa(tmp_path, components, rules)
    assert s2["feeds"]["github_advisories"]["full_history"] is True
    alerted = [a for a in sink2.alerts() + sink3.alerts() if a["source"] == "github_advisories"]
    assert alerted or s2["open_items"] or s3["open_items"], "the escalating match was never read"
    assert s3["open_items"] >= 1


def test_decision_date_as_a_yaml_timestamp_is_its_day(tmp_path):
    """F4-9: `date: 2026-12-01 10:00:00` is a YAML timestamp; it used to raise TypeError (exit 1)."""
    f = tmp_path / "advisory-decisions.yml"
    f.write_text("decisions:\n  - advisory_id: CVE-2026-1\n    component_id: fortigate-vpn\n    decision: not_affected\n"
                 "    owner: someone\n    approved_by: someone-else\n    date: 2026-12-01 10:00:00\n    expires: 2027-06-01\n", encoding="utf-8")
    got = load_decisions(f, date(2026, 12, 14))
    assert got[("CVE-2026-1", "fortigate-vpn")]["date"] == "2026-12-01"
    f.write_text(f.read_text().replace("2026-12-01 10:00:00", "2027-01-01 10:00:00"), encoding="utf-8")
    with pytest.raises(ConfigError, match="not in the future"):
        load_decisions(f, date(2026, 12, 14))


@pytest.mark.parametrize("where, line", [
    ("component", "    kev_canaries: [CVE-2023-38180]\n"),
    ("match", "      kev_products_patterns: ['x']\n"),
    ("match", "      kev_canary: [CVE-2023-38180]\n"),
])
def test_manifest_refuses_unknown_keys(tmp_path, where, line):
    """F4-9: a misspelt key used to load without a word, so the KEV patterns or canary were lost."""
    text = (ROOT / "stack-manifest.yml").read_text(encoding="utf-8")
    anchor = "    match:\n" if where == "component" else "    match:\n"
    assert text.count(anchor) >= 1
    text = text.replace(anchor, (line + anchor) if where == "component" else (anchor + line), 1)
    p = tmp_path / "m.yml"
    p.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError, match="unknown keys"):
        load_manifest(p)


def test_shipped_manifests_load():
    load_manifest(ROOT / "stack-manifest.yml")
    load_manifest(ROOT.parents[1] / "templates" / "settings" / "stack-manifest.yml")


def test_configuration_error_still_writes_a_result_file(tmp_path):
    """F4-9: a configuration error used to end before any result file, so the reason was lost."""
    bad = tmp_path / "m.yml"
    bad.write_text("components: []\n", encoding="utf-8")
    rf = tmp_path / "advisory-watch.result"
    code = cli.main(["--manifest", str(bad), "--state-dir", str(tmp_path / "s"), "--result-file", str(rf), "--sink", "stdout"])
    assert code == 3
    text = rf.read_text(encoding="utf-8")
    assert "STATUS=ERROR" in text and "REASON=configuration_error" in text and "CHECK_ID=advisory-watch" in text
    assert "DETAIL=" in text and "\n" not in text.split("DETAIL=", 1)[1].rstrip("\n")


def test_one_off_notices_carry_the_notice_marker(tmp_path, components, rules):
    """R3-13: notify keeps these out of its open alerts by the ':notice:' segment of the key."""
    from .test_runner import go
    _, _, sink = go(tmp_path, components, rules, baseline=True)
    state = [a for a in sink.alerts() if a["source"] == "state"]
    assert state and all(":notice:baseline:" in a["dedup_key"] for a in state)
    assert all(":status:" in p["dedup_key"] for p in sink.statuses())
