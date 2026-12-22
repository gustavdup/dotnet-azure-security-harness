"""3.3.1 group K3: W-4b and W-4c (a log source went silent) in a quiet tenant.

A log search alert scans at most 2 days, even when its query says ago(7d). So the rules cannot be
given a 7-day or 72-hour window, and a tenant quiet for more than 2 days fires them with the export
intact. These tests keep the hours capped at 48, keep the live plants honest about the 2-day clip
(a datatable is not clipped by Azure), and keep the README saying so."""
from __future__ import annotations

import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ALERTS = ROOT / "harness" / "azure" / "estate"
KQL = ROOT / "harness" / "validate" / "live" / "rules_kql.py"


def _kql():
    spec = importlib.util.spec_from_file_location("rules_kql_k3", KQL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_silent_hours_stay_within_the_alert_scan_limit():
    text = (ALERTS / "alerts.bicep").read_text()
    for param in ("auditLogsSilentHours", "activityLogSilentHours"):
        m = re.search(rf"@maxValue\((\d+)\)\nparam {param} int = (\d+)", text)
        assert m, param
        assert int(m.group(1)) <= 48 and int(m.group(2)) <= 48, param


def test_rules_kql_loads_the_silent_rules_with_their_default_hours():
    K = _kql()
    t = K.Tree(str(ROOT), "ws", "sub", ["o/a"], [])
    b, c = t.rules["w4b-entra-audit-log-silent"], t.rules["w4c-activity-log-silent"]
    assert "AuditLogs | where TimeGenerated > ago(48h)" in b and "${" not in b
    assert "AzureActivity | where TimeGenerated > ago(48h)" in c and "${" not in c


def test_source_shim_drops_rows_the_live_rule_cannot_see():
    K = _kql()
    assert K.ALERT_SCAN_HOURS == 48
    s = K.Tree.source_shim("AuditLogs", [30, 72, 192])
    assert s.startswith("let AuditLogs = datatable(TimeGenerated:datetime)[")
    assert s.count("datetime(20") == 1          # only the 30 h row; 3 and 8 days are past the clip
    assert K.Tree.source_shim("AzureActivity", [192]).startswith("let AzureActivity = datatable(TimeGenerated:datetime)[]")


def test_silent_plants_are_wired():
    text = KQL.read_text()
    for item in ("W-4b", "W-4c"):
        assert f'"{item}")' in text
    assert "P-K3 {item}" in text and "C-K3 {item} control" in text


def test_readme_names_the_quiet_tenant_false_alarm_and_the_limit():
    text = (ALERTS / "README.md").read_text()
    assert "quiet tenant (known false alarm)" in text
    assert "ago(7d)" in text and "48 hours is the most a log search alert can see" in text
    assert text.count("Setting intact") == 2


def test_silent_rules_left_the_starter_kit_and_stay_on_request():
    """3.4.0 (decision D7): EST-08 (nightly) and the W-4c Activity Log alert replace them in the kit;
    a team that runs no estate job still gets them with estate-alerts --rule."""
    import json
    text = (ALERTS / "alerts.bicep").read_text()
    assert "[for r in silentRules: if (contains(onlyRules, r.suffix) && (r.entra ? enableEntraRules : enableActivityRules))" in text
    rules = json.loads((ROOT / "harness" / "azure" / "setup-questions.json").read_text())["rules"]
    assert set(rules["estate_on_request"]) == {"w4b-entra-audit-log-silent", "w4c-activity-log-silent"}
    assert not set(rules["estate_on_request"]) & set(rules["estate"])
    readme = (ALERTS / "README.md").read_text()
    assert "left the starter kit" in readme and "--rule w4b-entra-audit-log-silent,w4c-activity-log-silent" in readme
    assert "EST-08" in readme


def test_w4c_activity_log_alert_fires_once_per_change():
    """3.4.0 round 2 N20: an Activity Log write logs Started and Succeeded; the alert takes Succeeded only."""
    text = (ALERTS / "alerts.bicep").read_text()
    block = text[text.index("resource exportChangedAlert"):]
    block = block[:block.index("actions:")]
    assert "field: 'status'" in block and "equals: 'Succeeded'" in block
