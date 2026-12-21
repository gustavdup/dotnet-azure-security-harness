"""3.3.0 review, bucket F (part 2): Azure alert rules (M29, I14, M30, I13, D5)."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "harness/azure/core/results.bicep"
ALERTS = ROOT / "harness/azure/estate/alerts.bicep"


# --------------------------------------------------------------------------- M29: overlap between runs

def test_every_freshness_cutoff_is_longer_than_the_rule_period():
    """A rule that keeps only rows ingested since its previous run looks back its period plus an
    overlap, never exactly one period (a row between two runs would be in neither)."""
    for f in (RESULTS, ALERTS):
        text = f.read_text()
        overlap = int(re.search(r"var overlapMinutes = (\d+)", text).group(1))
        assert overlap >= 2
        assert "var fresh = 'ingestion_time() > ago(${evaluationFrequencyMinutes + overlapMinutes}m)'" in text
        assert "ingestion_time() > ago(${evaluationFrequencyMinutes}m)" not in text
    text = RESULTS.read_text()
    # The hourly rules that alert once per item or run: their "first seen" cutoff is 60 + overlap.
    assert "first_overdue > ago(${60 + overlapMinutes}m)" in text
    assert "first_seen > ago(${60 + overlapMinutes}m)" in text
    assert not re.search(r"first_\w+ > ago\(1h\)", text)
    for f in (RESULTS, ALERTS):
        assert not re.search(r"ingestion_time\(\) > ago\(\d+m\)", f.read_text())   # no hard-coded window


# --------------------------------------------------------------------------- I14: W-4, W-4b, W-4c

def _block(text, legacy):
    i = text.index(f"legacy: '{legacy}'")
    j = text.find("legacy: '", i + 1)
    return text[i:j if j > 0 else len(text)]


def _items(text):
    return set(re.findall(r"item: '([\w-]+)'", text))


def test_every_rule_id_the_comments_and_readme_name_exists():
    """The W-4 comment relied on a W-4b that did not exist (review I14)."""
    text = ALERTS.read_text()
    have = _items(text) | {"W-5", "N-3", "W-6", "N-2"}     # web tests (W-5, N-3); W-6 and N-2 are rules in harness/azure
    named = set(re.findall(r"\b([WN]-\d+[a-z]?)\b", "\n".join(l for l in text.splitlines() if l.strip().startswith("//"))))
    readme = (ROOT / "harness/azure/estate/README.md").read_text()
    named |= set(re.findall(r"\| `harness-[\w-]+`[^|]*\| ([WN]-\d+[a-z]?) \|", readme))
    assert {"W-4b", "W-4c"} <= named
    assert named <= have, named - have


BLINDING = [
    "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/WRITE", "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE",
    "MICROSOFT.INSIGHTS/SCHEDULEDQUERYRULES/WRITE", "MICROSOFT.INSIGHTS/SCHEDULEDQUERYRULES/DELETE",
    "MICROSOFT.INSIGHTS/ACTIONGROUPS/WRITE", "MICROSOFT.INSIGHTS/ACTIONGROUPS/DELETE",
    "MICROSOFT.ALERTSMANAGEMENT/ACTIONRULES/WRITE", "MICROSOFT.ALERTSMANAGEMENT/ACTIONRULES/DELETE",
    "MICROSOFT.INSIGHTS/DATACOLLECTIONRULES/WRITE", "MICROSOFT.INSIGHTS/DATACOLLECTIONRULES/DELETE",
    "MICROSOFT.OPERATIONALINSIGHTS/WORKSPACES/TABLES/WRITE", "MICROSOFT.OPERATIONALINSIGHTS/WORKSPACES/TABLES/DELETE",
    "MICROSOFT.LOGIC/WORKFLOWS/WRITE", "MICROSOFT.LOGIC/WORKFLOWS/DELETE", "MICROSOFT.LOGIC/WORKFLOWS/DISABLE/ACTION",
    "MICROSOFT.INSIGHTS/METRICALERTS/WRITE", "MICROSOFT.INSIGHTS/METRICALERTS/DELETE",
    "MICROSOFT.INSIGHTS/WEBTESTS/WRITE", "MICROSOFT.INSIGHTS/WEBTESTS/DELETE",
    "MICROSOFT.MANAGEDIDENTITY/USERASSIGNEDIDENTITIES/FEDERATEDIDENTITYCREDENTIALS/WRITE",
]


def test_w4_watches_every_way_to_blind_the_alerts():
    w4 = _block(ALERTS.read_text(), "harness-w4-diagnostic-settings-changed")
    ops = set(re.findall(r'"(MICROSOFT\.[A-Z0-9/.]+)"', w4))
    assert set(BLINDING) <= ops, set(BLINDING) - ops
    assert "OperationNameValue in~" in w4                      # the Activity Log writes some names in lower case
    assert "page: true" in w4 and "severity: 0" in w4


def test_source_silent_rules():
    text = ALERTS.read_text()
    silent = text[text.index("var silentRules = ["):text.index("resource silentAlertRules")]
    res = text[text.index("resource silentAlertRules"):]
    res = res[:res.index("\n}]")]
    b, c = _block(silent, "harness-w4b-audit-logs-silent"), _block(silent, "harness-w4c-activity-log-silent")
    # 3.3.0 final (R3-20): the silence is a parameter (hours, 48 by default), the window the 2-day maximum.
    assert "item: 'W-4b'" in b and "entra: true" in b and "AuditLogs" in b and "ago(${auditLogsSilentHours}h)" in b and "window: 'P2D'" in b
    assert "item: 'W-4c'" in c and "entra: false" in c and "AzureActivity" in c and "ago(${activityLogSilentHours}h)" in c and "window: 'P2D'" in c
    for q in re.findall(r"query: '([^']*)'", silent):
        # A table that is missing altogether (the export never existed or was removed) also fires.
        assert q.startswith("union isfuzzy=true (") and q.endswith("| where rows == 0")
    assert "r.entra ? enableEntraRules : enableActivityRules" in res
    assert "autoMitigate: true" in res and "evaluationFrequency: 'PT1H'" in res and "agNotify.id" in res


def test_setup_counts_and_retires_the_silent_rules():
    s = (ROOT / "harness/azure/setup.sh").read_text()
    legacy = re.search(r'LEGACY_RULES="([^"]*)"', s).group(1).split()
    assert {"harness-w4b-audit-logs-silent", "harness-w4c-activity-log-silent"} <= set(legacy)
    assert "harness-w4b-audit-logs-silent:w4b-entra-audit-log-silent" in s      # with the Entra rules
    assert "harness-w4c-activity-log-silent:w4c-activity-log-silent" in s       # with the Activity Log rules
    assert "$nsilent hourly source-silent rules" in s


# --------------------------------------------------------------------------- M30: W-1, W-2, W-3 coverage

def test_w1_lists_the_privileged_roles_and_role_assignable_groups():
    text = ALERTS.read_text()
    roles = text[text.index("param privilegedRoles"):text.index("param privilegedGroups")]
    for r in ("Domain Name Administrator", "External Identity Provider Administrator", "Partner Tier2 Support",
              "Helpdesk Administrator", "Password Administrator", "Directory Writers", "Global Administrator"):
        assert f"'{r}'" in roles
    w1 = _block(text, "harness-w1-priv-role-added")
    assert '"Add member to group"' in w1 and "__GROUPS__" in w1 and "'__GROUPS__', groupList" in w1


def test_w2_sees_a_federated_credential_on_an_application():
    w2 = _block(ALERTS.read_text(), "harness-w2-sp-credential-added")
    # 3.3.0 final: the property name is confirmed (no VERIFY left on W-2); W-1's group field keeps one.
    assert 'has "FederatedIdentityCredentials"' in w2 and "VERIFY" not in w2 and "confirmed" in w2
    w1 = _block(ALERTS.read_text(), "harness-w1-priv-role-added")
    assert "VERIFY the\n    // property name Group.DisplayName" in w1 and "PIM activation)\" is a PIM service event" in w1


def test_w3_sees_publish_profile_keys_and_functions():
    w3 = _block(ALERTS.read_text(), "harness-w3-app-change-outside-pipeline")
    for op in ("MICROSOFT.WEB/SITES/PUBLISH/ACTION", "MICROSOFT.WEB/SITES/PUBLISHXML/ACTION", "MICROSOFT.WEB/SITES/HOST/LISTKEYS/ACTION",
               "MICROSOFT.WEB/SITES/FUNCTIONS/WRITE", "MICROSOFT.WEB/SITES/CONFIG/LIST/ACTION", "MICROSOFT.WEB/SITES/SLOTS/PUBLISH/ACTION"):
        assert f'"{op}"' in w3
