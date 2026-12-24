"""3.3.0 review, bucket F (part 2): Azure alert rules (M29, I14, M30, I13, D5).

3.4.0: harness rules in github/alerts.bicep, the paging path in notify/notify.bicep, the starter rules
in estate/alerts.bicep (one file per part)."""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GITHUB = ROOT / "harness/azure/github/alerts.bicep"
NOTIFY = ROOT / "harness/azure/notify/notify.bicep"
ALERTS = ROOT / "harness/azure/estate/alerts.bicep"
RULE_FILES = (GITHUB, NOTIFY, ALERTS)
QUESTIONS = json.loads((ROOT / "harness/azure/setup-questions.json").read_text())


# --------------------------------------------------------------------------- M29: overlap between runs

def test_every_freshness_window_is_one_period_ending_lag_minutes_ago():
    """4.0.0-beta.5 (replaces 3.3.0 M29's period plus 5 minutes, which paged twice for a row in the
    overlap): a rule that keeps only rows ingested since its previous run reads exactly one period,
    ending lagMinutes ago, so a late row is in one run's window and never in two."""
    for f in RULE_FILES:
        text = f.read_text()
        lag = int(re.search(r"var lagMinutes = (\d+)", text).group(1))
        assert lag >= 2
        assert "overlapMinutes" not in text
        assert "ago(${evaluationFrequencyMinutes + lagMinutes}m)" in text and "<= ago(${lagMinutes}m)" in text \
            or "<= ${freshUntil}" in text
    text = GITHUB.read_text()
    # The hourly rules that alert once per item or run: their "first seen" is in the hour that ended lag ago.
    assert "first_overdue > ago(${60 + lagMinutes}m) and first_overdue <= ago(${lagMinutes}m)" in text
    assert "first_seen > ago(${60 + lagMinutes}m) and first_seen <= ago(${lagMinutes}m)" in text
    assert not re.search(r"first_\w+ > ago\(1h\)", text)
    for f in RULE_FILES:
        assert not re.search(r"ingestion_time\(\) > ago\(\d+m\)", f.read_text())   # no hard-coded window


# --------------------------------------------------------------------------- I14: W-4, W-4b, W-4c

def _block(text, suffix):
    i = text.index(f"suffix: '{suffix}'")
    j = text.find("suffix: '", i + 1)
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
    text = GITHUB.read_text()
    i = text.index("suffix: 'w4-monitoring-changed'")
    w4 = text[i:text.index("\n  }", i)]
    ops = set(re.findall(r'"(MICROSOFT\.[A-Z0-9/.]+)"', w4))
    assert set(BLINDING) <= ops, set(BLINDING) - ops
    assert "OperationNameValue in~" in w4                      # the Activity Log writes some names in lower case
    # 3.4.0 (G12): it pages at W-4's level in alert-routes.yml (lib/paging_levels.py), no page flag
    assert "item: 'W-4'" in w4 and "page:" not in w4 and "severity: 0" in w4
    # 3.4.0 (group V): a Tags API write is not a blinding change (its own row and the resource's write)
    assert '| where tostring(parse_json(Authorization).action) !~ "Microsoft.Resources/tags/write"' in w4
    assert "deploy: activityRulesEnabled" in w4
    assert "w4-monitoring-changed" not in ALERTS.read_text()   # one file per part


def test_source_silent_rules():
    text = ALERTS.read_text()
    silent = text[text.index("var silentRules = ["):text.index("resource silentAlertRules")]
    res = text[text.index("resource silentAlertRules"):]
    res = res[:res.index("\n}]")]
    b, c = _block(silent, "w4b-entra-audit-log-silent"), _block(silent, "w4c-activity-log-silent")
    # 3.3.0 final (R3-20): the silence is a parameter (hours, 48 by default), the window the 2-day maximum.
    assert "item: 'W-4b'" in b and "entra: true" in b and "AuditLogs" in b and "ago(${auditLogsSilentHours}h)" in b and "window: 'P2D'" in b
    assert "item: 'W-4c-silent'" in c and "entra: false" in c and "AzureActivity" in c and "ago(${activityLogSilentHours}h)" in c and "window: 'P2D'" in c
    for q in re.findall(r"query: '([^']*)'", silent):
        # A table that is missing altogether (the export never existed or was removed) also fires.
        assert q.startswith("union isfuzzy=true (") and q.endswith("| where rows == 0")
    assert "r.entra ? enableEntraRules : enableActivityRules" in res
    assert "autoMitigate: true" in res and "evaluationFrequency: 'PT1H'" in res
    # 3.4.0 (G12): W-4b and W-4c-silent are not_wake_up items, so the level map sends them to notify
    assert "actionGroups: [ levelGroup[pageLevels[?r.item] ?? 'notify'] ]" in res


def test_the_silent_rules_are_on_request_and_counted_as_hourly():
    """3.4.0 (D7): W-4b and W-4c silent left the starter kit; estate-alerts deploys them only with --rule,
    counts them as hourly rules and keeps them in the stale-rule families with their source."""
    from test_fix330_F_setup import setup_text
    text = ALERTS.read_text()
    silent = text[text.index("var silentRules = ["):text.index("resource silentAlertRules")]
    assert set(re.findall(r"suffix: '([\w-]+)'", silent)) == set(QUESTIONS["rules"]["estate_on_request"]) \
        == {"w4b-entra-audit-log-silent", "w4c-activity-log-silent"}
    assert "contains(onlyRules, r.suffix)" in text[text.index("resource silentAlertRules"):]
    s = setup_text()
    assert "harness-w4b-audit-logs-silent:w4b-entra-audit-log-silent" in s      # with the Entra rules
    assert "harness-w4c-activity-log-silent:w4c-activity-log-silent" in s       # with the Activity Log rules
    assert "w4b-*|w4c-activity-log-silent) say \"      $r (hourly, notify)\"" in s


# --------------------------------------------------------------------------- M30: W-1, W-2, W-3 coverage

def test_w1_lists_the_privileged_roles_and_role_assignable_groups():
    text = ALERTS.read_text()
    roles = text[text.index("param privilegedRoles"):text.index("param privilegedGroups")]
    for r in ("Domain Name Administrator", "External Identity Provider Administrator", "Partner Tier2 Support",
              "Helpdesk Administrator", "Password Administrator", "Directory Writers", "Global Administrator"):
        assert f"'{r}'" in roles
    w1 = _block(text, "w1-privileged-role-added")
    assert '"Add member to group"' in w1 and "__GROUPS__" in w1 and "'__GROUPS__', groupList" in w1


def test_w2_sees_a_federated_credential_on_an_application():
    w2 = _block(ALERTS.read_text(), "w2-app-credential-added")
    # 3.3.0 final: the property name is confirmed (no VERIFY left on W-2); W-1's group field keeps one.
    assert 'has "FederatedIdentityCredentials"' in w2 and "VERIFY" not in w2 and "confirmed" in w2
    w1 = _block(ALERTS.read_text(), "w1-privileged-role-added")
    assert "VERIFY the\n    // property name Group.DisplayName" in w1 and "PIM activation)\" is a PIM service event" in w1


def test_w3_sees_publish_profile_keys_and_functions():
    w3 = _block(ALERTS.read_text(), "w3-app-changed-outside-pipeline")
    for op in ("MICROSOFT.WEB/SITES/PUBLISH/ACTION", "MICROSOFT.WEB/SITES/PUBLISHXML/ACTION", "MICROSOFT.WEB/SITES/HOST/LISTKEYS/ACTION",
               "MICROSOFT.WEB/SITES/FUNCTIONS/WRITE", "MICROSOFT.WEB/SITES/CONFIG/LIST/ACTION", "MICROSOFT.WEB/SITES/SLOTS/PUBLISH/ACTION"):
        assert f'"{op}"' in w3
