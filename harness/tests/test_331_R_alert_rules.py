"""3.3.1 group R: Azure alert rules.

AZ-2: a collector that stops sending (no inbox_snapshot marker) or keeps failing (ERROR marker)
fires an hourly rule per repo and collector (collector-missed), notify group.
AZ-7: every Logic App has a RunsFailed metric alert (the Teams one was missing).
AZ-8 (decision 9): the missed-run rules count a run only when it completed (PASS, FAIL, BASELINE),
the same list as the dashboards, so a nightly that ERRORs every night is late.
AZ-10: escalation does not page the backup for an alert that resolved by itself unacknowledged.

The KQL itself runs read-only against planted rows with harness/validate/live/rules_kql.py
(P-R1, C-R1, P-R2, C-R2); here the texts and the offline substitution are checked."""
from __future__ import annotations

import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AZ = ROOT / "harness" / "azure"
RESULTS = AZ / "core" / "results.bicep"
ALERTS = AZ / "estate" / "alerts.bicep"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _rule(src: str, suffix: str) -> str:
    m = re.search(rf"suffix: '{suffix}'(.*?)\n  }}", src, re.S)
    assert m, suffix
    return m.group(1)


def _query(src: str, suffix: str) -> str:
    return re.search(r"query: '(.*)'\n", _rule(src, suffix)).group(1)


# ------------------------------------------------------------------------------------------- AZ-7

def test_every_logic_app_has_a_runs_failed_metric_alert():
    src = ALERTS.read_text()
    apps = re.findall(r"^resource (\w+) 'Microsoft\.Logic/workflows@[^']+' = if \((.*)\) \{$", src, re.M)
    assert {a for a, _ in apps} >= {"teamsLogic", "escalation"}, apps
    alerts = re.findall(r"^resource \w+ 'Microsoft\.Insights/metricAlerts@[^']+' = (?:\[for [^\n]*?: )?if \(([^\n]*)\) \{\n(.*?)\n\}", src, re.M | re.S)
    for app, cond in apps:
        hits = [(c, body) for c, body in alerts if f"scopes: [ {app}.id ]" in body]
        assert hits, f"{app} has no metric alert"
        c, body = hits[0]
        assert c == cond, (app, c, cond)           # deployed exactly when the Logic App is
        assert "metricName: 'RunsFailed'" in body and "metricNamespace: 'Microsoft.Logic/workflows'" in body
        assert "tags: tags" in body and "autoMitigate: true" in body


def test_teams_runs_failed_pages_and_has_both_names():
    src = ALERTS.read_text()
    body = re.search(r"resource teamsFailedAlert 'Microsoft.Insights/metricAlerts@[^']+' = if [^{]*\{(.*?)\n\}", src, re.S).group(1)
    # The notify group may hold only Teams and e-mail (possibly none): the page group has SMS or voice.
    assert "actionGroupId: agPage.id" in body and "agNotify" not in body
    assert "legacyNames ? 'harness-teams-run-failed' : '${rulePrefix}-teams-run-failed'" in body
    assert "severity: 1" in body


# ------------------------------------------------------------------------------------------- AZ-10

def test_escalation_skips_an_alert_that_resolved_unacknowledged():
    src = ALERTS.read_text()
    decide = src[src.index("        Decide: {"):src.index("          actions: {", src.index("        Decide: {"))]
    state = "'@body(\\'Get_alert_state\\')?[\\'properties\\']?[\\'essentials\\']?[\\'{}\\']'"
    # Fail safe kept: an unreadable state escalates.
    assert "not: {\n                  equals: [ '@actions(\\'Get_alert_state\\')?[\\'status\\']', 'Succeeded' ]" in decide
    # New and not Resolved escalates; a missing monitorCondition is not Resolved, so it still escalates.
    assert "and: [" in decide
    assert f"equals: [ {state.format('alertState')}, 'New' ]" in decide
    assert f"not: {{\n                      equals: [ {state.format('monitorCondition')}, 'Resolved' ]" in decide
    assert "'Fired'" not in decide
    # The cancelled row says Resolved when that is why.
    cancelled = src[src.index("Record_cancelled: {"):]
    cancelled = cancelled[:cancelled.index("outputs: {}")]
    assert "monitorCondition" in cancelled and "\\'Resolved\\'" in cancelled


# ------------------------------------------------------------------------------------------- AZ-8

def test_missed_run_rules_count_only_completed_runs_as_the_dashboards():
    src = RESULTS.read_text()
    G = _load("build_dashboard_grafana_r", AZ / "dashboards" / "build_dashboard.py")
    completed = re.search(r"var completed = '(.*)'\n", src).group(1)
    assert completed == G.COMPLETED                      # one definition of a completed run
    for suffix in ("advisory-watch-missed", "nightly-check-missed"):
        q = _query(src, suffix)
        assert "summarize newest = maxif(TimeGenerated, overall in ${completed}) by repo = tolower(repo)" in q
        assert "summarize newest = max(TimeGenerated)" not in q
        assert "isnull(newest) or newest < now() - max_hours * 1h" in q   # only-ERROR repo: null newest fires


# ------------------------------------------------------------------------------------------- AZ-2

def test_collector_missed_rule_per_repo_and_source():
    src = RESULTS.read_text()
    assert "legacy: 'harness-collector-missed'\n    suffix: 'collector-missed'" in src
    r = _rule(src, "collector-missed")
    for want in ("actionGroup: notifyActionGroupId", "window: 'P2D'",
                 "frequency: 'PT1H'", "stateful: true", "byRepo: true", "enabled: missedRunRulesEnabled", "deploy: true"):
        assert want in r, want
    q = _query(src, "collector-missed")
    # Expected repos: every repo with nightly check rows in 2 days, and every listed repo.
    assert 'RecordType == "check" and workflow == "nightly-estate"' in q and "dynamic(${expectedList})" in q
    assert 'dynamic(["security_pr", "workflow_run"])' in q
    # Only a PASS or WARN marker keeps it quiet; no marker at all fires (leftouter, null newest).
    assert 'RecordType == "inbox_snapshot" and outcome in ("PASS", "WARN")' in q
    assert "join kind=leftouter" in q and "isnull(newest) or newest < now() - 26h" in q
    assert "by repo = tolower(repo), source) on repo, source" in q
    assert q.endswith("| extend TimeGenerated = now()")
    assert not re.search(r"\blast\s*=", q)
    # It is in the rules loop, which splits by repo.
    assert "dimensions: contains(r, 'byRepo')" in src


def test_collector_marker_sources_are_the_collectors():
    from harnesslib import collect as C
    assert {C.SECURITY_PR, C.WORKFLOW_RUN} == {"security_pr", "workflow_run"}
    assert '"WARN"' in (ROOT / "harness" / "lib" / "harnesslib" / "collect.py").read_text()


# ------------------------------------------------------------------------------------------- rules_kql

def test_rules_kql_substitutes_every_rule_offline():
    K = _load("rules_kql_r", ROOT / "harness" / "validate" / "live" / "rules_kql.py")
    t = K.Tree(str(ROOT), "ws", "sub", ["o/a", "o/b"], [])
    for name in ("collector-missed", "nightly-check-missed", "advisory-watch-missed"):
        assert name in t.rules
        assert "${" not in t.rules[name]
    assert 'overall in ("PASS", "FAIL", "BASELINE")' in t.rules["nightly-check-missed"]
    assert 'dynamic(["o/a", "o/b"])' in t.rules["collector-missed"]
    # The plants are wired in main().
    text = (ROOT / "harness" / "validate" / "live" / "rules_kql.py").read_text()
    for plant in ("P-R1", "C-R1", "P-R2", "C-R2"):
        assert plant in text
