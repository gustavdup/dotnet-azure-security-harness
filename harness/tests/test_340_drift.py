"""3.4.0 (G2): drift of harness-owned resources (plan 2.8, decision D9, group V).

lib/drift.py: the canonical form is stable across key order and Azure's flattening; an edited rule or
dashboard is found field by field; an action group's receivers are hashed and never printed; the
HTML report is self-contained (no script, no remote source, mode 600). lib/drift.sh through setup.sh
(stub az of test_340_steps.py): the first apply writes the drift record as an empty deployment (no
Tags API, which pages W-4); an edited rule is REFUSED in the plan with a table of what changed and a
report next to setup.env; --overwrite-drift proceeds and records the new state; a deleted rule is
listed and created again without a refusal; an unreadable record refuses (fail closed)."""
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

import test_340_steps as T

ROOT = Path(__file__).resolve().parents[2]
DRIFT = ROOT / "harness" / "azure" / "lib" / "drift.py"
sys.path.insert(0, str(DRIFT.parent))
import drift  # noqa: E402

RULE = {"name": "alert-x-w6", "displayName": "W-6", "enabled": True, "severity": 0, "evaluationFrequency": "PT15M",
        "windowSize": "PT2H", "autoMitigate": False,
        "criteria": {"allOf": [{"query": "T\n| where a", "operator": "GreaterThan", "threshold": 0, "dimensions": []}]},
        "actions": {"actionGroups": ["/subscriptions/s/resourceGroups/rg/providers/microsoft.insights/actionGroups/ag-x-page"]},
        "scopes": ["/subscriptions/s/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/log-x"]}


def nested(rule):
    """The same rule as an ARM GET returns it (properties nested, keys in another order)."""
    props = {k: rule[k] for k in reversed(list(rule)) if k != "name"}
    props["actions"] = {"actionGroups": [a.upper() for a in rule["actions"]["actionGroups"]]}
    return {"properties": props, "name": rule["name"]}


def test_canonical_rule_is_stable_across_key_order_case_and_nesting():
    a = drift.canon("rule", [RULE], ["alert-x-w6"])
    b = drift.canon("rule", [nested(RULE)], ["alert-x-w6"])
    assert a["alert-x-w6"] == b["alert-x-w6"]
    assert drift.compare(a, b) == []


@pytest.mark.parametrize("field, value, label", [
    ("enabled", False, "enabled"), ("severity", 3, "severity"), ("evaluationFrequency", "PT1H", "runs every"),
    ("windowSize", "P2D", "looks back"), ("autoMitigate", True, "resolves by itself"), ("displayName", "mine", "display name"),
])
def test_each_rule_field_is_found(field, value, label):
    base = drift.canon("rule", [RULE], ["alert-x-w6"])
    now = drift.canon("rule", [{**RULE, field: value}], ["alert-x-w6"])
    found = drift.compare(base, now)
    assert [f["state"] for f in found] == ["changed"]
    assert [c["field"] for c in found[0]["changes"]] == [label]


def test_query_threshold_and_action_group_changes_are_found():
    edited = json.loads(json.dumps(RULE))
    edited["criteria"]["allOf"][0]["query"] += "\n| where 1 == 2"
    edited["criteria"]["allOf"][0]["threshold"] = 5
    edited["actions"]["actionGroups"] = ["/x/actionGroups/ag-x-notify"]
    found = drift.compare(drift.canon("rule", [RULE], ["alert-x-w6"]), drift.canon("rule", [edited], ["alert-x-w6"]))
    fields = [c["field"] for c in found[0]["changes"]]
    assert fields == ["query", "condition", "action groups"]
    table = drift.table(found)
    assert "query changed (1 line added or removed)" in table and "action groups: ag-x-page -> ag-x-notify" in table


def test_missing_resource_is_listed_and_a_new_one_is_not_drift():
    base = drift.canon("rule", [RULE], ["alert-x-w6"])
    assert drift.compare(base, {})[0]["state"] == "missing"
    other = {**RULE, "name": "alert-x-new"}
    assert drift.compare(base, drift.canon("rule", [RULE, other], ["alert-x-w6", "alert-x-new"])) == []


def test_dashboard_panels_changed_added_removed():
    def dash(panels, **extra):
        return {"properties": {"serializedData": json.dumps({"title": "Harness health", "version": extra.pop("version", 1),
                                                              "panels": panels, **extra})}}
    p = [{"title": "Heartbeat", "type": "table"}, {"title": "Row", "type": "row", "panels": [{"title": "Late", "type": "stat"}]}]
    base = drift.canon("dashboard", {"d": dash(p)}, ["d"])
    assert drift.compare(base, drift.canon("dashboard", {"d": dash(p, version=7)}, ["d"])) == []   # a save bumps version only
    q = [{"title": "Heartbeat", "type": "stat"}, {"title": "Row", "type": "row", "panels": [{"title": "Mine", "type": "stat"}]}]
    found = drift.compare(base, drift.canon("dashboard", {"d": dash(q)}, ["d"]))
    changes = {c["field"]: c["now"] for c in found[0]["changes"]}
    assert changes == {"panels changed": "Heartbeat", "panels added": "Mine", "panels removed": "Late"}


def test_action_group_receivers_are_never_printed():
    phone, other = "555" + "0100" + "123", "555" + "0100" + "999"   # built at run time: no contact literal (test_no_hardcoded_repo)
    ag = {"name": "ag-x-page", "groupShortName": "XPage", "enabled": True,
          "smsReceivers": [{"name": "sms-1", "countryCode": "1", "phoneNumber": phone}]}
    base = drift.canon("actiongroup", [ag], ["ag-x-page"])
    assert phone not in json.dumps(base)
    changed = {**ag, "smsReceivers": [{"name": "sms-1", "countryCode": "1", "phoneNumber": other}]}
    found = drift.compare(base, drift.canon("actiongroup", [changed], ["ag-x-page"]))
    assert found[0]["changes"] == [{"field": "receivers", "before": "", "now": "changed"}]
    text = drift.table(found) + drift.html_report(found, "notify", "x", "3.4.0")
    assert phone not in text and other not in text and "receivers: changed" in text


def test_html_report_is_self_contained_and_private(tmp_path):
    edited = {**RULE, "enabled": False, "displayName": "<script>alert(1)</script>"}
    found = drift.compare(drift.canon("rule", [RULE], ["alert-x-w6"]), drift.canon("rule", [edited], ["alert-x-w6"]))
    (tmp_path / "f.json").write_text(json.dumps(found))
    out = tmp_path / "r.html"
    subprocess.run([sys.executable, "-I", str(DRIFT), "html", str(tmp_path / "f.json"), str(out), "github-alerts", "x", "3.4.0"], check=True)
    text = out.read_text()
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
    assert "<script" not in text and "&lt;script&gt;" in text
    assert "Content-Security-Policy" in text and "default-src 'none'" in text
    assert not re.search(r"(src|href)=\"?https?:", text), "no remote source"
    assert "--overwrite-drift" in text and "alert-x-w6" in text


# ------------------------------------------------------------------------------- through setup.sh

def deploys(calls):
    return T.deployments(calls)


def test_first_apply_writes_the_record_as_an_empty_deployment_not_tags(tmp_path):
    sb = T.Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    p, calls = sb.run(["github-alerts"])
    assert p.returncode == 0, p.stdout + p.stderr
    rec = next(c for c in calls if c["argv"][:3] == ["deployment", "group", "create"] and "harness-github-alerts-drift" in c["argv"])
    tpl = json.loads(Path(rec["argv"][rec["argv"].index("-f") + 1]).read_text()) if Path(rec["argv"][rec["argv"].index("-f") + 1]).exists() else None
    base = json.loads(rec["param_files"][0]["text"])["parameters"]["baseline"]["value"]
    assert base["step"] == "github-alerts" and len(base["resources"]) == 16   # round 2 B1: no ESTATE_REPO, no estate-jobs-missed; 4.0.0: six SI rules
    assert not [c for c in calls if c["argv"][:1] == ["tag"] or "tags/write" in " ".join(c["argv"]) or c["argv"][:2] == ["resource", "tag"]]
    assert tpl is None or tpl["resources"] == []   # the template file is temporary; when still there, it has no resource
    assert "Drift: nothing to compare yet" in p.stdout


def _edit(sb, name_part, **fields):
    rules = sb.rules()
    for r in rules:
        if r["name"].endswith(name_part):
            r.update(fields)
    sb.set_rules(rules)


def test_an_edited_rule_is_refused_with_a_table_and_a_report(tmp_path):
    sb = T.Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    assert sb.run(["github-alerts"])[0].returncode == 0
    _edit(sb, "repo-nightly-missed", enabled=False)
    p, calls = sb.run(["plan", "github-alerts"])
    assert p.returncode == 3, p.stdout + p.stderr
    assert re.search(r"^   alert-harness-repo-nightly-missed\s+rule\s+enabled: true -> false$", p.stdout, re.M), p.stdout
    assert "REFUSED:" in p.stdout and "--overwrite-drift" in p.stdout
    report = tmp_path / "drift-report-harness-github-alerts.html"
    assert report.exists() and str(report) in p.stdout and stat.S_IMODE(os.stat(report).st_mode) == 0o600
    p, calls = sb.run(["github-alerts"])
    assert p.returncode == 1 and "harness-github-alerts" not in deploys(calls)


def test_overwrite_drift_proceeds_and_records_the_new_state(tmp_path):
    sb = T.Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    assert sb.run(["github-alerts"])[0].returncode == 0
    _edit(sb, "repo-nightly-missed", enabled=False)
    p, calls = sb.run(["github-alerts", "--overwrite-drift"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "--overwrite-drift: this run sets the 1 changed resource(s) back" in p.stdout
    assert deploys(calls) == ["harness-github-alerts", "harness-github-alerts-drift"]
    p, _ = sb.run(["plan", "github-alerts"])
    assert p.returncode == 0 and "Drift: none (16 harness-owned resources" in p.stdout, p.stdout


def test_a_deleted_rule_is_listed_and_not_refused(tmp_path):
    sb = T.Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    assert sb.run(["github-alerts"])[0].returncode == 0
    sb.set_rules([r for r in sb.rules() if not r["name"].endswith("item-overdue")])
    p, _ = sb.run(["plan", "github-alerts"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "alert-harness-item-overdue" in p.stdout and "deleted outside setup (this run creates it again)" in p.stdout
    assert "REFUSED" not in p.stdout


def test_an_edited_dashboard_is_refused_and_upgrade_says_which(tmp_path):
    sb = T.Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    assert sb.run(["upgrade"])[0].returncode == 0
    (sb.stub / "dash-security-harness-health.json").write_text(json.dumps(
        {"properties": {"serializedData": json.dumps({"title": "healthDashboardName", "panels": [{"title": "Heartbeat", "type": "stat"}]})}}))
    p, calls = sb.run(["upgrade"])
    assert p.returncode == 1, p.stdout + p.stderr
    assert re.search(r"security-harness-health\s+dashboard\s+panels changed: Heartbeat; panels removed: Late workflows", p.stdout), p.stdout
    assert T.writes(calls) == []


def test_unreadable_record_refuses(tmp_path):
    sb = T.Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    assert sb.run(["github-alerts"])[0].returncode == 0
    p, _ = sb.run(["plan", "github-alerts"], env={"STUB_FAIL": "harness-github-alerts-drift"})
    assert p.returncode == 3 and "could not read the drift record" in p.stdout


def test_unreadable_rules_refuse(tmp_path):
    sb = T.Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    assert sb.run(["github-alerts"])[0].returncode == 0
    p, _ = sb.run(["plan", "github-alerts"], env={"STUB_FAIL": "scheduled-query list"})
    assert p.returncode == 3 and "could not read the deployed resources" in p.stdout


def test_drift_messages_follow_the_strict_rule_and_the_flag_scope():
    """3.4.0 round 2 S3: a failed record write says the next plan is refused; an action group's drift
    names the setup.env receivers, never "your own rule"; --overwrite-drift on all or upgrade says it
    covers every step of the run."""
    text = (Path(__file__).resolve().parents[2] / "harness" / "azure" / "lib" / "drift.sh").read_text()
    assert "cannot check" not in text and text.count("is refused until --overwrite-drift") == 2
    assert 'elif [ "$kind" = actiongroup ]' in text and "put the receivers you want in" in text


def test_overwrite_drift_on_upgrade_names_its_scope(tmp_path):
    sb = T.Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    assert sb.run(["upgrade"])[0].returncode == 0
    _edit(sb, "repo-nightly-missed", enabled=False)
    p, _ = sb.run(["upgrade", "--overwrite-drift"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "(--overwrite-drift applies to every step of this upgrade run)" in p.stdout
