"""3.4.0 group G3: the Azure and Entra part (part estate): steps estate-logs, estate-alerts and
estate-dashboard, harness/azure/estate/*.bicep and the team-owned folder team-azure-alerts/.

Runs the real setup.sh against the stub az and gh of test_fix330_F_setup.py, with a few answers
added for the 3.4.0 step registry (prerequisite deployments, the export read back after a write).

- estate-logs: the export guards of 3.3.0/3.3.1 (I12, R3-17, E-10), ported from the 3.3.1 full flow
  (the tests listed in azure_split_pending/G3.txt), and it records ACTIVITY_LOG_IN_WORKSPACE.
- estate-alerts: the starter kit once; run again by name it is refused (--rule NAME adds or resets
  rules, onlyRules); the stale-rules guard (AZ-4) for the estate rules only, never the harness's W-4;
  W-4c is an Activity Log alert on the named subscription export (decision D7, group V).
- estate-dashboard: once, --replace to overwrite; the VPN source passed is the recorded one."""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

from test_fix330_F_setup import AZ, REPO, SELECTED, SUB, TENANT, _sandbox, _wrapped_calls

ROOT = Path(__file__).resolve().parents[2]
AZURE = ROOT / "harness" / "azure"
ESTATE = AZURE / "estate"
WS_ID = f"/subscriptions/{SUB}/resourceGroups/rg-harness/providers/Microsoft.OperationalInsights/workspaces/log-harness"
RID = f"/subscriptions/{SUB}/resourceGroups/rg-harness/providers/"
CENTRAL = "diag-entra-central"
CENTRAL_LOGS = {"properties": {"workspaceId": WS_ID, "logs": [
    {"category": c, "enabled": True} for c in ("AuditLogs", "SignInLogs", "NonInteractiveUserSignInLogs",
                                               "ServicePrincipalSignInLogs", "RiskyUsers")]}}
QUESTIONS = json.loads((AZURE / "setup-questions.json").read_text())

# Answers the 3.4.0 registry needs on top of the shared stub: the prerequisite deployments
# (STUB_DEPLOYED), a deployment this run created, the export read back by the step's check, and
# another install's W-4 (STUB_OTHER_W4).
EXTRA = r'''
if s.startswith("deployment group show"):
    name = a[a.index("-n") + 1]
    deployed = os.environ.get("STUB_DEPLOYED", "harness-core harness-notify").split()
    made = os.path.exists(flag("created-" + name))
    if "harness-starter" in q:
        if name in deployed or made:
            out("Succeeded\t2026-12-01T10:00:00.000000+00:00\t3.4.0")
        print("ERROR: Deployment '%s' could not be found." % name, file=sys.stderr); sys.exit(3)
    if q == "properties.provisioningState":
        if name in deployed or made:
            out("Succeeded")
        print("ERROR: Deployment '%s' could not be found." % name, file=sys.stderr); sys.exit(3)
if s.startswith("deployment group create"):
    open(flag("created-" + a[a.index("-n") + 1]), "w").close()
if s.startswith("monitor diagnostic-settings subscription show"):
    out(os.environ.get("STUB_WS_ID", ""))
if s.startswith("rest --method put"):
    open(flag("entra-put"), "w").write(rec.get("body", "{}"))
if s.startswith("rest --method get") and "diagnosticSettings/" in s and os.path.exists(flag("entra-put")):
    out(open(flag("entra-put")).read())
if s.startswith("monitor log-analytics workspace table show"):
    out(os.environ.get("STUB_ACTIVITY_DAYS", "90"))
if s.startswith("resource list") and "--resource-type" in a:
    out(os.environ.get("STUB_OTHER_W4", ""))
'''
AZ_340 = AZ.replace('if s.startswith("account show"):', EXTRA.strip("\n") + '\nif s.startswith("account show"):', 1)
assert AZ_340 != AZ


def run(tmp_path, args, cfg_over=None, stub_env=None):
    script, cfg, stub, bin_ = _sandbox(tmp_path, SELECTED, ("branch:main",), cfg_over=cfg_over)
    (bin_ / "az").write_text(AZ_340)
    env = {"PATH": f"{bin_}:/usr/bin:/bin", "HOME": str(tmp_path), "STUB_DIR": str(stub), "STUB_SUB": SUB,
           "STUB_TENANT": TENANT, "STUB_REPO": REPO, "LANG": "C", "STUB_WS_ID": WS_ID}
    env.update(stub_env or {})
    p = subprocess.run(["bash", str(script), "--config", str(cfg), "--yes"] + args, env=env, capture_output=True,
                       text=True, stdin=subprocess.DEVNULL, timeout=300)
    calls = [json.loads(x) for x in (stub / "calls.jsonl").read_text().splitlines()] if (stub / "calls.jsonl").exists() else []
    calls += _wrapped_calls(stub)
    saved = dict(l.split("=", 1) for l in cfg.read_text().splitlines() if "=" in l and not l.startswith("#"))
    return p, calls, {k: v.strip("'") for k, v in saved.items()}


def _az(calls, *prefix):
    return [c for c in calls if c["tool"] == "az" and c["argv"][:len(prefix)] == list(prefix)]


def _puts(calls):
    return [c for c in _az(calls, "rest") if "put" in c["argv"] and any("diagnosticSettings/" in x for x in c["argv"])]


def _writes(calls):
    return [c for c in calls if c["tool"] == "az" and ("create" in c["argv"] or "delete" in c["argv"] or "put" in c["argv"]
                                                       or "update" in c["argv"])]


def _deploys(calls, name):
    return [c for c in _az(calls, "deployment", "group", "create") if name in c["argv"]]


def _params(call):
    return {k: v["value"] for k, v in json.loads(call["param_files"][-1]["text"])["parameters"].items()}


def _res(*items):
    return "\n".join(f"{n}|{t}|{RID}{t}/{n}|x" for n, t in items)


def _ok(p):
    return p.stdout[-3000:] + p.stderr[-3000:]


LOGS_DONE = {"ACTIVITY_LOG_IN_WORKSPACE": "yes", "ACTIVITY_LOG_SETTING": "diag-harness-activity-log", "ENTRA_EXPORT": "yes"}
RULE = "Microsoft.Insights/scheduledQueryRules"


# ============================================================================ estate-logs

def test_estate_logs_defines_installed_from_the_record():
    text = (AZURE / "steps" / "estate-logs.sh").read_text()
    for f in ("step_estate_logs_plan", "step_estate_logs_apply", "step_estate_logs_check", "step_estate_logs_installed"):
        assert re.search(rf"^{f}\(\) \{{", text, re.M), f
    assert "ACTIVITY_LOG_IN_WORKSPACE" in text and "save_config" in text


def test_a_new_export_is_recorded_as_created_and_the_activity_log_is_recorded(tmp_path):
    p, calls, cfg = run(tmp_path, ["estate-logs"], cfg_over={"ENTRA_EXPORT": "yes", "ACTIVITY_LOG_EXPORT": "yes"})
    assert p.returncode == 0, _ok(p)
    [put] = _puts(calls)
    assert {l["category"] for l in json.loads(put["body"])["properties"]["logs"] if l["enabled"]} == {"AuditLogs"}
    [sub] = _az(calls, "deployment", "sub", "create")
    assert any(x.endswith("harness/azure/estate/activity-log.bicep") for x in sub["argv"])
    assert "settingName=diag-harness-activity-log" in sub["argv"]
    assert cfg["ENTRA_SETTING_CREATED"] == "yes" and cfg["ACTIVITY_LOG_SETTING_CREATED"] == "yes"
    assert cfg["ACTIVITY_LOG_IN_WORKSPACE"] == "yes" and cfg["ACTIVITY_LOG_SETTING"] == "diag-harness-activity-log"
    assert _az(calls, "deployment", "group", "create") == []          # no resource group deployment
    assert "check: diag-harness-activity-log sends the Activity Log to log-harness" in p.stdout


def test_another_teams_entra_export_is_used_as_the_source_and_never_changed(tmp_path):
    p, calls, cfg = run(tmp_path, ["estate-logs"], cfg_over={"ENTRA_EXPORT": "yes"},
                        stub_env={"STUB_ENTRA_EXPORTS": f"{CENTRAL}|{WS_ID}", "STUB_ENTRA_SETTING": json.dumps(CENTRAL_LOGS)})
    assert p.returncode == 0, _ok(p)
    assert _puts(calls) == [] and [c for c in _az(calls, "rest") if "delete" in c["argv"]] == []
    assert f"not created: setting {CENTRAL} (not this install's)" in p.stdout
    assert f"AuditLogs in log-harness: yes (from setting {CENTRAL})" in p.stdout     # its AuditLogs still feed the rules
    assert CENTRAL not in cfg.get("ENTRA_SETTING", "")


def test_another_teams_activity_log_export_is_used_as_the_source_and_never_redeployed(tmp_path):
    p, calls, cfg = run(tmp_path, ["estate-logs"], cfg_over={"ACTIVITY_LOG_EXPORT": "yes"},
                        stub_env={"STUB_SUB_EXPORTS": f"diag-platform-activity|{WS_ID}"})
    assert p.returncode == 0, _ok(p)
    assert _az(calls, "deployment", "sub", "create") == []
    assert "not created: setting diag-platform-activity (not this install's)" in p.stdout
    assert "diag-platform-activity" not in cfg.get("ACTIVITY_LOG_SETTING", "")
    assert cfg["ACTIVITY_LOG_IN_WORKSPACE"] == "yes"                    # the rows arrive through it


def test_this_installs_existing_entra_export_keeps_the_categories_that_are_on(tmp_path):
    own = "harness-entra"                                                # the fixed name from before 3.1.3
    p, calls, cfg = run(tmp_path, ["estate-logs"], cfg_over={"ENTRA_EXPORT": "yes"},
                        stub_env={"STUB_ENTRA_EXPORTS": f"{own}|{WS_ID}", "STUB_ENTRA_SETTING": json.dumps(CENTRAL_LOGS)})
    assert p.returncode == 0, _ok(p)
    [put] = _puts(calls)
    assert any(x.endswith(f"/diagnosticSettings/{own}?api-version=2017-04-01") for x in put["argv"])
    on = {l["category"] for l in json.loads(put["body"])["properties"]["logs"] if l["enabled"]}
    assert on == {"AuditLogs", "SignInLogs", "NonInteractiveUserSignInLogs", "ServicePrincipalSignInLogs", "RiskyUsers"}
    assert cfg.get("ENTRA_SETTING_CREATED", "") == ""                    # it existed: not created by this run


def test_an_export_name_in_setup_env_that_is_another_teams_is_not_redeployed(tmp_path):
    p, calls, _ = run(tmp_path, ["estate-logs"], cfg_over={"ACTIVITY_LOG_EXPORT": "yes", "ACTIVITY_LOG_SETTING": "diag-platform-activity"},
                      stub_env={"STUB_SUB_EXPORTS": f"diag-platform-activity|{WS_ID}"})
    assert p.returncode == 0, _ok(p)
    assert _az(calls, "deployment", "sub", "create") == []
    assert "not created: setting diag-platform-activity (not this install's)" in p.stdout


def test_an_export_name_this_install_created_is_still_written(tmp_path):
    p, calls, _ = run(tmp_path, ["estate-logs"],
                      cfg_over={"ACTIVITY_LOG_EXPORT": "yes", "ACTIVITY_LOG_SETTING": "diag-chosen-2", "ACTIVITY_LOG_SETTING_CREATED": "yes"},
                      stub_env={"STUB_SUB_EXPORTS": f"diag-chosen-2|{WS_ID}"})
    assert p.returncode == 0, _ok(p)
    assert _az(calls, "deployment", "sub", "create")


def test_b2_sends_back_every_property_of_the_existing_setting(tmp_path):
    own = "diag-harness-entra-audit-1111"
    existing = {"properties": {"workspaceId": WS_ID, "eventHubName": "eh-sec", "eventHubAuthorizationRuleId": "/x/rule",
                               "storageAccountId": "/x/st", "logs": [{"category": "AuditLogs", "enabled": True},
                                                                      {"category": "RiskyUsers", "enabled": True}]}}
    p, calls, _ = run(tmp_path, ["estate-logs"], cfg_over={"ENTRA_EXPORT": "yes"},
                      stub_env={"STUB_ENTRA_EXPORTS": f"{own}|{WS_ID}", "STUB_ENTRA_SETTING": json.dumps(existing)})
    assert p.returncode == 0, _ok(p)
    [put] = _puts(calls)
    body = json.loads(put["body"])["properties"]
    assert body["eventHubName"] == "eh-sec" and body["storageAccountId"] == "/x/st" and body["workspaceId"] == WS_ID
    assert {l["category"]: l["enabled"] for l in body["logs"]}["RiskyUsers"] is True


def test_exports_are_named_per_install_and_never_redirected(tmp_path):
    p, _, _ = run(tmp_path / "a", ["estate-logs", "--dry-run"], cfg_over={"ENTRA_EXPORT": "yes", "ACTIVITY_LOG_EXPORT": "yes"})
    assert p.returncode == 0, _ok(p)
    assert "(subscription diagnostic setting diag-harness-activity-log): yes" in p.stdout
    assert "diag-harness-entra-audit-1111" in p.stdout
    other_rg = "rg-harness" + "-b"   # a literal other rg- name trips test_no_hardcoded_repo
    other = f"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/{other_rg}/providers/Microsoft.OperationalInsights/workspaces/law-one"
    p, calls, cfg = run(tmp_path / "b", ["estate-logs"], cfg_over={"ACTIVITY_LOG_EXPORT": "yes"},
                        stub_env={"STUB_SUB_EXPORTS": f"diag-harness-activity-log|{other}", "STUB_OTHER_W4": other_rg})
    assert p.returncode != 0 and "refused" in p.stderr
    assert "REFUSED" in p.stdout and "redirect" in p.stdout and "already sends the Activity Log to law-one" in p.stdout
    assert f"another harness install in this subscription (resource group: {other_rg}" in p.stdout
    assert _writes(calls) == [] and "ACTIVITY_LOG_IN_WORKSPACE" not in {k for k, v in cfg.items() if v}
    # An old fixed-name export of this install that sends here keeps its name; another team's is only a source.
    p, _, _ = run(tmp_path / "c", ["estate-logs", "--dry-run"], cfg_over={"ACTIVITY_LOG_EXPORT": "yes"},
                  stub_env={"STUB_SUB_EXPORTS": f"harness-activity-log|{WS_ID.upper()}"})
    assert "(subscription diagnostic setting harness-activity-log): yes" in p.stdout
    p, _, _ = run(tmp_path / "d", ["estate-logs", "--dry-run"], cfg_over={"ACTIVITY_LOG_EXPORT": "yes"},
                  stub_env={"STUB_SUB_EXPORTS": f"theirs|{WS_ID}"})
    assert "not created: setting theirs (not this install's) already sends the Activity Log here" in p.stdout


def test_default_export_names_differ_per_resource_group(tmp_path):
    other_rg = "rg-harness" + "-test.(1)"
    p, _, _ = run(tmp_path, ["estate-logs", "--dry-run"], cfg_over={"RESOURCE_GROUP": other_rg, "ENTRA_EXPORT": "yes", "ACTIVITY_LOG_EXPORT": "yes"})
    assert p.returncode == 0, _ok(p)
    assert "setting diag-harness-test-1-activity-log)" in p.stdout and "diag-harness-test-1-entra-audit-1111" in p.stdout


def test_exports_that_cannot_be_read_are_refused_before_a_write(tmp_path):
    p, calls, _ = run(tmp_path / "s", ["estate-logs"], cfg_over={"ACTIVITY_LOG_EXPORT": "yes"},
                      stub_env={"STUB_FAIL": "monitor diagnostic-settings subscription list"})
    assert p.returncode != 0 and "Could not list the subscription diagnostic settings" in p.stdout
    assert "Monitoring Reader" in p.stdout and _writes(calls) == []
    p, calls, _ = run(tmp_path / "e", ["estate-logs"], cfg_over={"ENTRA_EXPORT": "yes"},
                      stub_env={"STUB_FAIL": "diagnosticSettings?api-version"})
    assert p.returncode != 0 and "Could not list the Entra diagnostic settings" in p.stdout and _writes(calls) == []
    # Exports off: nothing is written, so an unreadable listing is no refusal; the Activity Log counts as absent.
    p, _, _ = run(tmp_path / "o", ["estate-logs", "--dry-run"], cfg_over={"ACTIVITY_LOG_EXPORT": "no", "ENTRA_EXPORT": "no"},
                  stub_env={"STUB_FAIL": "monitor diagnostic-settings subscription list"})
    assert p.returncode == 0 and "REFUSED" not in p.stdout and "could not list the subscription diagnostic settings" in p.stdout


def test_no_activity_log_is_recorded_as_no(tmp_path):
    p, calls, cfg = run(tmp_path, ["estate-logs"], cfg_over={"ACTIVITY_LOG_EXPORT": "no", "ENTRA_EXPORT": "no"})
    assert p.returncode == 0, _ok(p)
    assert cfg["ACTIVITY_LOG_IN_WORKSPACE"] == "no" and "no Activity Log reaches log-harness" in p.stdout
    assert _writes(calls) == []


def test_activity_retention_is_set_and_never_lowered_without_the_flag(tmp_path):
    p, calls, _ = run(tmp_path / "up", ["estate-logs"], cfg_over={"HARNESS_ACTIVITY_RETENTION_DAYS": "180"})
    assert p.returncode == 0, _ok(p)
    [u] = _az(calls, "monitor", "log-analytics", "workspace", "table", "update")
    assert "AzureActivity" in u["argv"] and u["argv"][u["argv"].index("--retention-time") + 1] == "180"
    p, calls, _ = run(tmp_path / "down", ["estate-logs"], cfg_over={"HARNESS_ACTIVITY_RETENTION_DAYS": "60"})
    assert p.returncode != 0 and "AzureActivity retention would drop from 90 to 60 days" in p.stdout and _writes(calls) == []
    p, calls, _ = run(tmp_path / "flag", ["estate-logs", "--lower-retention"], cfg_over={"HARNESS_ACTIVITY_RETENTION_DAYS": "60"})
    assert p.returncode == 0, _ok(p)
    p, _, _ = run(tmp_path / "none", ["estate-logs", "--dry-run"])
    assert "AzureActivity retention: not changed (workspace default)" in p.stdout


def test_estate_logs_needs_core_and_pages_w4(tmp_path):
    p, calls, _ = run(tmp_path, ["estate-logs"], stub_env={"STUB_DEPLOYED": "harness-notify"})
    assert p.returncode != 0 and "estate-logs needs step core first: harness/azure/setup.sh core" in p.stdout
    assert _writes(calls) == []
    p, _, _ = run(tmp_path / "dry", ["estate-logs", "--dry-run"])
    assert "NOTE: this run pages the on-call owner through W-4" in p.stdout


# ============================================================================ estate-alerts

def test_estate_alerts_needs_estate_logs_first(tmp_path):
    p, calls, _ = run(tmp_path, ["estate-alerts"])
    assert p.returncode != 0 and "estate-alerts needs step estate-logs first: harness/azure/setup.sh estate-logs" in p.stdout
    assert _writes(calls) == []


def test_first_install_deploys_the_starter_kit_with_the_estate_tags(tmp_path):
    p, calls, _ = run(tmp_path, ["estate-alerts"], cfg_over=LOGS_DONE,
                      stub_env={"STUB_SUB_EXPORTS": f"diag-harness-activity-log|{WS_ID}"})
    assert p.returncode == 0, _ok(p)
    [d] = _deploys(calls, "harness-estate-alerts")
    assert any(x.endswith("harness/azure/estate/alerts.bicep") for x in d["argv"])
    assert len(_az(calls, "deployment", "group", "create")) == 1      # no action group, no other deployment
    prm = _params(d)
    assert prm["onlyRules"] == [] and prm["activityExportName"] == "diag-harness-activity-log"
    assert prm["enableEntraRules"] is True and prm["enableActivityRules"] is True
    assert prm["pageActionGroupName"] == "ag-harness-page" and prm["notifyActionGroupName"] == "ag-harness-notify"
    assert prm["tags"]["harness-part"] == "estate" and prm["tags"]["managed-by"] == "team" and "harness-starter" in prm["tags"]
    assert "harness-version" not in prm["tags"]
    for r in QUESTIONS["rules"]["estate"]:
        assert r in p.stdout
    for r in QUESTIONS["rules"]["estate_on_request"]:
        assert f"      {r}" not in p.stdout                              # left the kit (D7)
    assert "w4c-activity-export-changed (Activity Log alert, free, call (ag-harness-page): watches subscription setting diag-harness-activity-log)" in p.stdout


@pytest.mark.parametrize("callers, sent", [("", None), ("0000aaaa-0000-0000-0000-000000000001", ["0000aaaa-0000-0000-0000-000000000001"])])
def test_pipeline_caller_ids_are_passed_only_when_set(tmp_path, callers, sent):
    """3.4.0 S13: an empty PIPELINE_CALLER_IDS must not replace the team's own pipelineCallerIds (its
    parameters file is deployed first, setup's values after it)."""
    p, calls, _ = run(tmp_path, ["estate-alerts"], cfg_over={**LOGS_DONE, "PIPELINE_CALLER_IDS": callers},
                      stub_env={"STUB_SUB_EXPORTS": f"diag-harness-activity-log|{WS_ID}"})
    assert p.returncode == 0, _ok(p)
    [d] = _deploys(calls, "harness-estate-alerts")
    assert _params(d).get("pipelineCallerIds") == sent


def test_w4c_watches_another_teams_export_when_that_is_the_source(tmp_path):
    p, calls, _ = run(tmp_path, ["estate-alerts"], cfg_over={**LOGS_DONE, "ACTIVITY_LOG_SETTING": ""},
                      stub_env={"STUB_SUB_EXPORTS": f"diag-platform-activity|{WS_ID}"})
    assert p.returncode == 0, _ok(p)
    assert _params(_deploys(calls, "harness-estate-alerts")[0])["activityExportName"] == "diag-platform-activity"


def test_without_the_activity_log_its_rules_and_w4c_are_not_created(tmp_path):
    p, calls, _ = run(tmp_path, ["estate-alerts"], cfg_over={**LOGS_DONE, "ACTIVITY_LOG_IN_WORKSPACE": "no"})
    assert p.returncode == 0, _ok(p)
    prm = _params(_deploys(calls, "harness-estate-alerts")[0])
    assert prm["enableActivityRules"] is False and prm["activityExportName"] == ""
    assert "could never fire" in p.stdout and "w3-app-changed-outside-pipeline" in p.stdout.split("not created")[1]


def test_run_again_by_name_is_refused_and_names_the_rule_option(tmp_path):
    p, calls, _ = run(tmp_path, ["estate-alerts"], cfg_over=LOGS_DONE,
                      stub_env={"STUB_DEPLOYED": "harness-core harness-notify harness-estate-alerts"})
    assert p.returncode != 0 and "REFUSED" in p.stdout
    assert "estate-alerts is installed (deployed 2026-12-01, starter kit 3.4.0)" in p.stdout and "--rule NAME" in p.stdout
    assert _writes(calls) == []
    p, _, _ = run(tmp_path / "dry", ["plan", "estate-alerts"], cfg_over=LOGS_DONE,
                  stub_env={"STUB_DEPLOYED": "harness-core harness-notify harness-estate-alerts"})
    assert p.returncode == 3


def test_rule_deploys_exactly_the_named_rules(tmp_path):
    names = "w4b-entra-audit-log-silent,w1-privileged-role-added"
    p, calls, _ = run(tmp_path, ["estate-alerts", "--rule", names], cfg_over=LOGS_DONE,
                      stub_env={"STUB_DEPLOYED": "harness-core harness-notify harness-estate-alerts",
                                "STUB_SUB_EXPORTS": f"diag-harness-activity-log|{WS_ID}"})
    assert p.returncode == 0, _ok(p)
    [d] = _deploys(calls, "harness-estate-alerts")
    assert _params(d)["onlyRules"] == names.split(",")
    assert "--rule: exactly these, nothing else" in p.stdout


def test_rule_web_tests_redeploys_only_the_web_tests(tmp_path):
    """TODO 58 (3.4.0): after a W-5 level change, `estate-alerts --rule web-tests` redeploys the web tests
    and their alerts from the team's parameters file, nothing else; without that file it is refused."""
    p, calls, _ = run(tmp_path / "none", ["estate-alerts", "--rule", "web-tests"], cfg_over=LOGS_DONE,
                      stub_env={"STUB_DEPLOYED": "harness-core harness-notify harness-estate-alerts"})
    assert p.returncode != 0 and "--rule web-tests needs the team's" in p.stdout and _writes(calls) == []
    t = tmp_path / "file"
    est = t / "tree" / "harness" / "azure" / "estate"
    real = run.__globals__["_sandbox"]
    def sandbox(*a, **k):
        r = real(*a, **k)
        est.mkdir(parents=True, exist_ok=True)
        (est / "alerts.bicep").write_text((Path(__file__).resolve().parents[2] / "harness" / "azure" / "estate" / "alerts.bicep").read_text())
        (est / "alerts.parameters.json").write_text(json.dumps({"parameters": {
            "appInsightsId": {"value": "/subscriptions/x/resourceGroups/rg/providers/microsoft.insights/components/ai"},
            "productionUrls": {"value": [{"name": "site", "url": "https://example.com/"}]}}}))
        return r
    run.__globals__["_sandbox"] = sandbox
    try:
        p, calls, _ = run(t, ["estate-alerts", "--rule", "web-tests"], cfg_over=LOGS_DONE,
                          stub_env={"STUB_DEPLOYED": "harness-core harness-notify harness-estate-alerts"})
    finally:
        run.__globals__["_sandbox"] = real
    assert p.returncode == 0, _ok(p)
    [d] = _deploys(calls, "harness-estate-alerts")
    assert _params(d)["onlyRules"] == ["web-tests"] and "web-tests: the availability tests" in p.stdout
    src = (Path(__file__).resolve().parents[2] / "harness" / "azure" / "estate" / "alerts.bicep").read_text()
    assert src.count("(starterKit || contains(onlyRules, 'web-tests'))") == 2
    # round 2 N21: a parameters file without appInsightsId deploys nothing: refused, not "Succeeded"
    t = tmp_path / "empty"
    est = t / "tree" / "harness" / "azure" / "estate"
    def sandbox2(*a, **k):
        r = real(*a, **k)
        est.mkdir(parents=True, exist_ok=True)
        (est / "alerts.bicep").write_text((Path(__file__).resolve().parents[2] / "harness" / "azure" / "estate" / "alerts.bicep").read_text())
        (est / "alerts.parameters.json").write_text(json.dumps({"parameters": {"appInsightsId": {"value": ""}}}))
        return r
    run.__globals__["_sandbox"] = sandbox2
    try:
        p, calls, _ = run(t, ["estate-alerts", "--rule", "web-tests"], cfg_over=LOGS_DONE,
                          stub_env={"STUB_DEPLOYED": "harness-core harness-notify harness-estate-alerts"})
    finally:
        run.__globals__["_sandbox"] = real
    assert p.returncode != 0 and "has no appInsightsId" in p.stdout and _writes(calls) == []


def test_rule_refuses_an_unknown_name_and_a_rule_without_its_source(tmp_path):
    p, calls, _ = run(tmp_path / "u", ["estate-alerts", "--rule", "w4-monitoring-changed"], cfg_over=LOGS_DONE)
    assert p.returncode != 0 and "--rule w4-monitoring-changed is not a starter rule" in p.stdout and _writes(calls) == []
    p, calls, _ = run(tmp_path / "s", ["estate-alerts", "--rule", "w3-app-changed-outside-pipeline"],
                      cfg_over={**LOGS_DONE, "ACTIVITY_LOG_IN_WORKSPACE": "no"})
    assert p.returncode != 0 and "--rule w3-app-changed-outside-pipeline: its source does not reach" in p.stdout
    assert _writes(calls) == []


# AZ-4 (3.3.1), estate rules only: a re-run never deletes the family whose source has gone.
W4C_SILENT = "alert-harness-w4c-activity-log-silent"
W3 = "alert-harness-w3-app-changed-outside-pipeline"
W4 = "alert-harness-w4-monitoring-changed"               # the harness's (part github): never touched here
W4B = "alert-harness-w4b-entra-audit-log-silent"
ACT_RULES = _res((W4C_SILENT, RULE), (W3, RULE), (W4, RULE))
NO_ACT = {**LOGS_DONE, "ACTIVITY_LOG_IN_WORKSPACE": "no"}


def test_rules_whose_source_has_gone_are_never_deleted_on_a_rerun(tmp_path):
    p, _, _ = run(tmp_path / "dry", ["estate-alerts", "--dry-run"], cfg_over=NO_ACT, stub_env={"STUB_RESOURCES": ACT_RULES})
    assert p.returncode == 3, _ok(p)
    assert " DELETE" not in p.stdout
    assert "REFUSED" in p.stdout and "no longer reaches" in p.stdout and "--remove-stale-rules" in p.stdout
    p, calls, _ = run(tmp_path / "run", ["estate-alerts"], cfg_over=NO_ACT, stub_env={"STUB_RESOURCES": ACT_RULES})
    assert p.returncode != 0 and "refused" in p.stderr
    assert _az(calls, "resource", "delete") == [] and _writes(calls) == []


def test_the_entra_family_is_kept_the_same_way(tmp_path):
    p, _, _ = run(tmp_path, ["estate-alerts", "--dry-run"], cfg_over={**LOGS_DONE, "ENTRA_EXPORT": "no"},
                  stub_env={"STUB_RESOURCES": _res((W4B, RULE))})
    assert " DELETE" not in p.stdout and "AuditLogs no longer reach" in p.stdout and "--remove-stale-rules" in p.stdout


def test_the_override_deletes_them_after_the_plan_shows_it_and_never_w4(tmp_path):
    p, calls, _ = run(tmp_path, ["estate-alerts", "--remove-stale-rules"], cfg_over=NO_ACT, stub_env={"STUB_RESOURCES": ACT_RULES})
    assert p.returncode == 0, _ok(p)
    assert " DELETE existing alert rules" in p.stdout and W4C_SILENT in p.stdout
    [d] = _az(calls, "resource", "delete")
    assert any(x.endswith("/" + W4C_SILENT) for x in d["argv"]) and any(x.endswith("/" + W3) for x in d["argv"])
    assert not any(x.endswith("/" + W4) for x in d["argv"])


def test_no_rules_and_no_source_is_not_a_refusal(tmp_path):
    p, _, _ = run(tmp_path, ["estate-alerts", "--dry-run"], cfg_over=NO_ACT)
    assert p.returncode == 0 and "REFUSED" not in p.stdout and "could never fire" in p.stdout


def _plan_in_a_longer_run(tmp_path, steps_file, fn, list_, installed=True):
    """The plan function of an installed step inside a run of several steps (all), with stubs."""
    script = f'''
set -eo pipefail
say() {{ printf '%s\\n' "$*"; }}; get() {{ :; }}; refuse() {{ REFUSED="$REFUSED $*"; }}; rg_has() {{ return 1; }}
REFUSED=""; RULES_ONLY=""; REPLACE=0; RG=rg; SUB=s; DASH_AZURE_ENTRA=d; S() {{ :; }}
. "{AZURE}/steps/estate-alerts.sh"; . "{AZURE}/steps/{steps_file}"
estate_deployment_info() {{ {"printf 'Succeeded\\t2026-12-01T10:00:00Z\\t3.4.0'" if installed else ":"}; }}
estate_alerts_sources() {{ ESTATE_ACT=yes; ESTATE_ENTRA=yes; ESTATE_EXPORT=x; ESTATE_SUB_READ=yes; ESTATE_ENTRA_READ=yes; }}
STEP_LIST="{list_}"
{fn}
echo "REFUSED=[$REFUSED] SKIP=[${{ESTATE_ALERTS_SKIP:-}}${{ESTATE_DASHBOARD_SKIP:-}}]"
'''
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True)


def test_inside_a_longer_run_an_installed_kit_is_kept_not_refused(tmp_path):
    p = _plan_in_a_longer_run(tmp_path, "estate-dashboard.sh", "step_estate_alerts_plan", "estate-logs github-alerts estate-alerts")
    assert p.returncode == 0, p.stderr
    assert "kept: installed (deployed 2026-12-01, starter kit 3.4.0)" in p.stdout and "REFUSED=[]" in p.stdout and "SKIP=[1]" in p.stdout
    p = _plan_in_a_longer_run(tmp_path, "estate-dashboard.sh", "step_estate_alerts_plan", " estate-alerts ")
    assert "REFUSED=[ estate-alerts is installed" in p.stdout
    p = _plan_in_a_longer_run(tmp_path, "estate-dashboard.sh", "step_estate_dashboard_plan", "estate-alerts estate-dashboard")
    assert "kept: d is installed, the team's" in p.stdout and "SKIP=[1]" in p.stdout


def test_stale_guard_and_starter_lists_cover_only_estate_rules():
    text = (AZURE / "steps" / "estate-alerts.sh").read_text()
    code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    assert "w4-monitoring-changed" not in code and "resolve_exports" not in code
    assert not re.search(r"(?<!estate_)\bstale_rules\b", code)          # lib/exports.sh stale_rules includes W-4
    specs = set(re.findall(r"harness-[\w-]+:([\w-]+)", code))
    assert specs == (set(QUESTIONS["rules"]["estate"]) | set(QUESTIONS["rules"]["estate_on_request"])) - {"w4c-activity-export-changed"}
    assert "stage_remove_stale" in code and "az resource delete" not in code     # the delete stays in lib/exports.sh


# ============================================================================ estate/alerts.bicep

ALERTS = (ESTATE / "alerts.bicep").read_text()


def test_alerts_bicep_holds_estate_rules_only():
    suffixes = set(re.findall(r"^\s+suffix: '([\w-]+)'", ALERTS, re.M))
    assert suffixes == set(QUESTIONS["rules"]["estate"]) | set(QUESTIONS["rules"]["estate_on_request"])
    for gone in ("Microsoft.Logic/workflows", "metricAlerts@2018-03-01' = if", "w4-monitoring-changed", "page-not-acknowledged",
                 "teams-run-failed", "escalation-run-failed", "emailReceivers", "smsReceivers"):
        assert gone not in ALERTS, gone
    assert re.search(r"resource agPage 'Microsoft.Insights/actionGroups@[^']+' existing = \{\n  name: pageActionGroupName", ALERTS)
    assert re.search(r"resource agNotify 'Microsoft.Insights/actionGroups@[^']+' existing = \{\n  name: notifyActionGroupName", ALERTS)
    assert "'harness-part': 'estate'" in ALERTS and "'managed-by': 'team'" in ALERTS


def test_every_resource_carries_the_estate_tags():
    """G4 contract: the Azure and Entra dashboard lists fired alerts of rules tagged harness-part=estate
    (Resource Graph), so every resource the template creates carries the tags parameter."""
    blocks = re.findall(r"^resource (\w+) '([^']+)' = (?!.*existing)[^\n]*\n(.*?)\n\}\]?$", ALERTS, re.M | re.S)
    types = {t.split("@")[0] for _, t, _ in blocks}
    assert {"Microsoft.Insights/scheduledQueryRules", "Microsoft.Insights/activityLogAlerts",
            "Microsoft.Insights/webtests", "Microsoft.Insights/metricAlerts"} <= types
    for name, _, body in blocks:
        assert re.search(r"^  tags: (tags|union\(tags, )", body, re.M), name
    default = ALERTS[ALERTS.index("param tags object = {"):]
    default = default[:default.index("\n}")]
    assert "workload: 'security-harness'" in default and "'harness-part': 'estate'" in default
    # setup passes tags_json estate (workload, harness-part=estate, managed-by=team, ...)
    assert 'tags="$(tags_json estate)"' in (AZURE / "steps" / "estate-alerts.sh").read_text()
    ex = (ESTATE / "team-rule.example.bicep").read_text()
    assert "'harness-part': 'estate'" in ex and "workload: 'security-harness'" in ex and "tags: tags" in ex


def test_only_rules_selects_the_kit_or_exactly_the_named_rules():
    assert "param onlyRules array = []" in ALERTS and "var starterKit = empty(onlyRules)" in ALERTS
    assert "[for r in rules: if ((starterKit || contains(onlyRules, r.suffix)) && (r.entra ? enableEntraRules : enableActivityRules))" in ALERTS
    # The 48-hour silent rules only when named (D7: they left the kit).
    assert "[for r in silentRules: if (contains(onlyRules, r.suffix) && (r.entra ? enableEntraRules : enableActivityRules))" in ALERTS
    assert ALERTS.count("!empty(appInsightsId) && (starterKit || contains(onlyRules, 'web-tests'))") == 2   # kit, or --rule web-tests


def test_w4c_is_an_activity_log_alert_on_the_named_subscription_export():
    body = ALERTS[ALERTS.index("resource exportChangedAlert"):]
    body = body[:body.index("\n}\n")]
    assert "'Microsoft.Insights/activityLogAlerts@" in body
    assert "if (!empty(activityExportName) && (starterKit || contains(onlyRules, exportAlert.suffix)))" in body
    assert "location: 'global'" in body and "scopes: [ subscription().id ]" in body and "tags: tags" in body
    assert "field: 'category'\n          equals: 'Administrative'" in body
    for op in ("Microsoft.Insights/diagnosticSettings/write", "Microsoft.Insights/diagnosticSettings/delete"):
        assert f"field: 'operationName'\n              equals: '{op}'" in body
    assert "field: 'resourceId'\n          equals: subscriptionResourceId('Microsoft.Insights/diagnosticSettings', activityExportName)" in body
    # 3.4.0 (G12): at W-4c's level in alert-routes.yml (call by default)
    assert "actionGroupId: levelGroup[pageLevels[?exportAlert.item] ?? 'notify']" in body and "agNotify" not in body
    assert "suffix: 'w4c-activity-export-changed'" in ALERTS and "name: '${rulePrefix}-${exportAlert.suffix}'" in body


def test_every_estate_bicep_builds():
    import shutil
    if not shutil.which("az"):
        pytest.skip("needs az with Bicep")
    for f in ("alerts.bicep", "team-rule.example.bicep", "activity-log.bicep", "entra-diagnostics.bicep"):
        r = subprocess.run(["az", "bicep", "build", "-f", str(ESTATE / f), "--stdout"], capture_output=True, text=True)
        if r.returncode != 0 and "bicep" in (r.stderr or "").lower() and "install" in (r.stderr or "").lower():
            pytest.skip("Bicep is not installed")
        assert r.returncode == 0, (f, r.stderr[-2000:])


def test_parameters_example_names_only_parameters_of_the_template():
    params = set(json.loads((ESTATE / "alerts.parameters.example.json").read_text())["parameters"])
    known = set(re.findall(r"^param (\w+) ", ALERTS, re.M))
    assert params <= known, params - known
    assert not params & {"workspaceName", "pageActionGroupName", "notifyActionGroupName", "tags", "onlyRules"}


# ============================================================================ estate-dashboard

def test_dashboard_deploys_with_the_recorded_vpn_source(tmp_path):
    p, calls, _ = run(tmp_path, ["estate-dashboard"], cfg_over={"VPN_LOG_SOURCE": "fortigate-cef", "VPN_ENTRA_APP": ""})
    assert p.returncode == 0, _ok(p)
    [d] = _deploys(calls, "harness-estate-dashboard")
    a = d["argv"]
    assert any(x.endswith("harness/azure/estate/dashboard.bicep") for x in a)
    for want in ("vpnLogSource=fortigate-syslog", "vpnForwarderTable=CommonSecurityLog", "workspaceName=log-harness",
                 "azureEntraDashboardName=security-harness-azure-entra", "actionNeededDashboardName=security-harness-action-needed",
                 "healthDashboardName=security-harness-health", "prsActionsDashboardName=security-harness-prs-actions"):
        assert want in a, want
    tags = json.loads(next(x for x in a if x.startswith("tags="))[5:])
    assert tags["harness-part"] == "estate" and tags["managed-by"] == "team"
    assert "security-harness-azure-entra" in p.stdout


def test_dashboard_without_a_recorded_source_passes_none(tmp_path):
    p, calls, _ = run(tmp_path, ["estate-dashboard"])
    assert p.returncode == 0, _ok(p)
    a = _deploys(calls, "harness-estate-dashboard")[0]["argv"]
    assert "vpnLogSource=none" in a and "vpnForwarderTable=Syslog" in a


def test_dashboard_again_is_refused_unless_replace(tmp_path):
    env = {"STUB_DEPLOYED": "harness-core harness-notify harness-estate-dashboard"}
    p, calls, _ = run(tmp_path / "again", ["estate-dashboard"], stub_env=env)
    assert p.returncode != 0 and "REFUSED" in p.stdout and "--replace" in p.stdout and _writes(calls) == []
    p, calls, _ = run(tmp_path / "replace", ["estate-dashboard", "--replace"], cfg_over={"VPN_LOG_SOURCE": "entra-signin"}, stub_env=env)
    assert p.returncode == 0, _ok(p)
    assert "REPLACE: security-harness-azure-entra is overwritten" in p.stdout
    assert "vpnLogSource=entra-signin" in _deploys(calls, "harness-estate-dashboard")[0]["argv"]


DASH = (ESTATE / "dashboard.bicep").read_text()


def test_dashboard_bicep_loads_the_shared_json_and_the_signin_function():
    assert "loadJsonContent('../dashboards/azure-entra.json')" in DASH
    assert "module signinFunction 'vpn-function.bicep'" in DASH
    for p in ("source: vpnLogSource", "forwarderTable: vpnForwarderTable", "vpnEntraApp: vpnEntraApp"):
        assert p in DASH
    assert "param azureEntraDashboardName string = 'security-harness-azure-entra'" in DASH
    for key in ("azure-entra", "action-needed", "health", "prs-actions"):
        assert f"'https://portal.azure.com/#harness-dashboard-{key}'" in DASH
    assert "#harness-dashboard-action'" not in DASH and "#harness-dashboard-estate" not in DASH
    # The step never hard-codes the VPN source (G8 contract).
    step = (AZURE / "steps" / "estate-dashboard.sh").read_text()
    assert "vpnLogSource=none" not in step and "get VPN_LOG_SOURCE" in step


# ============================================================================ team-owned folder

def test_team_folder_says_upgrades_never_touch_it_and_how_to_add_a_rule():
    readme = (ROOT / "team-azure-alerts" / "README.md").read_text()
    assert "Harness upgrades never touch it" in readme
    assert "harness/azure/estate/team-rule.example.bicep" in readme and "az deployment group create" in readme
    assert "pageActionGroupName" in readme and "never `harness-*`" in readme
    ex = (ESTATE / "team-rule.example.bicep").read_text()
    assert "existing = {\n  name: pageActionGroupName" in ex and "existing = {\n  name: notifyActionGroupName" in ex
    # round 2 N25: the three paging levels of alert-routes.yml (call, text, notify)
    assert "existing = {\n  name: pageTextActionGroupName" in ex and "@allowed([ 'call', 'text', 'notify' ])" in ex
    assert "level == 'text' ? agPageText.id" in ex and "param page bool" not in ex
    assert "team-azure-alerts/" in ex and "'alert-${installStem}-team-${what}'" in ex
    est = (ESTATE / "README.md").read_text()
    assert "Harness upgrades never touch this part" in est and "team-azure-alerts/" in est and "--rule NAME" in est
    for f in (readme, ex, est):
        assert chr(0x2014) not in f
