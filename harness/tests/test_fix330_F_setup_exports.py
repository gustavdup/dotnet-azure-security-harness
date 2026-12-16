"""3.3.0 review, bucket F (part 2): setup.sh never takes, narrows or deletes another team's
diagnostic setting (I12). Same sandbox as test_fix330_F_setup.py: stub az and gh, the real setup.sh."""
from __future__ import annotations

import json

from test_fix330_F_setup import SELECTED, SUB, _run

WS_ID = f"/subscriptions/{SUB}/resourceGroups/rg-harness/providers/Microsoft.OperationalInsights/workspaces/log-harness"
CENTRAL = "diag-entra-central"
CENTRAL_LOGS = {"properties": {"workspaceId": WS_ID, "logs": [
    {"category": c, "enabled": True} for c in ("AuditLogs", "SignInLogs", "NonInteractiveUserSignInLogs",
                                               "ServicePrincipalSignInLogs", "RiskyUsers")]}}


def _az(calls, *prefix):
    return [c for c in calls if c["tool"] == "az" and c["argv"][:len(prefix)] == list(prefix)]


def _puts(calls):
    return [c for c in _az(calls, "rest") if "put" in c["argv"] and any("diagnosticSettings/" in x for x in c["argv"])]


def _deletes(calls):
    return ([c for c in _az(calls, "rest") if "delete" in c["argv"]]
            + _az(calls, "monitor", "diagnostic-settings", "subscription", "delete"))


def _cfg(tmp_path):
    return dict(line.split("=", 1) for line in (tmp_path / "setup.env").read_text().splitlines() if "=" in line)


def test_another_teams_entra_export_is_used_as_the_source_and_never_changed(tmp_path):
    p, calls, _ = _run(tmp_path, [], SELECTED, ("branch:main",), cfg_over={"ENTRA_EXPORT": "yes"},
                       stub_env={"STUB_ENTRA_EXPORTS": f"{CENTRAL}|{WS_ID}", "STUB_ENTRA_SETTING": json.dumps(CENTRAL_LOGS)})
    assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-3000:]
    assert _puts(calls) == [] and _deletes(calls) == []
    assert f"not created: setting {CENTRAL} (not this install's)" in p.stdout
    assert "Entra (W-1, W-2, N-4, N-8): yes" in p.stdout                 # its AuditLogs still feed the rules
    assert CENTRAL not in _cfg(tmp_path).get("ENTRA_SETTING", "")


def test_another_teams_activity_log_export_is_used_as_the_source_and_never_redeployed(tmp_path):
    p, calls, _ = _run(tmp_path, [], SELECTED, ("branch:main",), cfg_over={"ACTIVITY_LOG_EXPORT": "yes"},
                       stub_env={"STUB_SUB_EXPORTS": f"diag-platform-activity|{WS_ID}"})
    assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-3000:]
    assert _az(calls, "deployment", "sub", "create") == []
    assert "not created: setting diag-platform-activity (not this install's)" in p.stdout
    assert "diag-platform-activity" not in _cfg(tmp_path).get("ACTIVITY_LOG_SETTING", "")


def test_adopt_never_takes_another_teams_export(tmp_path):
    p, calls, _ = _run(tmp_path, ["--adopt"], SELECTED, ("branch:main",), cfg_over={"ENTRA_EXPORT": "yes", "ACTIVITY_LOG_EXPORT": "yes"},
                       stub_env={"STUB_ENTRA_EXPORTS": f"{CENTRAL}|{WS_ID}", "STUB_SUB_EXPORTS": f"diag-platform-activity|{WS_ID}"})
    cfg = _cfg(tmp_path)
    assert CENTRAL not in cfg.get("ENTRA_SETTING", "") and "diag-platform-activity" not in cfg.get("ACTIVITY_LOG_SETTING", "")
    assert _puts(calls) == [] and _deletes(calls) == []


def test_this_installs_existing_entra_export_keeps_the_categories_that_are_on(tmp_path):
    own = "harness-entra"                                                # the fixed name from before 3.1.3
    cur = json.loads(json.dumps(CENTRAL_LOGS))
    p, calls, _ = _run(tmp_path, [], SELECTED, ("branch:main",), cfg_over={"ENTRA_EXPORT": "yes"},
                       stub_env={"STUB_ENTRA_EXPORTS": f"{own}|{WS_ID}", "STUB_ENTRA_SETTING": json.dumps(cur)})
    assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-3000:]
    [put] = _puts(calls)
    assert any(x.endswith(f"/diagnosticSettings/{own}?api-version=2017-04-01") for x in put["argv"])
    on = {l["category"] for l in json.loads(put["body"])["properties"]["logs"] if l["enabled"]}
    assert on == {"AuditLogs", "SignInLogs", "NonInteractiveUserSignInLogs", "ServicePrincipalSignInLogs", "RiskyUsers"}
    assert _cfg(tmp_path).get("ENTRA_SETTING_CREATED", "''") == "''"     # it existed: not created by this run


def test_a_new_export_is_recorded_as_created(tmp_path):
    p, calls, _ = _run(tmp_path, [], SELECTED, ("branch:main",), cfg_over={"ENTRA_EXPORT": "yes", "ACTIVITY_LOG_EXPORT": "yes"})
    assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-3000:]
    [put] = _puts(calls)
    assert {l["category"] for l in json.loads(put["body"])["properties"]["logs"] if l["enabled"]} == {"AuditLogs"}
    cfg = _cfg(tmp_path)
    assert cfg["ENTRA_SETTING_CREATED"] == "'yes'" and cfg["ACTIVITY_LOG_SETTING_CREATED"] == "'yes'"


def test_teardown_deletes_only_exports_this_install_created(tmp_path):
    over = {"ENTRA_EXPORT": "yes", "ACTIVITY_LOG_EXPORT": "yes", "ENTRA_SETTING": CENTRAL, "ACTIVITY_LOG_SETTING": "diag-platform-activity"}
    stub = {"STUB_ENTRA_EXPORTS": f"{CENTRAL}|{WS_ID}", "STUB_SUB_EXPORTS": f"diag-platform-activity|{WS_ID}"}
    p, calls, _ = _run(tmp_path / "foreign", ["--teardown", "--confirm-group", "rg-harness"], SELECTED, cfg_over=over, stub_env=stub)
    assert _deletes(calls) == [], p.stdout[-2000:]
    assert f"{CENTRAL}: kept, this install did not create it" in p.stdout
    assert "diag-platform-activity: kept, this install did not create it" in p.stdout
    over.update(ENTRA_SETTING_CREATED="yes", ACTIVITY_LOG_SETTING_CREATED="yes")
    p, calls, _ = _run(tmp_path / "own", ["--teardown", "--confirm-group", "rg-harness"], SELECTED, cfg_over=over, stub_env=stub)
    assert len(_deletes(calls)) == 2, p.stdout[-2000:]


# --------------------------------------------------------------------------- M25: teardown removes only the harness

RID = f"/subscriptions/{SUB}/resourceGroups/rg-harness/providers/"


def _res(*items):
    """STUB_RESOURCES: name|type|id|harness-install tag, one per line."""
    return "\n".join(f"{n}|{t}|{RID}{t}/{n}|{tag}" for n, t, tag in items)


def _resource_deletes(calls):
    return " ".join(" ".join(c["argv"]) for c in _az(calls, "resource", "delete"))


def test_teardown_selects_exact_legacy_names_never_a_prefix(tmp_path):
    res = _res(("harness-w1-priv-role-added", "Microsoft.Insights/scheduledQueryRules", ""),
               ("harness-gate-result-missing", "Microsoft.Insights/scheduledQueryRules", ""),
               ("harness-api-latency", "Microsoft.Insights/metricAlerts", ""),             # a team's own alerts
               ("harness-team-errors", "Microsoft.Insights/scheduledQueryRules", ""),
               ("ag-harness-oncall-team", "Microsoft.Insights/actionGroups", ""),
               ("la-harness-reports", "Microsoft.Logic/workflows", ""),
               ("ag-harness-page", "Microsoft.Insights/actionGroups", ""),
               ("alert-harness-w4-monitoring-changed", "Microsoft.Insights/scheduledQueryRules", "harness"))
    p, calls, _ = _run(tmp_path, ["--teardown", "--confirm-group", "rg-harness"], SELECTED, stub_env={"STUB_RESOURCES": res})
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
    d = _resource_deletes(calls)
    for gone in ("harness-w1-priv-role-added", "harness-gate-result-missing", "/ag-harness-page", "alert-harness-w4-monitoring-changed"):
        assert gone in d, gone
    for kept in ("harness-api-latency", "harness-team-errors", "ag-harness-oncall-team", "la-harness-reports"):
        assert kept not in d, kept


def test_a_group_setup_created_is_kept_when_it_holds_anything_else(tmp_path):
    res = _res(("log-harness", "Microsoft.OperationalInsights/workspaces", "harness"),
               ("stteamdata", "Microsoft.Storage/storageAccounts", ""))
    p, calls, _ = _run(tmp_path / "mixed", ["--teardown", "--confirm-group", "rg-harness"], SELECTED,
                       stub_env={"STUB_RESOURCES": res, "STUB_RG_TAG": "harness-setup|"})
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
    assert _az(calls, "group", "delete") == [] and "stteamdata" in p.stdout
    assert "stteamdata" not in _resource_deletes(calls)
    only_ours = _res(("log-harness", "Microsoft.OperationalInsights/workspaces", "harness"))
    p, calls, _ = _run(tmp_path / "ours", ["--teardown", "--confirm-group", "rg-harness"], SELECTED,
                       stub_env={"STUB_RESOURCES": only_ours, "STUB_RG_TAG": "harness-setup|"})
    assert len(_az(calls, "group", "delete")) == 1


def _any_delete(calls):
    return [c for c in calls if any(x == "delete" for x in c["argv"])]


def test_unattended_teardown_needs_the_group_name(tmp_path):
    p, calls, _ = _run(tmp_path / "none", ["--teardown"], SELECTED)
    assert p.returncode != 0 and "--confirm-group rg-harness" in p.stderr and _any_delete(calls) == []
    p, calls, _ = _run(tmp_path / "wrong", ["--teardown", "--confirm-group", "not-this-group"], SELECTED)
    assert p.returncode != 0 and _any_delete(calls) == []


def install_vars(repo):
    """The five variables as this install wrote them (the stub's identity, tenant, subscription, DCR)."""
    from test_fix330_F_setup import TENANT
    v = {"AZURE_CLIENT_ID": "aaaaaaaa-0000-0000-0000-000000000001", "AZURE_TENANT_ID": TENANT, "AZURE_SUBSCRIPTION_ID": SUB,
         "AZURE_MONITOR_DCR_ENDPOINT": "value-dcrEndpoint",
         "AZURE_MONITOR_DCR_ID": "/subscriptions/x/resourceGroups/rg-harness/providers/Microsoft.Insights/x", "HARNESS_AZURE_SCHEMA": "3"}
    return {f"{repo} {k}": x for k, x in v.items()}


def test_teardown_removes_the_variables_on_every_connected_repo(tmp_path):
    # 3.3.0 final (R3-6): only variables that hold this install's values, as setup wrote them.
    fics = "repo:o/app:environment:harness-main,repo:org2@123/svc@456:environment:harness-main"
    p, calls, _ = _run(tmp_path, ["--teardown", "--confirm-group", "rg-harness"], SELECTED, stub_env={"STUB_FICS": fics},
                       repo_vars={**install_vars("o/app"), **install_vars("org2/svc")})
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
    deleted = {(c["argv"][2], c["argv"][4]) for c in calls if c["tool"] == "gh" and c["argv"][:2] == ["variable", "delete"]}
    for repo in ("o/app", "org2/svc"):
        assert ("AZURE_CLIENT_ID", repo) in deleted and ("HARNESS_AZURE_SCHEMA", repo) in deleted


# --------------------------------------------------------------------------- M26: no silent subscription or group

def _group_or_create(calls):
    return [c for c in calls if c["tool"] == "az" and (c["argv"][:1] == ["group"] or "create" in c["argv"] or "delete" in c["argv"])]


def test_unattended_run_without_a_subscription_stops_before_any_group_call(tmp_path):
    for args in ([], ["--teardown", "--confirm-group", "rg-harness"], ["--adopt"]):
        p, calls, _ = _run(tmp_path / ("x" + "-".join(args)), args, SELECTED, ("branch:main",), cfg_over={"SUBSCRIPTION_ID": None})
        assert p.returncode != 0 and "SUBSCRIPTION_ID is missing" in p.stderr, (args, p.stderr[-500:])
        assert _group_or_create(calls) == [], args


def test_unattended_run_without_a_resource_group_stops(tmp_path):
    p, calls, _ = _run(tmp_path, [], SELECTED, ("branch:main",), cfg_over={"RESOURCE_GROUP": None})
    assert p.returncode != 0 and "RESOURCE_GROUP is missing" in p.stderr
    assert _group_or_create(calls) == []


def test_a_tenant_in_the_file_that_is_not_the_subscriptions_stops(tmp_path):
    p, calls, _ = _run(tmp_path, [], SELECTED, ("branch:main",), cfg_over={"TENANT_ID": "99999999-0000-0000-0000-000000000000"})
    assert p.returncode != 0 and "signed in to another tenant" in p.stderr
    assert _group_or_create(calls) == []
