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


def test_adopt_never_takes_another_teams_export(tmp_path):
    p, calls, _ = _run(tmp_path, ["--adopt"], SELECTED, ("branch:main",), cfg_over={"ENTRA_EXPORT": "yes", "ACTIVITY_LOG_EXPORT": "yes"},
                       stub_env={"STUB_ENTRA_EXPORTS": f"{CENTRAL}|{WS_ID}", "STUB_SUB_EXPORTS": f"diag-platform-activity|{WS_ID}"})
    cfg = _cfg(tmp_path)
    assert CENTRAL not in cfg.get("ENTRA_SETTING", "") and "diag-platform-activity" not in cfg.get("ACTIVITY_LOG_SETTING", "")
    assert _puts(calls) == [] and _deletes(calls) == []


RID = f"/subscriptions/{SUB}/resourceGroups/rg-harness/providers/"


def _res(*items):
    """STUB_RESOURCES: name|type|id|harness-install tag, one per line."""
    return "\n".join(f"{n}|{t}|{RID}{t}/{n}|{tag}" for n, t, tag in items)


def _resource_deletes(calls):
    return " ".join(" ".join(c["argv"]) for c in _az(calls, "resource", "delete"))


def _any_delete(calls):
    return [c for c in calls if any(x == "delete" for x in c["argv"])]


def install_vars(repo):
    """The five variables as this install wrote them (the stub's identity, tenant, subscription, DCR)."""
    from test_fix330_F_setup import TENANT
    v = {"HARNESS_AZURE_CLIENT_ID": "aaaaaaaa-0000-0000-0000-000000000001", "HARNESS_AZURE_TENANT_ID": TENANT, "HARNESS_AZURE_SUBSCRIPTION_ID": SUB,
         "AZURE_MONITOR_DCR_ENDPOINT": "value-dcrEndpoint",
         "AZURE_MONITOR_DCR_ID": "/subscriptions/x/resourceGroups/rg-harness/providers/Microsoft.Insights/x", "HARNESS_AZURE_SCHEMA": "3"}
    return {f"{repo} {k}": x for k, x in v.items()}


def _group_or_create(calls):
    return [c for c in calls if c["tool"] == "az" and (c["argv"][:1] == ["group"] or "create" in c["argv"] or "delete" in c["argv"])]


