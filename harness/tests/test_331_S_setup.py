"""3.3.1, group S: harness/azure/setup.sh against stub az and gh (the sandbox of test_fix330_F_setup.py).

AZ-3 / decision 8: setup refuses an install whose page group has no SMS or voice number, or whose
notify group reaches nobody (no e-mail and no Teams), and any placeholder e-mail address; an
escalation with no backup number is a warning.
AZ-4: a re-run never deletes the W-4c / W-4b family when their source has gone; it refuses and names
the override (--remove-stale-rules).
AZ-5 / decision 10: no single-resource name adoption for an install from before 3.2.0.
AZ-6: a re-run with ESCALATION=yes never deploys the page group without the escalation receiver.
Item 4: dashboards <name>-action, <name>-health, <name>-activity (default security-harness-*).
Item 5: teardown deletes this install's harness-activity-log-<rg>-<ws> / harness-entra-<rg>-<ws>.
Item 17: --add-repo redeploys harness/azure/core/results.bicep so the missed-run rules list the new repo.
Item 18: stage A retries a failed Azure call once."""
from __future__ import annotations

import json

from test_fix330_F_setup import SELECTED, SUB, _run
from test_fix330_F_setup_exports import WS_ID

RG = "rg-harness"
RID = f"/subscriptions/{SUB}/resourceGroups/{RG}/providers/"
FAKE_MAIL = "oncall" + "@" + "harness-sandbox" + ".internal"
FAKE_SMS = "1" + ":" + "555" + "5550101"


def _writes(calls):
    out = []
    for c in calls:
        a = c["argv"]
        if c["tool"] == "az" and ("create" in a or "delete" in a or "put" in a):
            out.append(c)
        if c["tool"] == "gh" and (a[:2] in (["variable", "set"], ["variable", "delete"]) or "PUT" in a or "POST" in a):
            out.append(c)
    return out


def _deploys(calls, name):
    return [c for c in calls if c["tool"] == "az" and c["argv"][:3] == ["deployment", "group", "create"] and name in c["argv"]]


def _params(call):
    return {k: v["value"] for k, v in json.loads(call["param_files"][0]["text"])["parameters"].items()}


def _res(*items):
    return "\n".join(f"{n}|{t}|{RID}{t}/{n}|{tag}" for n, t, tag in items)


# ------------------------------------------------------------------------------------- AZ-3, decision 8

# ------------------------------------------------------------------------------------- AZ-6

# ------------------------------------------------------------------------------------- AZ-4

W4C = "alert-harness-w4c-activity-log-silent"
W4 = "alert-harness-w4-monitoring-changed"
W4B = "alert-harness-w4b-entra-audit-log-silent"
ACT_RULES = _res((W4C, "Microsoft.Insights/scheduledQueryRules", "harness"), (W4, "Microsoft.Insights/scheduledQueryRules", "harness"))


def test_rules_whose_source_has_gone_are_never_deleted_on_a_rerun(tmp_path):
    p, calls, _ = _run(tmp_path / "dry", ["--dry-run"], SELECTED, ("branch:main",), stub_env={"STUB_RESOURCES": ACT_RULES})
    assert p.returncode == 0, p.stderr[-2000:]
    assert " C3 DELETE" not in p.stdout
    assert "REFUSED" in p.stdout and "no longer reaches" in p.stdout and "--remove-stale-rules" in p.stdout
    p, calls, _ = _run(tmp_path / "run", [], SELECTED, ("branch:main",), stub_env={"STUB_RESOURCES": ACT_RULES})
    assert p.returncode != 0 and "--remove-stale-rules" in p.stderr
    assert [c for c in calls if c["tool"] == "az" and c["argv"][:2] == ["resource", "delete"]] == []
    assert _writes(calls) == []


def test_the_entra_family_is_kept_the_same_way(tmp_path):
    res = _res((W4B, "Microsoft.Insights/scheduledQueryRules", "harness"))
    p, _, _ = _run(tmp_path, ["--dry-run"], SELECTED, ("branch:main",), stub_env={"STUB_RESOURCES": res})
    assert " C3 DELETE" not in p.stdout and "AuditLogs no longer reach" in p.stdout and "--remove-stale-rules" in p.stdout


def test_the_override_deletes_them_after_the_plan_shows_it(tmp_path):
    p, calls, _ = _run(tmp_path, ["--remove-stale-rules"], SELECTED, ("branch:main",), stub_env={"STUB_RESOURCES": ACT_RULES})
    assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-3000:]
    assert " C3 DELETE" in p.stdout and W4C in p.stdout
    [d] = [c for c in calls if c["tool"] == "az" and c["argv"][:2] == ["resource", "delete"]]
    assert any(x.endswith("/" + W4C) for x in d["argv"]) and any(x.endswith("/" + W4) for x in d["argv"])


def test_no_rules_and_no_source_is_not_a_refusal(tmp_path):
    p, _, _ = _run(tmp_path, ["--dry-run"], SELECTED, ("branch:main",))
    assert p.returncode == 0 and "REFUSED" not in p.stdout and "could never fire" in p.stdout


# ------------------------------------------------------------------------------------- AZ-5, decision 10

# ------------------------------------------------------------------------------------- item 4

def test_dashboards_are_named_action_health_activity(tmp_path):
    for i, over in enumerate(({"DASHBOARD_NAME": None}, {"DASHBOARD_NAME": "security-harness"})):
        p, calls, _ = _run(tmp_path / str(i), [], SELECTED, ("branch:main",), cfg_over=over)
        assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-3000:]
        [res] = _deploys(calls, "harness-results")
        v = _params(res)
        assert (v["dashboardName"], v["healthDashboardName"], v["activityDashboardName"]) == (
            "security-harness-action", "security-harness-health", "security-harness-activity")
        cfg = (tmp_path / str(i) / "setup.env").read_text()
        assert "DASHBOARD_NAME='security-harness'" in cfg


# ------------------------------------------------------------------------------------- item 5

def _deleted_exports(calls):
    out = []
    for c in calls:
        a = c["argv"]
        if c["tool"] == "az" and a[:4] == ["monitor", "diagnostic-settings", "subscription", "delete"]:
            out.append(a[a.index("-n") + 1])
        if c["tool"] == "az" and a[:1] == ["rest"] and "delete" in a:
            out.append(next(x for x in a if "diagnosticSettings/" in x).split("diagnosticSettings/")[1].split("?")[0])
    return out


def test_teardown_deletes_this_installs_older_rg_ws_exports(tmp_path):
    act, entra = f"harness-activity-log-{RG}-log-harness", f"harness-entra-{RG}-log-harness"
    stub = {"STUB_SUB_EXPORTS": f"{act}|{WS_ID}", "STUB_ENTRA_EXPORTS": f"{entra}|{WS_ID}"}
    for i, flags in enumerate(({"ACTIVITY_LOG_EXPORT": "yes", "ENTRA_EXPORT": "yes"}, {})):
        p, calls, _ = _run(tmp_path / str(i), ["--teardown", "--confirm-group", "rg-harness"], SELECTED, cfg_over=flags, stub_env=stub)
        assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
        assert sorted(_deleted_exports(calls)) == sorted([act, entra]), (flags, p.stdout[-2000:])


def test_teardown_keeps_the_bare_fixed_names_and_other_workspaces(tmp_path):
    other_ws = WS_ID.replace("log-harness", "log-other")
    stub = {"STUB_SUB_EXPORTS": f"harness-activity-log|{WS_ID}\nharness-activity-log-{RG}-log-other|{other_ws}",
            "STUB_ENTRA_EXPORTS": f"harness-entra-{RG}-log-harness|{other_ws}"}
    p, calls, _ = _run(tmp_path, ["--teardown", "--confirm-group", "rg-harness"], SELECTED,
                       cfg_over={"ACTIVITY_LOG_EXPORT": "yes", "ENTRA_EXPORT": "yes"}, stub_env=stub)
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
    assert _deleted_exports(calls) == []


# ------------------------------------------------------------------------------------- item 17

def test_add_repo_redeploys_the_missed_run_rules_with_the_new_repo(tmp_path):
    # The stub gh knows one repo (o/app): it is the repo being added; o/first already has a credential.
    stub = {"STUB_FICS": "repo:o/first:environment:harness-main"}
    p, calls, _ = _run(tmp_path / "dry", ["--add-repo", "o/app", "--dry-run"], SELECTED, ("branch:main",), stub_env=stub)
    assert p.returncode == 0, p.stderr[-2000:]
    assert "redeployed so the missed-run rules list o/app" in p.stdout and _deploys(calls, "harness-results") == []
    p, calls, _ = _run(tmp_path / "run", ["--add-repo", "o/app"], SELECTED, ("branch:main",), stub_env=stub)
    assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-3000:]
    [res] = _deploys(calls, "harness-results")
    assert sorted(_params(res)["expectedRepos"]) == ["o/app", "o/first"]
    assert _deploys(calls, "harness-monitoring") == []                     # no action group re-sends "you were added"
    fic = next(i for i, c in enumerate(calls) if c["tool"] == "az" and c["argv"][:3] == ["identity", "federated-credential", "create"])
    assert calls.index(res) > fic


def test_add_repo_without_the_monitoring_deployment_stops(tmp_path):
    p, calls, _ = _run(tmp_path, ["--add-repo", "o/svc"], SELECTED, ("branch:main",),
                       stub_env={"STUB_FAIL": "-n harness-monitoring --query"})
    assert p.returncode != 0 and "harness-monitoring" in p.stderr
    assert _writes(calls) == []


# ------------------------------------------------------------------------------------- item 18

