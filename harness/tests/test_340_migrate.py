"""3.4.0 (G5): setup.sh migrate, the one-time move of a 3.3.x install to the 3.4.0 parts (plan section 3,
M1 to M8), against the stateful stub az of test_340_teardown.py.

Group V (binding): migrate never tags through the Tags API; it redeploys each installed part with the
3.4.0 templates, which carry the tags. Proves: the installed parts are found from the 3.3.1 deployment
records and exact names; one run deploys exactly those steps (estate-alerts with exactly the starter
rules that exist); a snapshot is taken before and after and compared (ids, creation times, DCR, client
ids, credentials, exports, receivers, GitHub variable hashes), with no contact and no variable value in
it; a dry run writes nothing; a second run says "already migrated"; an install from before 3.2.0 is
refused (D5); --cleanup-records removes the retired 3.3.1 dashboards and records by exact name only."""
from __future__ import annotations

import json
import stat
import subprocess
import sys
from pathlib import Path

import pytest

import test_340_teardown as T

ROOT = Path(__file__).resolve().parents[2]
SNAPSHOT = ROOT / "harness" / "azure" / "lib" / "snapshot.py"
KEEP_ESTATE = ("w3-app-changed-outside-pipeline", "n5-role-assigned", "n6-key-vault-access-changed")
CORE_AGS = [("ag-harness-page", "Microsoft.Insights/actionGroups"), ("ag-harness-page-backup", "Microsoft.Insights/actionGroups"),
            ("ag-harness-notify", "Microsoft.Insights/actionGroups"), ("logic-harness-teams", "Microsoft.Logic/workflows"),
            ("logic-harness-escalation", "Microsoft.Logic/workflows")]


def old_install():
    """A 3.3.1 install: harness-install tags, no harness-part, the 3.3.1 records and dashboards, three estate rules."""
    st = T.install_state(estate=True, reader=False)
    drop = {"security-harness-action-needed", "security-harness-prs-actions", "security-harness-azure-entra",
            "alert-harness-v1-vpn-country-not-allowed"}
    st["resources"] = [r for r in st["resources"] if r["name"] not in drop and not (
        r["name"].startswith("alert-harness-") and r["name"][14:] in T.RULES["estate"] and r["name"][14:] not in KEEP_ESTATE)]
    for r in st["resources"]:
        r["tags"] = {"harness-install": T.STEM}
    st["resources"] += [T.res("security-harness-action", T.T_DASH), T.res("security-harness-activity", T.T_DASH),
                        T.res("alert-team-latency", "Microsoft.Insights/metricAlerts", None, install="")]
    st["records"] = {"harness-results": {}, "harness-monitoring": {}, "harness-dashboard": {}}
    st["outputs"] = {"harness-core": {"dcrEndpoint": "value-dcrEndpoint",
                                      "dcrImmutableId": "/subscriptions/x/resourceGroups/rg-harness/providers/Microsoft.Insights/x",
                                      "dcrResourceId": T.RID + "Microsoft.Insights/dataCollectionRules/dcr-harness-results",
                                      "schemaVersion": "3"}}
    rule_t = {f"alert-harness-{x}": "Microsoft.Insights/metricAlerts" if "run-failed" in x else T.T_RULE for x in T.RULES["core"]}
    st["deploys"] = {
        "harness-core": [("dcr-harness-results", "Microsoft.Insights/dataCollectionRules")],
        "harness-notify": CORE_AGS + list(rule_t.items()),
        "harness-github-alerts": [(f"alert-harness-{x}", T.T_RULE) for x in T.RULES["github"]],
        "harness-github-dashboards": [(f"security-harness-{k}", T.T_DASH) for k in ("action-needed", "health", "prs-actions")],
        "harness-estate-alerts": [(f"alert-harness-{x}", T.T_RULE) for x in KEEP_ESTATE],
    }
    return st


def group(tmp_path, st=None, **kw):
    return T.Group(tmp_path, st or old_install(), repo_vars=T.install_vars(T.S.REPO), **kw)


def deployed(g):
    return [d["name"] for d in g.state.get("deployed", []) if not d["name"].endswith("-drift")]


def test_migrate_redeploys_each_installed_part_with_its_tags_and_reports_no_change(tmp_path):
    g = group(tmp_path)
    p, calls = g.run(["migrate"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert deployed(g) == ["harness-core", "harness-notify", "harness-github-alerts", "harness-github-dashboards", "harness-estate-alerts"]
    assert {d["name"] for d in g.state["deployed"] if d["name"].endswith("-drift")} == {
        "harness-github-alerts-drift", "harness-github-dashboards-drift"}            # the drift baselines start here
    est = next(d for d in g.state["deployed"] if d["name"] == "harness-estate-alerts")
    assert sorted(x for v in est["params"].values() if isinstance(v, list) for x in v if x in T.RULES["estate"]) == sorted(KEEP_ESTATE)
    parts = {r["name"]: r["tags"].get("harness-part") for r in g.state["resources"]}
    assert parts["dcr-harness-results"] == "core" and parts["ag-harness-page"] == "core"
    assert parts["alert-harness-main-verdict-failed"] == "github" and parts["security-harness-health"] == "github"
    assert parts["alert-harness-n5-role-assigned"] == "estate"
    assert parts["alert-team-latency"] is None                                     # not the harness's: untouched
    assert "security-harness-action" in g.names()                                  # retired: kept until --cleanup-records
    # Group V: no Tags API, nothing deleted.
    assert not [c for c in calls if c["tool"] == "az" and (c["argv"][:1] == ["tag"] or "delete" in c["argv"][:4])]
    assert "Migrated: no id, creation time" in p.stdout
    before, after = tmp_path / "migrate-harness-before.json", tmp_path / "migrate-harness-after.json"
    assert before.exists() and after.exists()
    assert stat.S_IMODE(before.stat().st_mode) == 0o600


def test_snapshots_hold_no_contact_and_no_variable_value(tmp_path):
    g = group(tmp_path)
    p, _ = g.run(["migrate"])
    assert p.returncode == 0, p.stdout + p.stderr
    text = (tmp_path / "migrate-harness-before.json").read_text()
    snap = json.loads(text)
    assert T.S.MAIL not in text and T.S.SMS not in text
    assert "value-dcrEndpoint" not in text and "aaaaaaaa-0000-0000-0000-000000000001" not in json.dumps(snap.get("variables", {}))
    dcr = next(r for r in snap["resources"].values() if r["name"] == "dcr-harness-results")
    assert dcr["createdAt"] and dcr["tags"] == {"harness-install": "harness"}
    assert snap["dcr"]["immutableId"] == "dcr-imm"
    assert snap["identities"]["id-harness-github"]["clientId"] == "aaaaaaaa-0000-0000-0000-000000000001"


def test_the_comparison_fails_when_an_id_or_a_variable_changed(tmp_path):
    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    base = {"resources": {"/x/dcr": {"name": "dcr-harness-results", "type": "dcr", "createdAt": "2026-01-01", "tags": {}}},
            "dcr": {"id": "/x/dcr", "immutableId": "dcr-1", "endpoint": "https://e"},
            "identities": {"id-harness-github": {"id": "/x/id", "clientId": "c1", "principalId": "p1", "credentials": ["s"]}},
            "actionGroups": {}, "rules": {}, "exports": {"subscription": [], "entra": []}, "variables": {"o/app AZURE_CLIENT_ID": "h1"}}
    a.write_text(json.dumps(base))
    same = json.loads(json.dumps(base))
    same["resources"]["/x/dcr"]["tags"] = {"harness-part": "core"}
    same["resources"]["/x/h"] = {"name": "security-harness-health", "type": "dashboard", "createdAt": "2026-12-21", "tags": {}}
    b.write_text(json.dumps(same))
    p = subprocess.run([sys.executable, "-I", str(SNAPSHOT), "compare", str(a), str(b)], capture_output=True, text=True)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "NEW" in p.stdout and "TAGS" in p.stdout
    for change in (("dcr", "immutableId", "dcr-2"), ("variables", "o/app AZURE_CLIENT_ID", "h2")):
        bad = json.loads(json.dumps(base))
        bad[change[0]][change[1]] = change[2]
        b.write_text(json.dumps(bad))
        p = subprocess.run([sys.executable, "-I", str(SNAPSHOT), "compare", str(a), str(b)], capture_output=True, text=True)
        assert p.returncode == 1, (change, p.stdout)
    bad = json.loads(json.dumps(base))
    bad["resources"]["/x/dcr"]["createdAt"] = "2026-12-21"
    b.write_text(json.dumps(bad))
    p = subprocess.run([sys.executable, "-I", str(SNAPSHOT), "compare", str(a), str(b)], capture_output=True, text=True)
    assert p.returncode == 1 and "RECREATED" in p.stdout
    del bad["resources"]["/x/dcr"]
    b.write_text(json.dumps(bad))
    p = subprocess.run([sys.executable, "-I", str(SNAPSHOT), "compare", str(a), str(b)], capture_output=True, text=True)
    assert p.returncode == 1 and "GONE" in p.stdout


def test_dry_run_writes_nothing_and_takes_no_snapshot(tmp_path):
    g = group(tmp_path)
    for args in (["migrate", "--dry-run"], ["plan", "migrate"]):
        p, calls = g.run(args, yes=False)
        assert p.returncode == 0, p.stdout + p.stderr
        assert T.writes(calls) == [] and deployed(g) == []
        assert not list(tmp_path.glob("migrate-*.json"))
        assert "core notify github-alerts github-dashboards estate-alerts" in p.stdout
        assert "security-harness-action" in p.stdout and "W-4" in p.stdout


def test_a_second_run_finds_nothing_to_do(tmp_path):
    g = group(tmp_path)
    p, _ = g.run(["migrate"])
    assert p.returncode == 0, p.stdout + p.stderr
    n = len(deployed(g))
    p, calls = g.run(["migrate"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "Already migrated" in p.stdout and len(deployed(g)) == n and T.writes(calls) == []
    assert "migrate --cleanup-records" in p.stdout


def test_cleanup_records_removes_the_retired_items_by_exact_name(tmp_path):
    g = group(tmp_path)
    p, _ = g.run(["migrate", "--cleanup-records"])
    assert p.returncode != 0 and "migrate first" in p.stderr                       # not before the migration
    p, _ = g.run(["migrate"])
    assert p.returncode == 0, p.stdout + p.stderr
    p, calls = g.run(["migrate", "--cleanup-records", "--dry-run"], yes=False)
    assert p.returncode == 0 and T.writes(calls) == []
    p, calls = g.run(["migrate", "--cleanup-records"])
    assert p.returncode == 0, p.stdout + p.stderr
    left = g.names()
    assert "security-harness-action" not in left and "security-harness-activity" not in left
    assert {"security-harness-action-needed", "security-harness-health", "alert-team-latency"} <= left
    assert T.records_deleted(calls) == {"harness-results", "harness-monitoring", "harness-dashboard"}
    p, calls = g.run(["migrate", "--cleanup-records"])
    assert p.returncode == 0 and "nothing left to clean up" in p.stdout and T.writes(calls) == []


@pytest.mark.parametrize("case", ["legacy-names", "old-resource"])
def test_an_install_from_before_320_is_refused(tmp_path, case):
    st = old_install()
    over = {}
    if case == "legacy-names":
        over["RULE_NAMES"] = "legacy"
    else:
        st["resources"].append(T.res("law-harness", "Microsoft.OperationalInsights/workspaces", None))
    g = T.Group(tmp_path, st, cfg_over=over)
    p, calls = g.run(["migrate"])
    assert p.returncode != 0 and "D5" in p.stderr and T.writes(calls) == []


def test_migrate_stops_when_the_group_cannot_be_listed(tmp_path):
    st = old_install()
    st["fail"] = ["resource list"]
    g = group(tmp_path, st)
    p, calls = g.run(["migrate"])
    assert p.returncode != 0 and T.writes(calls) == []


# A 3.3.1 setup.env (keys from the 3.3.1 setup.env.example): no ACTIVITY_LOG_IN_WORKSPACE, no ESTATE_REPO.
OLD_CFG = {"ACTIVITY_LOG_IN_WORKSPACE": None, "ESTATE_REPO": None}


def test_a_331_answers_file_with_the_activity_log_export_runs_estate_logs_first(tmp_path):
    st = old_install()
    st["sub_exports"] = [["diag-harness-activity-log", T.WS_ID]]
    g = group(tmp_path, st, cfg_over={**OLD_CFG, "ACTIVITY_LOG_EXPORT": "yes", "ACTIVITY_LOG_SETTING": "diag-harness-activity-log",
                                     "ACTIVITY_LOG_SETTING_CREATED": "yes"})
    p, dry = g.run(["migrate", "--dry-run"], yes=False)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "core notify estate-logs github-alerts" in p.stdout and T.writes(dry) == []
    p, calls = g.run(["migrate"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "ACTIVITY_LOG_IN_WORKSPACE='yes'" in g.cfg.read_text()
    ga = next(d for d in g.state["deployed"] if d["name"] == "harness-github-alerts")
    assert ga["params"]["activityRulesEnabled"] is True                       # W-4 stays on
    assert g.state["sub_exports"] == [["diag-harness-activity-log", T.WS_ID]]
    assert "Migrated: no id, creation time" in p.stdout


def test_rules_whose_log_is_gone_are_kept_untouched_and_never_block_the_migration(tmp_path):
    st = old_install()
    st["resources"].append(T.res("alert-harness-w1-privileged-role-added", T.T_RULE))      # Entra rule, Entra log not exported
    g = group(tmp_path, st, cfg_over={"ENTRA_EXPORT": "no"})
    p, calls = g.run(["migrate"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "NOT redeployed and without harness-part" in p.stdout and "alert-harness-w1-privileged-role-added" in p.stdout
    assert "alert-harness-w1-privileged-role-added" in g.names()
    assert not [c for c in calls if "delete" in c["argv"][:4]]
    est = next(d for d in g.state["deployed"] if d["name"] == "harness-estate-alerts")
    assert "w1-privileged-role-added" not in json.dumps(est["params"])
    p, calls = g.run(["migrate"])
    assert p.returncode == 0 and "Already migrated" in p.stdout and T.writes(calls) == []


def test_migrate_never_takes_remove_stale_rules(tmp_path):
    g = group(tmp_path)
    p, calls = g.run(["migrate", "--remove-stale-rules"])
    assert p.returncode != 0 and "migrate deletes nothing" in p.stderr and T.writes(calls) == []


def test_a_331_answers_file_without_exports_migrates_and_keeps_the_activity_rules_as_they_are(tmp_path):
    g = group(tmp_path, cfg_over={**OLD_CFG, "ACTIVITY_LOG_EXPORT": "no", "ENTRA_EXPORT": "no"})
    p, calls = g.run(["migrate"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "estate-logs" not in deployed(g) and "harness-estate-alerts" not in deployed(g)
    assert "NOT redeployed" in p.stdout and not [c for c in calls if "delete" in c["argv"][:4]]
    ga = next(d for d in g.state["deployed"] if d["name"] == "harness-github-alerts")
    assert ga["params"]["activityRulesEnabled"] is False                      # no Activity Log in the workspace: no W-4
    assert "Migrated: no id, creation time" in p.stdout
