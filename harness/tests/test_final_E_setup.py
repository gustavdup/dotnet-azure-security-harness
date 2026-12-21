"""3.3.0 final, bucket E: harness/azure/setup.sh against stub az and gh (the sandbox of
test_fix330_F_setup.py).

E-02 (R3-6): AZURE_CLIENT_ID, AZURE_TENANT_ID and AZURE_SUBSCRIPTION_ID are read before anything is
written; one with another value stops setup (and --add-repo) before any Azure or GitHub write;
teardown deletes a variable only when it holds this install's value.
E-10 (R3-17): an export name in setup.env that is another team's setting is never written; B2
sends back every property of the existing Entra setting.
E-11 (R3-18): federated credential names do not collide; a credential with the subject keeps its
name; teardown stops when the resource listing fails; --only missed-run-rules says what it deploys.
E-01: the results deployment gets the expected-repo and daily-watch lists.
E-13: the plan names schema 3."""
from __future__ import annotations

import json
import subprocess

from test_fix330_F_setup import REPO, SELECTED, SUB, TENANT, _run
from test_fix330_F_setup_exports import WS_ID, install_vars

FOREIGN_CLIENT = "99999999-8888-7777-6666-555555555555"


def _writes(calls):
    """Every call that changes something in Azure or GitHub."""
    out = []
    for c in calls:
        a = c["argv"]
        if c["tool"] == "az" and ("create" in a or "delete" in a or "put" in a):
            out.append(c)
        if c["tool"] == "gh" and a[:1] == ["variable"] and a[1:2] in (["set"], ["delete"]):
            out.append(c)
        if c["tool"] == "gh" and ("PUT" in a or "POST" in a):
            out.append(c)
    return out


def _gh_var(calls, verb):
    return {(c["argv"][2], c["argv"][c["argv"].index("--repo") + 1]) for c in calls
            if c["tool"] == "gh" and c["argv"][:2] == ["variable", verb]}


# ------------------------------------------------------------------------------------------- E-02

def test_a_repos_own_client_id_stops_setup_before_any_write(tmp_path):
    p, calls, after = _run(tmp_path, [], SELECTED, ("branch:main",), repo_vars={f"{REPO} AZURE_CLIENT_ID": FOREIGN_CLIENT})
    assert p.returncode != 0
    assert "REFUSED: GitHub variables that are not this install's" in p.stdout
    assert "AZURE_CLIENT_ID on o/app already holds 9999****" in p.stdout and FOREIGN_CLIENT not in p.stdout + p.stderr
    assert "refused: GitHub variables on o/app" in p.stderr
    assert _writes(calls) == []
    assert after["vars"] == {f"{REPO} AZURE_CLIENT_ID": FOREIGN_CLIENT}


def test_the_dry_run_shows_each_variable_state(tmp_path):
    p, calls, _ = _run(tmp_path, ["--dry-run"], SELECTED, ("branch:main",),
                       repo_vars={f"{REPO} AZURE_TENANT_ID": TENANT, f"{REPO} AZURE_SUBSCRIPTION_ID": SUB,
                                  f"{REPO} AZURE_MONITOR_DCR_ID": "dcr-from-somewhere-else"})
    assert p.returncode == 0, p.stderr[-2000:]
    assert ("variables AZURE_CLIENT_ID (new), AZURE_TENANT_ID (unchanged), AZURE_SUBSCRIPTION_ID (unchanged), "
            "AZURE_MONITOR_DCR_ENDPOINT (new), AZURE_MONITOR_DCR_ID (changed from dcr-****)") in p.stdout
    assert _writes(calls) == []


def test_another_tenant_or_subscription_value_is_refused_too(tmp_path):
    for name, value in (("AZURE_TENANT_ID", "12121212-0000-0000-0000-000000000000"), ("AZURE_SUBSCRIPTION_ID", "34343434-0000-0000-0000-000000000000")):
        p, calls, _ = _run(tmp_path / name, [], SELECTED, ("branch:main",), repo_vars={f"{REPO} {name}": value})
        assert p.returncode != 0 and f"{name} on o/app already holds" in p.stdout, name
        assert _writes(calls) == [], name


def test_add_repo_refuses_a_repo_with_its_own_client_id(tmp_path):
    p, calls, _ = _run(tmp_path, ["--add-repo", "o/svc"], SELECTED, ("branch:main",), repo_vars={"o/svc AZURE_CLIENT_ID": FOREIGN_CLIENT})
    assert p.returncode != 0 and "AZURE_CLIENT_ID on o/svc already holds" in p.stdout
    assert _writes(calls) == []


def test_this_installs_own_values_are_rewritten(tmp_path):
    p, calls, after = _run(tmp_path, [], SELECTED, ("branch:main",), repo_vars=install_vars(REPO))
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
    assert ("AZURE_CLIENT_ID", REPO) in _gh_var(calls, "set")
    assert after["vars"][f"{REPO} AZURE_CLIENT_ID"] == "aaaaaaaa-0000-0000-0000-000000000001"


def test_teardown_keeps_a_variable_that_is_not_this_installs(tmp_path):
    vars_ = {**install_vars(REPO), f"{REPO} AZURE_CLIENT_ID": FOREIGN_CLIENT,
             **install_vars("o/svc"), "o/svc AZURE_MONITOR_DCR_ID": "dcr-of-another-install"}
    p, calls, after = _run(tmp_path, ["--teardown", "--confirm-group", "rg-harness"], SELECTED,
                           stub_env={"STUB_FICS": "repo:o/app:environment:harness-main,repo:o/svc:environment:harness-main"}, repo_vars=vars_)
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
    deleted = _gh_var(calls, "delete")
    assert ("AZURE_CLIENT_ID", REPO) not in deleted and after["vars"][f"{REPO} AZURE_CLIENT_ID"] == FOREIGN_CLIENT
    assert "AZURE_CLIENT_ID on o/app: kept, it does not hold this install's value" in p.stdout
    assert {("AZURE_TENANT_ID", REPO), ("AZURE_MONITOR_DCR_ID", REPO), ("HARNESS_AZURE_SCHEMA", REPO)} <= deleted
    # o/svc points at another install's DCR: its DCR id and its schema level stay
    assert ("AZURE_MONITOR_DCR_ID", "o/svc") not in deleted and ("HARNESS_AZURE_SCHEMA", "o/svc") not in deleted
    assert ("AZURE_CLIENT_ID", "o/svc") in deleted


def test_teardown_stops_when_the_resource_listing_fails(tmp_path):
    p, calls, after = _run(tmp_path, ["--teardown", "--confirm-group", "rg-harness"], SELECTED,
                           repo_vars=install_vars(REPO), stub_env={"STUB_TAGGED_LIST_FAILS": "1"})
    assert p.returncode != 0 and "could not list the resources in rg-harness" in p.stderr
    assert "Teardown done" not in p.stdout
    assert _writes(calls) == []
    assert after["vars"] == install_vars(REPO)


# ------------------------------------------------------------------------------------------- E-10

def test_an_export_name_in_setup_env_that_is_another_teams_is_not_redeployed(tmp_path):
    p, calls, _ = _run(tmp_path, [], SELECTED, ("branch:main",),
                       cfg_over={"ACTIVITY_LOG_EXPORT": "yes", "ACTIVITY_LOG_SETTING": "diag-platform-activity"},
                       stub_env={"STUB_SUB_EXPORTS": f"diag-platform-activity|{WS_ID}"})
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
    assert [c for c in calls if c["tool"] == "az" and c["argv"][:3] == ["deployment", "sub", "create"]] == []
    assert "not created: setting diag-platform-activity (not this install's)" in p.stdout


def test_an_export_name_this_install_created_is_still_written(tmp_path):
    p, calls, _ = _run(tmp_path, [], SELECTED, ("branch:main",),
                       cfg_over={"ACTIVITY_LOG_EXPORT": "yes", "ACTIVITY_LOG_SETTING": "diag-chosen-2", "ACTIVITY_LOG_SETTING_CREATED": "yes"},
                       stub_env={"STUB_SUB_EXPORTS": f"diag-chosen-2|{WS_ID}"})
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
    assert [c for c in calls if c["tool"] == "az" and c["argv"][:3] == ["deployment", "sub", "create"]]


def test_b2_sends_back_every_property_of_the_existing_setting(tmp_path):
    own = "diag-harness-entra-audit-1111"
    existing = {"properties": {"workspaceId": WS_ID, "eventHubName": "eh-sec", "eventHubAuthorizationRuleId": "/x/rule",
                               "storageAccountId": "/x/st", "logs": [{"category": "AuditLogs", "enabled": True},
                                                                      {"category": "RiskyUsers", "enabled": True}]}}
    p, calls, _ = _run(tmp_path, [], SELECTED, ("branch:main",), cfg_over={"ENTRA_EXPORT": "yes"},
                       stub_env={"STUB_ENTRA_EXPORTS": f"{own}|{WS_ID}", "STUB_ENTRA_SETTING": json.dumps(existing)})
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
    puts = [c for c in calls if c["tool"] == "az" and c["argv"][:1] == ["rest"] and "put" in c["argv"]]
    assert len(puts) == 1
    body = json.loads(puts[0]["body"])["properties"]
    assert body["eventHubName"] == "eh-sec" and body["storageAccountId"] == "/x/st" and body["workspaceId"] == WS_ID
    assert {l["category"]: l["enabled"] for l in body["logs"]}["RiskyUsers"] is True


# ------------------------------------------------------------------------------------------- E-11

def _fic_name(repo, env="harness-main"):
    script = 'S(){ :; }; lc(){ printf "%s" "$1" | tr "[:upper:]" "[:lower:]"; }\n' + \
        "\n".join(l for l in _function("fic_name").splitlines()) + f'\nfic_name "{repo}" "{env}"'
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True).stdout


def _function(name):
    from test_fix330_F_setup import SETUP
    text = SETUP.read_text()
    start = text.index(f"{name}() {{")
    return text[start:text.index("\n}\n", start) + 2]


def test_credential_names_of_two_repos_never_collide():
    a, b = _fic_name("a-b/c"), _fic_name("a/b-c")
    assert a != b and a.startswith("github-a-b-c-harness-main-") and b.startswith("github-a-b-c-harness-main-")
    assert _fic_name("A-b/C")[-8:] == a[-8:]                     # GitHub ignores case: the same hash
    assert len(_fic_name("o" * 39 + "/" + "r" * 100)) <= 120


def test_a_credential_with_the_subject_keeps_its_name(tmp_path):
    p, calls, _ = _run(tmp_path, ["--add-repo", REPO], SELECTED, ("branch:main",),
                       stub_env={"STUB_FIC_ROWS": "github-o-app-harness-main|repo:o/app:environment:harness-main"})
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
    fic = [c for c in calls if c["tool"] == "az" and c["argv"][:3] == ["identity", "federated-credential", "create"]]
    assert len(fic) == 1 and fic[0]["argv"][fic[0]["argv"].index("--name") + 1] == "github-o-app-harness-main"


def test_only_missed_run_rules_says_it_redeploys_the_whole_results_template(tmp_path):
    p, calls, _ = _run(tmp_path, ["--only", "missed-run-rules", "--dry-run"], SELECTED, ("branch:main",))
    assert p.returncode == 0, p.stderr[-2000:]
    assert "redeploys the whole harness/azure/core/results.bicep" in p.stdout
    assert "table, DCR and dashboard unchanged" not in p.stdout


# ------------------------------------------------------------------------------------------- E-01, E-13

def test_results_deploy_gets_the_expected_and_daily_watch_repos(tmp_path):
    p, calls, _ = _run(tmp_path, [], SELECTED, ("branch:main",), cfg_over={"DAILY_WATCH_REPOS": "o/harness"},
                       stub_env={"STUB_FICS": "repo:o/app:environment:harness-main,repo:org2@1/svc@2:environment:harness-main"})
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
    dep = [c for c in calls if c["tool"] == "az" and "harness-results" in c["argv"] and "create" in c["argv"]]
    params = json.loads(dep[0]["param_files"][0]["text"])["parameters"]
    assert params["expectedRepos"]["value"] == ["o/app", "org2/svc"]
    assert params["dailyWatchRepos"]["value"] == ["o/harness"]
    assert "table HarnessResults_CL (schema 3," in p.stdout and "schema 2" not in p.stdout
    assert "HARNESS_AZURE_SCHEMA=3 on o/app" in p.stdout


def test_daily_watch_repos_is_validated(tmp_path):
    p, calls, _ = _run(tmp_path, ["--dry-run"], SELECTED, ("branch:main",), cfg_over={"DAILY_WATCH_REPOS": "o/x') or 1==1"})
    assert p.returncode != 0 and "DAILY_WATCH_REPOS" in p.stderr


def test_help_shows_the_whole_header():
    from test_fix330_F_setup import SETUP
    p = subprocess.run(["bash", str(SETUP), "--help"], capture_output=True, text=True)
    assert p.returncode == 0 and "Administrator or Global Administrator in Entra ID" in p.stdout
    assert "AZURE_CLIENT_ID, AZURE_TENANT_ID and AZURE_SUBSCRIPTION_ID" in p.stdout and "set -euo" not in p.stdout


def test_repo_baseline_prints_the_same_collision_free_names():
    import sys
    from test_fix330_F_setup import ROOT
    sys.path.insert(0, str(ROOT / "harness" / "github" / "repo-baseline"))
    from repobaseline import payloads as P
    assert P.fic_name("a-b", "c", "harness-main") != P.fic_name("a", "b-c", "harness-main")
    for owner, repo in (("a-b", "c"), ("a", "b-c"), ("My.Org", "x_y")):
        assert P.fic_name(owner, repo, "harness-main") == _fic_name(f"{owner}/{repo}")
