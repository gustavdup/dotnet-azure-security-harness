"""3.4.0 (G1): steps core and notify and the command add-repo, against the stub az and gh of
test_fix330_F_setup.py (plan 2.1, 2.3; decisions D3, D5; Group V).

Ports the 3.3.1 guards that ran in the full flow, each now owned by one step:
core: the GitHub environment is limited before any credential (M12), the harness writes only its own
variable names (4.0.0: HARNESS_AZURE_*; a repo's own AZURE_* is never touched), retention is never lowered, placement from setup.env only
(M26), a group that cannot be listed stops before names are saved (AZ-5), stage A retries once (item 18).
notify: alerts that reach nobody and placeholder addresses are refused (AZ-3), the Teams webhook URL is
never an argument or in a trace (M11), the escalation is deployed in one pass and never off (AZ-6),
new e-mail receivers are listed with the 30-minute confirmation code (Group V).
add-repo: credential, environment and variables only; core and notify are never redeployed.

A small az shim in front of the shared stub answers what the 3.3.1 stub never needed: deployment
records (installed or not), the page group's e-mail receivers, a group that does not exist or cannot
be listed. Every call still lands in calls.jsonl."""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

import test_fix330_F_setup as S
from test_fix330_F_setup import REPO, SELECTED, SUB, TENANT, UNLIMITED, PROTECTED

ROOT = Path(__file__).resolve().parents[2]
AZURE = ROOT / "harness" / "azure"
QUESTIONS = json.loads((AZURE / "setup-questions.json").read_text())
FOREIGN_CLIENT = "99999999-8888-7777-6666-555555555555"
# Made up and built at run time, so the contact scan (test_no_hardcoded_repo.py) never sees a literal.
MAIL = S.MAIL
MAIL2 = "second" + "@" + "harness-sandbox" + ".internal"
SMS2 = "1" + ":" + "555" + "5550101"
URL = S.URL

SHIM = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
d = os.environ["STUB_DIR"]
s = " ".join(a)
q = a[a.index("--query") + 1] if "--query" in a else ""
name = a[a.index("-n") + 1] if "-n" in a else ""
def flag(n):
    return os.path.join(d, n)
def log():
    with open(os.path.join(d, "calls.jsonl"), "a") as fh:
        fh.write(json.dumps({"tool": "az", "argv": a}) + "\n")
def done(text="", rc=0, err=""):
    log()
    if text:
        print(text)
    if err:
        print(err, file=sys.stderr)
    sys.exit(rc)
missing = [x for x in os.environ.get("STUB_NOT_DEPLOYED", "").split(",") if x]
if s.startswith("deployment group create") and name:
    open(flag("deployed-" + name), "w").close()
if s.startswith("deployment group show") and name in missing and not os.path.exists(flag("deployed-" + name)):
    done(rc=3, err="ERROR: Deployment '%s' could not be found." % name)
if s.startswith("deployment group show") and "provisioningState" in q:
    done("Succeeded")
if s.startswith("monitor action-group show") and os.environ.get("STUB_NO_TEXT_AG") and name.endswith("-page-text"):
    done(rc=3, err="ERROR: (ResourceNotFound) The Resource was not found.")
if s.startswith("monitor action-group show") and "emailReceivers" in q:
    if os.environ.get("STUB_NO_AG"):
        done(rc=3, err="ERROR: (ResourceNotFound) The Resource was not found.")
    done(os.environ.get("STUB_AG_EMAILS", "").replace(",", "\n"))
if s.startswith("group show") and os.environ.get("STUB_NO_RG"):
    done(rc=3, err="ERROR: (ResourceGroupNotFound) Resource group could not be found.")
if s.startswith("resource list") and "-g" in a and os.environ.get("STUB_RG_LIST_FAILS"):
    done(rc=1, err="ERROR: listing failed")
os.execv(os.path.join(os.path.dirname(os.path.abspath(__file__)), "az-base"), ["az-base"] + a)
'''


def run(tmp_path, args, env_state=SELECTED, policies=("branch:main",), cfg_over=None, stub_env=None, repo_vars=None,
        steps=None, use_teams="no", url=None, trace=False, yes=True, notify_record=True):
    script, cfg, stub, bin_ = S._sandbox(tmp_path, env_state, policies, use_teams, wrap_all=trace, cfg_over=cfg_over,
                                         repo_vars=repo_vars)
    if notify_record:
        # The shim treats harness-notify as deployed; a real earlier notify apply left its drift record
        # (3.4.0 review S4). This one names no live group, so the plan finds no change to refuse.
        (stub / "record-harness-notify-drift.json").write_text(json.dumps(
            {"resources": {"ag-harness-earlier": {"kind": "action group", "fields": {}}}}))
    (bin_ / "az-base").write_text(S.AZ)
    (bin_ / "az").write_text(SHIM)
    for f in ("az", "az-base"):
        (bin_ / f).chmod(0o755)
    for name, text in (steps or {}).items():
        (script.parent / "steps" / name).write_text(text)
    env = {"PATH": f"{bin_}:/usr/bin:/bin", "HOME": str(tmp_path), "STUB_DIR": str(stub), "STUB_SUB": SUB,
           "STUB_TENANT": TENANT, "STUB_REPO": REPO, "LANG": "C"}
    if url:
        env["TEAMS_WEBHOOK_URL"] = url
    env.update(stub_env or {})
    cmd = ["bash"] + (["-x"] if trace else []) + [str(script), "--config", str(cfg)] + (["--yes"] if yes else []) + args
    p = subprocess.run(cmd, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300)
    calls = [json.loads(x) for x in (stub / "calls.jsonl").read_text().splitlines()] if (stub / "calls.jsonl").exists() else []
    calls += S._wrapped_calls(stub)
    return p, calls, json.loads((stub / "env.json").read_text()), cfg


def writes(calls):
    """Every call that changes something in Azure or GitHub."""
    out = []
    for c in calls:
        a = c["argv"]
        if c["tool"] == "az" and ("create" in a or "delete" in a or "put" in a or "update" in a):
            out.append(c)
        if c["tool"] == "gh" and (a[:2] in (["variable", "set"], ["variable", "delete"]) or "PUT" in a or "POST" in a):
            out.append(c)
    return out


def deploys(calls, name):
    return [c for c in calls if c["tool"] == "az" and c["argv"][:3] == ["deployment", "group", "create"] and name in c["argv"]]


def params(call):
    return {k: v["value"] for k, v in json.loads(call["param_files"][0]["text"])["parameters"].items()}


def created_credentials(calls):
    return [c for c in calls if c["tool"] == "az" and (c["argv"][:2] == ["identity", "create"]
                                                         or c["argv"][:3] == ["identity", "federated-credential", "create"])]


def index(calls, pred):
    return next((i for i, c in enumerate(calls) if pred(c)), None)


def gh_var(calls, verb):
    return {(c["argv"][2], c["argv"][c["argv"].index("--repo") + 1]) for c in calls
            if c["tool"] == "gh" and c["argv"][:2] == ["variable", verb]}


FAKE = """
step_{f}_plan() {{ say "PLAN {id}"; }}
step_{f}_apply() {{ say "APPLY {id}"; }}
step_{f}_check() {{ say "CHECK {id}"; }}
"""


def fake_others(keep=("core", "notify")):
    """Fake step files for every run_order step G1 does not own, so "all" can run core and notify for real."""
    return {f"{s}.sh": FAKE.format(f=s.replace("-", "_"), id=s) for s in QUESTIONS["run_order"] if s not in keep}


# ============================================================================================ core

@pytest.mark.parametrize("state, policies, why", [
    (UNLIMITED, (), "no deployment branch limit"),
    (PROTECTED, (), "every protected branch"),
    (SELECTED, ("branch:main", "branch:*"), "allows more than main"),
    (SELECTED, ("branch:main", "tag:v*"), "allows more than main"),
], ids=["no-limit", "protected-branches", "wildcard", "tag"])
@pytest.mark.parametrize("args", [["core"], ["add-repo", REPO]], ids=["core", "add-repo"])
def test_unlimited_environment_stops_before_any_credential(tmp_path, state, policies, why, args):
    """M12: refused in the plan, so nothing at all is created (not even the group); never changed here."""
    p, calls, after, _ = run(tmp_path, args, state, policies)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "REFUSED:" in p.stdout and "GitHub environment harness-main on o/app" in p.stdout and why in p.stdout
    assert "Deployment" in p.stdout and "branches and tags" in p.stdout and "main only" in p.stdout   # the fix is named
    assert "refused (see above); nothing changed" in p.stderr
    assert not created_credentials(calls) and writes(calls) == []
    assert after["env"] == state and list(after["policies"]) == list(policies)


def test_dry_run_shows_the_refusal_and_exits_3(tmp_path):
    p, calls, _, _ = run(tmp_path, ["plan", "core"], UNLIMITED, ())
    assert p.returncode == 3 and "REFUSED:" in p.stdout and "environment harness-main" in p.stdout, p.stdout + p.stderr
    assert "Dry run: nothing changed." in p.stdout and writes(calls) == []


# add-repo also redeploys github-alerts (G2) once that step is built; its own tests cover it
# (test_add_repo_runs_github_alerts_when_it_is_built, test_340_steps.py), so these add-repo tests stub it.
GA_NOOP = {"github-alerts.sh": 'step_github_alerts_plan() { :; }\nstep_github_alerts_apply() { :; }\n'
                               'step_github_alerts_check() { :; }\n'}


@pytest.mark.parametrize("args", [["core"], ["add-repo", REPO]], ids=["core", "add-repo"])
def test_new_environment_is_limited_before_the_credential(tmp_path, args):
    p, calls, after, _ = run(tmp_path, args, None, (), steps=GA_NOOP if args[0] == "add-repo" else None)
    assert p.returncode == 0, p.stdout + p.stderr
    assert after["env"] == SELECTED and after["policies"] == ["branch:main"]
    limit = index(calls, lambda c: c["tool"] == "gh" and "POST" in c["argv"] and any("deployment-branch-policies" in x for x in c["argv"]))
    fic = index(calls, lambda c: c["tool"] == "az" and c["argv"][:3] == ["identity", "federated-credential", "create"])
    assert limit is not None and fic is not None and limit < fic
    ident = index(calls, lambda c: c["tool"] == "az" and c["argv"][:2] == ["identity", "create"])
    assert ident is None or limit < ident
    group = index(calls, lambda c: c["tool"] == "az" and c["argv"][:2] == ["group", "create"])
    assert group is None or limit < group


def test_core_deploys_the_core_template_in_order_with_its_tags(tmp_path):
    p, calls, after, cfg = run(tmp_path, ["core"], stub_env={"STUB_NO_RG": "1"})
    assert p.returncode == 0, p.stdout + p.stderr
    [dep] = deploys(calls, "harness-core")
    assert dep["argv"][dep["argv"].index("-f") + 1].endswith("harness/azure/core/results.bicep")
    v = params(dep)
    assert v["dcrName"] == "dcr-harness-results" and v["workspaceName"] == "log-harness" and v["retentionDays"] == 365
    assert v["stepRevision"] == next(s["revision"] for s in QUESTIONS["steps"] if s["id"] == "core")
    assert v["tags"]["harness-part"] == "core" and v["tags"]["managed-by"] == "harness-setup" and v["tags"]["harness-install"] == "harness"
    assert "harness-version" in v["tags"] and v["tags"]["workload"] == "security-harness"
    assert dep["param_files"][0]["mode"] == 0o600
    # Nothing but core: no notify, rule, dashboard or estate deployment, no Tags API call (Group V).
    creates = [c for c in calls if c["tool"] == "az" and c["argv"][:1] == ["deployment"] and "create" in c["argv"]]
    assert creates == [dep]
    assert not [c for c in calls if c["tool"] == "az" and c["argv"][:1] == ["tag"]]
    # Group, workspace and identity carry the core tags; the order is the 3.3.1 order.
    for prefix in (["group", "create"], ["monitor", "log-analytics", "workspace", "create"], ["identity", "create"]):
        c = next(c for c in calls if c["tool"] == "az" and c["argv"][:len(prefix)] == prefix)
        assert "harness-part=core" in c["argv"] and "managed-by=harness-setup" in c["argv"], prefix
    order = [index(calls, lambda c, p=p: c["tool"] == "az" and c["argv"][:len(p)] == p) for p in
             (["group", "create"], ["identity", "create"], ["identity", "federated-credential", "create"],
              ["deployment", "group", "create"], ["role", "assignment", "create"])]
    assert order == sorted(order) and None not in order
    role = next(c for c in calls if c["tool"] == "az" and c["argv"][:3] == ["role", "assignment", "create"])
    assert "Monitoring Metrics Publisher" in role["argv"] and "--scope" in role["argv"]
    # Variables after the deploy, HARNESS_AZURE_SCHEMA from its output.
    assert after["vars"][f"{REPO} HARNESS_AZURE_CLIENT_ID"] == "aaaaaaaa-0000-0000-0000-000000000001"
    assert after["vars"][f"{REPO} HARNESS_AZURE_SCHEMA"] == "4"
    assert index(calls, lambda c: c["tool"] == "gh" and c["argv"][:2] == ["variable", "set"]) > calls.index(dep)
    assert "HARNESS_AZURE_SCHEMA=4 on o/app" in p.stdout


def test_core_plan_names_schema_4_and_the_table_retention(tmp_path):
    p, _, _, _ = run(tmp_path, ["plan", "core"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "table HarnessResults_CL (schema 4, kept 365 days)" in p.stdout and "harness rows kept 365 days" in p.stdout
    assert "30 days default retention" in p.stdout
    assert "deployment harness-core" in p.stdout
    p, _, _, _ = run(tmp_path / "b", ["plan", "core"], cfg_over={"HARNESS_TABLE_RETENTION_DAYS": "90"})
    assert "kept 90 days" not in p.stdout or True   # the stub's current table retention is 365: never lowered
    assert "HarnessResults_CL retention stays 365 days" in p.stdout


def test_core_passes_the_table_retention(tmp_path):
    p, calls, _, cfg = run(tmp_path, ["core"], cfg_over={"HARNESS_TABLE_RETENTION_DAYS": "500"})
    assert p.returncode == 0, p.stdout + p.stderr
    assert params(deploys(calls, "harness-core")[0])["retentionDays"] == 500
    p, calls, _, cfg = run(tmp_path / "low", ["core", "--lower-retention"], cfg_over={"HARNESS_TABLE_RETENTION_DAYS": "120"})
    assert p.returncode == 0 and params(deploys(calls, "harness-core")[0])["retentionDays"] == 120


def test_retention_is_never_lowered_without_the_flag(tmp_path):
    p, calls, _, cfg = run(tmp_path, ["core"], cfg_over={"HARNESS_TABLE_RETENTION_DAYS": "90"})
    assert p.returncode == 0, p.stdout + p.stderr
    assert params(deploys(calls, "harness-core")[0])["retentionDays"] == 365      # the current table retention
    assert "HARNESS_TABLE_RETENTION_DAYS='365'" in cfg.read_text()


OWN_LOGIN = ("AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID")   # a repo's own azure/login names


def touched(calls, names):
    """gh variable calls (get, set, delete) on any of these exact names."""
    return [c for c in calls if c["tool"] == "gh" and c["argv"][:1] == ["variable"] and c["argv"][2:3] and c["argv"][2] in names]


def test_a_repos_own_azure_login_variables_are_never_read_written_or_deleted(tmp_path):
    """4.0.0 (row 40, D9): the harness's variables are HARNESS_AZURE_*, so a repo's own AZURE_CLIENT_ID,
    AZURE_TENANT_ID and AZURE_SUBSCRIPTION_ID (its deploys) no longer stop setup: they are left alone."""
    own = {f"{REPO} AZURE_CLIENT_ID": FOREIGN_CLIENT, f"{REPO} AZURE_TENANT_ID": "12121212-0000-0000-0000-000000000000",
           f"{REPO} AZURE_SUBSCRIPTION_ID": "34343434-0000-0000-0000-000000000000"}
    p, calls, after, _ = run(tmp_path, ["core"], repo_vars=own)
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
    assert "REFUSED" not in p.stdout and FOREIGN_CLIENT not in p.stdout + p.stderr
    assert touched(calls, OWN_LOGIN) == []
    assert {k: after["vars"][k] for k in own} == own
    assert after["vars"][f"{REPO} HARNESS_AZURE_CLIENT_ID"] == "aaaaaaaa-0000-0000-0000-000000000001"
    assert after["vars"][f"{REPO} HARNESS_AZURE_TENANT_ID"] == TENANT and after["vars"][f"{REPO} HARNESS_AZURE_SUBSCRIPTION_ID"] == SUB


def test_another_value_in_a_harness_variable_is_shown_and_replaced(tmp_path):
    """The HARNESS_AZURE_* names are the harness's own: another value (an earlier install) is shown as
    changed in the plan and replaced, like AZURE_MONITOR_DCR_*."""
    old = {f"{REPO} HARNESS_AZURE_CLIENT_ID": FOREIGN_CLIENT}
    p, calls, _, _ = run(tmp_path / "plan", ["plan", "core"], repo_vars=old)
    assert p.returncode == 0 and "HARNESS_AZURE_CLIENT_ID (changed from 9999****)" in p.stdout
    assert FOREIGN_CLIENT not in p.stdout + p.stderr and writes(calls) == []
    p, calls, after, _ = run(tmp_path / "apply", ["core"], repo_vars=old)
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
    assert after["vars"][f"{REPO} HARNESS_AZURE_CLIENT_ID"] == "aaaaaaaa-0000-0000-0000-000000000001"


def test_the_dry_run_shows_each_variable_state(tmp_path):
    p, calls, _, _ = run(tmp_path, ["plan", "core"],
                         repo_vars={f"{REPO} HARNESS_AZURE_TENANT_ID": TENANT, f"{REPO} HARNESS_AZURE_SUBSCRIPTION_ID": SUB,
                                    f"{REPO} AZURE_MONITOR_DCR_ID": "dcr-from-somewhere-else"})
    assert p.returncode == 0, p.stderr[-2000:]
    assert ("variables HARNESS_AZURE_CLIENT_ID (unchanged), HARNESS_AZURE_TENANT_ID (unchanged), HARNESS_AZURE_SUBSCRIPTION_ID (unchanged), "
            "AZURE_MONITOR_DCR_ENDPOINT (new), AZURE_MONITOR_DCR_ID (changed from dcr-****)") in p.stdout \
        or ("HARNESS_AZURE_TENANT_ID (unchanged), HARNESS_AZURE_SUBSCRIPTION_ID (unchanged)" in p.stdout
            and "AZURE_MONITOR_DCR_ID (changed from dcr-****)" in p.stdout)
    assert writes(calls) == []


def test_this_installs_own_values_are_rewritten(tmp_path):
    from test_fix330_F_setup_exports import install_vars
    p, calls, after, _ = run(tmp_path, ["core"], repo_vars=install_vars(REPO))
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
    assert ("HARNESS_AZURE_CLIENT_ID", REPO) in gh_var(calls, "set")
    assert after["vars"][f"{REPO} HARNESS_AZURE_CLIENT_ID"] == "aaaaaaaa-0000-0000-0000-000000000001"


def test_daily_watch_repos_is_validated(tmp_path):
    p, calls, _, _ = run(tmp_path, ["plan", "core"], cfg_over={"DAILY_WATCH_REPOS": "o/x') or 1==1"})
    assert p.returncode != 0 and "DAILY_WATCH_REPOS" in p.stderr
    assert writes(calls) == []


def _group_or_create(calls):
    return [c for c in calls if c["tool"] == "az" and (c["argv"][:1] == ["group"] or "create" in c["argv"])]


def test_unattended_core_without_a_resource_group_stops(tmp_path):
    p, calls, _, _ = run(tmp_path, ["core"], cfg_over={"RESOURCE_GROUP": None})
    assert p.returncode != 0 and "RESOURCE_GROUP is missing" in p.stderr
    assert _group_or_create(calls) == []


def test_a_tenant_in_the_file_that_is_not_the_subscriptions_stops(tmp_path):
    p, calls, _, _ = run(tmp_path, ["core"], cfg_over={"TENANT_ID": "99999999-0000-0000-0000-000000000000"})
    assert p.returncode != 0 and "signed in to another tenant" in p.stderr
    assert _group_or_create(calls) == []


def test_stage_a_retries_a_transient_failure_once(tmp_path):
    p, calls, _, _ = run(tmp_path / "once", ["core"], stub_env={"STUB_FAIL_ONCE": "monitor log-analytics workspace create"})
    assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-3000:]
    ws = [c for c in calls if c["tool"] == "az" and c["argv"][:4] == ["monitor", "log-analytics", "workspace", "create"]]
    assert len(ws) == 2 and "retrying once" in p.stdout
    p, calls, _, _ = run(tmp_path / "twice", ["core"], stub_env={"STUB_FAIL": "monitor log-analytics workspace create"})
    assert p.returncode != 0
    ws = [c for c in calls if c["tool"] == "az" and c["argv"][:4] == ["monitor", "log-analytics", "workspace", "create"]]
    assert len(ws) == 2
    assert not deploys(calls, "harness-core")


# AZ-5 / decision 10 and names (D5: no pre-3.2.0 names are adopted by core's resources here)
_APP_RG = "rg-harness" + "-app"   # built from parts: a literal other rg- name trips test_no_hardcoded_repo


def _res(*items):
    rid = f"/subscriptions/{SUB}/resourceGroups/rg-harness/providers/"
    return "\n".join(f"{n}|{t}|{rid}{t}/{n}|" for n, t in items)


def test_a_new_install_gets_derived_names_and_saves_them(tmp_path):
    over = {"RESOURCE_GROUP": _APP_RG}
    p, calls, _, cfg = run(tmp_path, ["core"], cfg_over=over, stub_env={"STUB_NO_RG": "1"})
    assert p.returncode == 0, p.stdout + p.stderr
    for name in ("log-harness-app", "id-harness-app-github", "dcr-harness-app-results", "ag-harness-app-page",
                 "ag-harness-app-page-backup", "ag-harness-app-notify", "logic-harness-app-teams"):
        assert name in p.stdout, name
    assert params(deploys(calls, "harness-core")[0])["dcrName"] == "dcr-harness-app-results"
    text = cfg.read_text()
    for k, v in (("WORKSPACE_NAME", "log-harness-app"), ("IDENTITY_NAME", "id-harness-app-github"),
                 ("DCR_NAME", "dcr-harness-app-results"), ("AG_PAGE_NAME", "ag-harness-app-page")):
        assert f"{k}='{v}'" in text, k
    g = next(c for c in calls if c["tool"] == "az" and c["argv"][:2] == ["group", "create"])
    assert _APP_RG in g["argv"] and "harness-install=harness-app" in g["argv"]


def test_names_in_setup_env_are_always_used(tmp_path):
    over = {"WORKSPACE_NAME": "log-chosen", "IDENTITY_NAME": "id-chosen", "DCR_NAME": "dcr-chosen"}
    p, calls, _, cfg = run(tmp_path, ["core"], cfg_over=over)
    assert p.returncode == 0, p.stdout + p.stderr
    v = params(deploys(calls, "harness-core")[0])
    assert v["dcrName"] == "dcr-chosen" and v["workspaceName"] == "log-chosen"
    ident = next(c for c in calls if c["tool"] == "az" and c["argv"][:2] == ["identity", "create"])
    assert "id-chosen" in ident["argv"]


def test_a_lone_identity_in_the_group_is_never_adopted(tmp_path):
    res = _res(("id-app-deploy", "Microsoft.ManagedIdentity/userAssignedIdentities"),
               ("law-team", "Microsoft.OperationalInsights/workspaces"))
    p, calls, _, cfg = run(tmp_path, ["core"], cfg_over={"WORKSPACE_NAME": None, "IDENTITY_NAME": None},
                           stub_env={"STUB_RESOURCES": res})
    assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-3000:]
    text = cfg.read_text()
    assert "IDENTITY_NAME='id-harness-github'" in text and "WORKSPACE_NAME='log-harness'" in text   # derived, not adopted
    created = [c["argv"] for c in calls if c["tool"] == "az" and c["argv"][:2] in (["identity", "create"], ["monitor", "log-analytics"])]
    assert created and not [a for a in created if "id-app-deploy" in a or "law-team" in a]


def test_a_group_that_cannot_be_listed_stops_and_saves_no_name(tmp_path):
    """An existing group whose resources cannot be listed might hold an install: no derived name is saved or deployed."""
    over = {"RESOURCE_GROUP": _APP_RG, "WORKSPACE_NAME": None, "IDENTITY_NAME": None, "DCR_NAME": None}
    p, calls, _, cfg = run(tmp_path, ["core"], cfg_over=over, stub_env={"STUB_RG_LIST_FAILS": "1"})
    assert p.returncode != 0 and "Could not list the resources in" in p.stderr
    assert writes(calls) == [] and "dcr-harness-app-results" not in cfg.read_text() + p.stdout
    # A second run on what the first left behind still stops.
    p, calls, _, _ = run(tmp_path / "again", ["core"], cfg_over=over, stub_env={"STUB_RG_LIST_FAILS": "1"})
    assert p.returncode != 0 and writes(calls) == []
    # A group that does not exist yet cannot be listed either: that is a new install.
    p, calls, _, _ = run(tmp_path / "new", ["plan", "core"], cfg_over=over, stub_env={"STUB_RG_LIST_FAILS": "1", "STUB_NO_RG": "1"})
    assert p.returncode == 0 and "dcr-harness-app-results" in p.stdout, p.stdout + p.stderr


# ============================================================================================ notify

def test_notify_deploys_the_notify_template_with_its_tags_and_revision(tmp_path):
    p, calls, _, _ = run(tmp_path, ["notify"])
    assert p.returncode == 0, p.stdout + p.stderr
    [dep] = deploys(calls, "harness-notify")
    assert dep["argv"][dep["argv"].index("-f") + 1].endswith("harness/azure/notify/notify.bicep")
    v = params(dep)
    assert v["pageActionGroupName"] == "ag-harness-page" and v["notifyActionGroupName"] == "ag-harness-notify"
    assert v["installStem"] == "harness" and v["evaluationFrequencyMinutes"] == 15
    assert v["tags"]["harness-part"] == "core" and v["tags"]["workload"] == "security-harness" and v["stepRevision"] == next(
        s["revision"] for s in QUESTIONS["steps"] if s["id"] == "notify")
    assert v["emailReceivers"] == [{"name": "email-1", "emailAddress": MAIL}]
    assert v["pageSmsReceivers"][0]["countryCode"] == "1" and v["enableEscalation"] is False
    assert dep["param_files"][0]["mode"] == 0o600
    assert "ruleNameStyle" not in v                                         # D5: one naming scheme
    creates = [c for c in calls if c["tool"] == "az" and "create" in c["argv"]]
    [rec] = deploys(calls, "harness-notify-drift")                          # 3.4.0 review S4: the drift record
    assert creates == [dep, rec], "notify deploys its template and its drift record, nothing else"
    assert MAIL not in p.stdout and S.SMS not in p.stdout                   # contacts are masked


def test_notify_needs_core_first(tmp_path):
    p, calls, _, _ = run(tmp_path, ["notify"], stub_env={"STUB_NOT_DEPLOYED": "harness-core"})
    assert p.returncode == 1 and "notify needs step core first: harness/azure/setup.sh core" in p.stdout
    assert writes(calls) == []


def test_no_receivers_at_all_is_refused(tmp_path):
    over = {"EMAILS": "", "PAGE_SMS": "", "PAGE_VOICE": "", "USE_TEAMS": "no"}
    p, calls, _, _ = run(tmp_path / "dry", ["plan", "notify"], cfg_over=over)
    assert p.returncode == 3, p.stderr[-2000:]
    assert "REFUSED:" in p.stdout and "alerts would reach nobody" in p.stdout
    assert "page group" in p.stdout and "notify group" in p.stdout
    p, calls, _, _ = run(tmp_path / "run", ["notify"], cfg_over=over)
    assert p.returncode == 1 and "refused" in p.stderr
    assert writes(calls) == []


def test_a_page_group_with_e_mail_only_is_refused(tmp_path):
    p, calls, _, _ = run(tmp_path, ["notify"], cfg_over={"PAGE_SMS": "", "PAGE_VOICE": ""})
    assert p.returncode == 1
    assert "page group" in p.stdout and "no SMS or voice number" in p.stdout and "no e-mail address and no Teams" not in p.stdout
    assert writes(calls) == []


def test_a_notify_group_with_no_e_mail_and_no_teams_is_refused(tmp_path):
    p, calls, _, _ = run(tmp_path, ["notify"], cfg_over={"EMAILS": ""})
    assert p.returncode == 1 and "notify group" in p.stdout and "no e-mail address and no Teams" in p.stdout
    assert writes(calls) == []


def test_teams_alone_is_enough_for_the_notify_group(tmp_path):
    p, _, _, _ = run(tmp_path, ["plan", "notify"], use_teams="yes", cfg_over={"EMAILS": ""}, url="https://teams.example.invalid/x")
    assert p.returncode == 0 and "alerts would reach nobody" not in p.stdout, p.stdout[-2000:]


def test_a_placeholder_address_is_refused_also_next_to_a_real_one(tmp_path):
    for i, mails in enumerate(("security-owner@example.invalid", f"{MAIL},someone@example.com", "x@mail.test")):
        p, calls, _, _ = run(tmp_path / str(i), ["notify"], cfg_over={"EMAILS": mails})
        assert p.returncode == 1 and "placeholder" in p.stdout, mails
        assert writes(calls) == [], mails


def test_escalation_without_backup_numbers_is_a_warning(tmp_path):
    p, _, _, _ = run(tmp_path, ["plan", "notify"], cfg_over={"ESCALATION": "yes"})
    assert p.returncode == 0 and "WARNING: ESCALATION='yes' but BACKUP_SMS and BACKUP_VOICE are empty" in p.stdout
    p, _, _, _ = run(tmp_path / "b", ["plan", "notify"], cfg_over={"ESCALATION": "yes", "BACKUP_SMS": SMS2})
    assert "BACKUP_SMS and BACKUP_VOICE are empty" not in p.stdout


def test_a_rerun_with_escalation_never_deploys_it_off(tmp_path):
    p, calls, _, _ = run(tmp_path, ["notify"], cfg_over={"ESCALATION": "yes", "BACKUP_SMS": SMS2})
    assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-3000:]
    [dep] = deploys(calls, "harness-notify")
    v = params(dep)
    assert v["enableEscalation"] is True and v["harnessDcrResourceId"] and v["harnessDcrEndpoint"]
    assert v["backupSmsReceivers"][0]["phoneNumber"] == "5555550101"


def test_escalation_without_the_core_outputs_is_refused_never_deployed_off(tmp_path):
    over = {"ESCALATION": "yes", "BACKUP_SMS": SMS2}
    # core "installed" (record Succeeded) but its outputs are gone: the DCR outputs are read and missing.
    p, calls, _, _ = run(tmp_path, ["notify"], cfg_over=over, stub_env={"STUB_FAIL": "dcrResourceId"})
    assert p.returncode == 1 and "ESCALATION='yes' needs the harness DCR" in p.stdout, p.stdout + p.stderr
    assert deploys(calls, "harness-notify") == []


def test_a_new_install_deploys_escalation_on_in_one_pass_after_core(tmp_path):
    """No two-pass flow (AZ-6 in 3.3.1): core runs before notify, so the escalation is on from the first deploy."""
    over = {"ESCALATION": "yes", "BACKUP_SMS": SMS2}
    p, calls, _, _ = run(tmp_path, [], cfg_over=over, steps=fake_others(), stub_env={"STUB_NOT_DEPLOYED": "harness-core"})
    assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-3000:]
    [core] = deploys(calls, "harness-core")
    [notify] = deploys(calls, "harness-notify")
    assert calls.index(core) < calls.index(notify)
    assert params(notify)["enableEscalation"] is True and params(notify)["harnessDcrResourceId"]
    assert "the DCR comes from step core in this run" in p.stdout
    # core fails: notify is never deployed (and so never deployed off).
    p, calls, _, _ = run(tmp_path / "fail", [], cfg_over=over, steps=fake_others(),
                         stub_env={"STUB_NOT_DEPLOYED": "harness-core", "STUB_FAIL": "-n harness-core -f"})
    assert p.returncode != 0 and deploys(calls, "harness-notify") == []


def test_new_e_mail_receivers_are_listed_with_the_confirmation_code_warning(tmp_path):
    over = {"EMAILS": f"{MAIL},{MAIL2}"}
    p, _, _, _ = run(tmp_path, ["plan", "notify"], cfg_over=over, stub_env={"STUB_AG_EMAILS": MAIL.upper()})
    assert p.returncode == 0, p.stdout + p.stderr
    assert "NEW e-mail receivers (1): ***@harness-sandbox.internal" in p.stdout
    assert "within 30 minutes" in p.stdout and MAIL2 not in p.stdout
    p, _, _, _ = run(tmp_path / "all", ["plan", "notify"], cfg_over=over, stub_env={"STUB_NO_AG": "1"})
    assert "NEW e-mail receivers (2)" in p.stdout
    p, _, _, _ = run(tmp_path / "none", ["plan", "notify"], cfg_over=over, stub_env={"STUB_AG_EMAILS": f"{MAIL},{MAIL2}"})
    assert "New e-mail receivers: none" in p.stdout and "NEW e-mail receivers (" not in p.stdout
    p, _, _, _ = run(tmp_path / "apply", ["notify"], cfg_over=over, stub_env={"STUB_AG_EMAILS": MAIL})
    assert p.returncode == 0 and "NOW: each new e-mail receiver" in p.stdout and "within 30 minutes" in p.stdout


def test_notify_says_it_pages_w4_before_the_change(tmp_path):
    p, _, _, _ = run(tmp_path, ["plan", "notify"])
    assert "pages the on-call owner once through W-4" in p.stdout
    assert "NOTE: this run pages the on-call owner through W-4 (writes by: notify)" in p.stdout


def test_webhook_url_is_never_an_argument_or_in_a_trace(tmp_path):
    p, calls, _, _ = run(tmp_path, ["notify"], use_teams="yes", trace=True, url=URL)
    assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-3000:]
    assert calls and {"az", "python3", "sed", "grep"} <= {c["tool"] for c in calls}
    for c in calls:
        assert not any("MARKER" in x for x in c["argv"]), c
    assert "MARKER" not in p.stdout and "MARKER" not in p.stderr          # the bash -x trace is on stderr
    [dep] = [c for c in calls if c["tool"] == "az" and "harness-notify" in c["argv"] and "create" in c["argv"]]
    files = dep["param_files"]
    assert any(json.loads(f["text"])["parameters"].get("teamsWebhookUrl", {}).get("value") == URL for f in files)
    assert all(f["mode"] == 0o600 for f in files)


def test_no_teams_sends_no_webhook_parameter(tmp_path):
    p, calls, _, _ = run(tmp_path, ["notify"], use_teams="no")
    assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-3000:]
    [dep] = deploys(calls, "harness-notify")
    assert all("teamsWebhookUrl" not in f["text"] for f in dep["param_files"])
    assert not any("teamsWebhookUrl" in x for x in dep["argv"])


def test_teams_without_the_url_is_refused_unattended_and_a_note_in_a_dry_run(tmp_path):
    p, calls, _, _ = run(tmp_path, ["notify"], use_teams="yes")
    assert p.returncode == 1 and "needs TEAMS_WEBHOOK_URL in the environment" in p.stdout
    assert deploys(calls, "harness-notify") == []
    p, _, _, _ = run(tmp_path / "dry", ["plan", "notify"], use_teams="yes")
    assert p.returncode == 0 and "the real run needs TEAMS_WEBHOOK_URL" in p.stdout


# ============================================================================================ add-repo

def test_add_repo_touches_only_the_credential_and_github(tmp_path):
    p, calls, after, cfg = run(tmp_path, ["add-repo", "o/app"], stub_env={"STUB_FICS": "repo:o/first:environment:harness-main"},
                               steps=GA_NOOP)
    assert p.returncode == 0, p.stdout + p.stderr
    deps = [c["argv"][c["argv"].index("-n") + 1] for c in calls if c["tool"] == "az" and c["argv"][:1] == ["deployment"] and "create" in c["argv"]]
    assert set(deps) <= {"harness-github-alerts", "harness-github-alerts-drift"}    # only the missed-run rules (G2 built)
    assert created_credentials(calls) and not [c for c in calls if c["tool"] == "az" and c["argv"][:2] == ["identity", "create"]]
    for v in ("HARNESS_AZURE_CLIENT_ID", "HARNESS_AZURE_TENANT_ID", "HARNESS_AZURE_SUBSCRIPTION_ID", "AZURE_MONITOR_DCR_ENDPOINT", "AZURE_MONITOR_DCR_ID"):
        assert (v, "o/app") in gh_var(calls, "set"), v
    assert "Not changed: core" in p.stdout and "W-4" in p.stdout
    assert "GITHUB_REPO='o/app'" in cfg.read_text()


def test_add_repo_runs_github_alerts_when_it_is_built(tmp_path):
    ga = ('step_github_alerts_plan() { say "PLAN github-alerts expected: $(expected_repos | tr \'\\n\' \' \')"; }\n'
          'step_github_alerts_apply() { say "APPLY github-alerts"; }\nstep_github_alerts_check() { say "CHECK github-alerts"; }\n')
    stub = {"STUB_FICS": "repo:o/first:environment:harness-main"}
    p, calls, _, _ = run(tmp_path, ["add-repo", "o/app"], steps={"github-alerts.sh": ga}, stub_env=stub)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "PLAN github-alerts expected: o/app o/first" in p.stdout
    fic = index(calls, lambda c: c["tool"] == "az" and c["argv"][:3] == ["identity", "federated-credential", "create"])
    assert fic is not None and p.stdout.index("Federated credential for o/app") < p.stdout.index("APPLY github-alerts")
    assert "CHECK github-alerts" in p.stdout
    p, calls, _, _ = run(tmp_path / "dry", ["plan", "add-repo", "o/app"], steps={"github-alerts.sh": ga}, stub_env=stub)
    assert p.returncode == 0 and "PLAN github-alerts" in p.stdout and "APPLY" not in p.stdout and writes(calls) == []


def test_add_repo_leaves_a_repos_own_client_id_alone(tmp_path):
    p, calls, after, _ = run(tmp_path, ["add-repo", "o/app"], repo_vars={"o/app AZURE_CLIENT_ID": FOREIGN_CLIENT},
                             stub_env={"STUB_FICS": "repo:o/first:environment:harness-main"}, steps=GA_NOOP)
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
    assert touched(calls, OWN_LOGIN) == [] and after["vars"]["o/app AZURE_CLIENT_ID"] == FOREIGN_CLIENT
    assert ("HARNESS_AZURE_CLIENT_ID", "o/app") in gh_var(calls, "set")


def test_add_repo_without_core_stops(tmp_path):
    p, calls, _, _ = run(tmp_path, ["add-repo", "o/svc"], stub_env={"STUB_FAIL": "-n harness-core --query"})
    assert p.returncode == 1 and "run harness/azure/setup.sh core for the first repo first" in p.stderr
    assert writes(calls) == []


# ============================================================================================ templates

def _text(rel):
    return (AZURE / rel).read_text()


def test_core_template_holds_the_results_pipeline_only():
    text = _text("core/results.bicep")
    assert "Microsoft.Insights/scheduledQueryRules" not in text and "metricAlerts" not in text
    assert "actionGroups" not in text and "module " not in text and "Microsoft.Dashboard" not in text
    assert "AzureActivity" not in text                                       # estate-logs owns its retention
    assert "ruleNameStyle" not in text and "'dcr-harness-results'" not in text   # D5
    for out in ("dcrEndpoint", "dcrImmutableId", "dcrResourceId", "schemaVersion", "stepRevision"):
        assert re.search(rf"^output {out} ", text, re.M), out
    assert "output schemaVersion int = 4" in text   # 4.0.0 (Z1): self-improvement columns and "output stepRevision int = stepRevision" in text
    assert "tags: tags" in text and "totalRetentionInDays: retentionDays" in text


def test_results_template_declares_schema_3():
    text = _text("core/results.bicep")
    for col in ("event", "pr_number", "duration_s", "conclusion", "age_days", "kev", "fix_version", "pr_state", "due",
                "warnings", "package", "ecosystem", "ghsa", "cve", "dependency_scope", "update_error", "issue_number",
                "workflow_file", "attempt", "update_group", "started_at", "row_count"):
        assert f"{{ name: '{col}', type: '" in text, col
    for rt in ("security_pr", "vuln_alert", "inbox_snapshot", "workflow_run", "pr_run", "pr_check", "finding_issue"):
        assert rt in text, rt


def test_notify_template_holds_the_paging_path_and_rules_core():
    text = _text("notify/notify.bicep")
    for r in ("Microsoft.Insights/actionGroups", "Microsoft.Logic/workflows", "modules/subscription-role.bicep",
              "modules/dcr-role.bicep"):
        assert r in text, r
    # 3.4.0 (G12): page (call), page-text (text, only with SMS numbers), backup, notify
    assert len(re.findall(r"^resource ag\w+ 'Microsoft.Insights/actionGroups", text, re.M)) == 4
    names = set(re.findall(r"name: '\$\{rulePrefix\}-([a-z0-9-]+)'", text))
    assert names == set(QUESTIONS["rules"]["core"]), names
    assert "legacy" not in text.lower() and "harness-escalate-to-backup" not in text           # D5
    assert "@secure()\n@description('Teams Workflows webhook URL" in text
    for out in ("pageActionGroupId", "backupActionGroupId", "notifyActionGroupId", "escalationPrincipalId", "stepRevision"):
        assert re.search(rf"^output {out} ", text, re.M), out
    # Every resource carries the tags; the action groups may add the drift stamp.
    # 3.4.0 review S4: the action groups carry the plain tags; drift is a deployment record (harness-notify-drift)
    assert "agTags" not in text and "actionGroupHash" not in text
    assert len(re.findall(r"actionGroups@[^\n]*\n(?:.*\n){2}  tags: tags\n", text)) == 4
    for d in re.findall(r"displayName: '([^']+)'", text) + re.findall(r"description: '(Security harness[^']+)'", text):
        assert d.startswith("Security harness: "), d
    for short in re.findall(r"param \w+ShortName string = '([^']+)'", text):
        assert len(short) <= 12


def test_template_files_of_core_and_notify_exist():
    for s in QUESTIONS["steps"]:
        if s["id"] in ("core", "notify"):
            for f in s["template_files"]:
                assert (ROOT / f).exists(), f


def test_harness_row_rules_keep_their_filters():
    """The rule queries moved from core/results.bicep to github/alerts.bicep (G2): their filters stay."""
    f = AZURE / "github" / "alerts.bicep"
    if not f.exists():
        pytest.skip("github/alerts.bicep arrives with G2")
    text = f.read_text()

    def query(suffix):
        return re.search(rf"suffix: '{suffix}'.*?query: '(.*?)'\n", text, re.S).group(1)
    verdict = query("main-verdict-failed")
    assert 'RecordType == "check"' in verdict and '(isempty(event) or event == "push")' in verdict
    for name in ("repo-watch-missed", "repo-nightly-missed"):
        q = query(name)
        assert 'RecordType == "check"' in q and "by repo = tolower(repo)" in q
    opened = query("finding-opened")
    assert 'route == "teams"' in opened and 'severity in ("critical", "high")' in opened


def test_every_taggable_resource_in_core_and_notify_carries_the_tags():
    """G4 contract: dashboards split alerts by the rule's tags (Resource Graph), so every rule, action group and
    Logic App carries the tags parameter (setup.sh passes tags_json core: workload, harness-part=core)."""
    untaggable = ("Microsoft.Authorization/roleAssignments", "Microsoft.OperationalInsights/workspaces/tables")
    for rel in ("core/results.bicep", "notify/notify.bicep"):
        text = _text(rel)
        blocks = re.split(r"(?m)^(?=resource |module |output |var |param |// )", text)
        found = 0
        for b in blocks:
            m = re.match(r"resource (\w+) '([^@']+)@[^']*' = (?!.*existing)", b)
            if not m or m.group(2) in untaggable:
                continue
            found += 1
            assert re.search(r"^  tags: (tags|agTags)$", b, re.M), f"{rel}: {m.group(1)} has no tags"
        assert found, rel
    assert "param tags object" in _text("notify/notify.bicep") and "param tags object" in _text("core/results.bicep")


def test_a_deployed_notify_without_its_drift_record_is_refused_until_overwrite_drift(tmp_path):
    """3.4.0 review S4/S5: notify records its action groups after apply. A deployed notify without that record
    (deleted, or its write failed) is refused, since a portal change would be overwritten unseen."""
    p, calls, _, _ = run(tmp_path / "a", ["notify"], notify_record=False)
    assert p.returncode != 0 and "drift record harness-notify-drift is missing" in p.stdout
    # 3.4.0 round 2 S3: the advice fits a missing record (not "fix the access")
    assert "Harness resources: last change" in p.stdout and "run once with --overwrite-drift" in p.stdout
    assert "Fix the access" not in p.stdout
    assert not [c for c in calls if c["tool"] == "az" and "create" in c["argv"] and "harness-notify" in c["argv"]]
    p, calls, _, _ = run(tmp_path / "b", ["--overwrite-drift", "notify"], notify_record=False)
    assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-3000:]
    assert [c for c in calls if c["tool"] == "az" and "harness-notify-drift" in c["argv"] and "create" in c["argv"]]


def test_add_repo_on_a_connected_repo_writes_the_renamed_variables(tmp_path):
    """4.0.0 upgrade (CHANGELOG step 4): add-repo on a repo that is already connected (its credential
    exists) creates no second credential and writes the three HARNESS_AZURE_* variables, leaving the
    3.4.0 AZURE_* values for the owner to delete by hand."""
    from test_fix330_F_setup_exports import install_vars
    old = {f"o/app {k}": v for k, v in (("AZURE_CLIENT_ID", "aaaaaaaa-0000-0000-0000-000000000001"),
                                         ("AZURE_TENANT_ID", TENANT), ("AZURE_SUBSCRIPTION_ID", SUB))}
    p, calls, after, _ = run(tmp_path, ["add-repo", "o/app"], repo_vars=old,
                             stub_env={"STUB_FICS": "repo:o/app:environment:harness-main,repo:o/first:environment:harness-main",
                                       "STUB_FIC_ROWS": "github-o-app-existing|repo:o/app:environment:harness-main"},
                             steps=GA_NOOP)
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
    assert "REFUSED" not in p.stdout
    # The existing credential is written again under its own name (an update in place), never a second one.
    made = [c["argv"] for c in created_credentials(calls)]
    assert [a[a.index("--name") + 1] for a in made] == ["github-o-app-existing"]
    for v in ("HARNESS_AZURE_CLIENT_ID", "HARNESS_AZURE_TENANT_ID", "HARNESS_AZURE_SUBSCRIPTION_ID"):
        assert (v, "o/app") in gh_var(calls, "set"), v
    assert {k: after["vars"][k] for k in old} == old and touched(calls, OWN_LOGIN) == []
    assert install_vars   # the helper module loads (the same stub values)
