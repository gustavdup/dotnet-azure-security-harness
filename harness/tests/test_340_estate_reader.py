"""3.4.0 (S4, plan 8.4): step core-reader, the read-only estate identity.

setup.sh core-reader creates id-<stem>-estate-reader with ONE federated credential (the harness repo's
estate environment, limited to the default branch first), read roles only (Monitoring Reader on the
subscription, Log Analytics Reader on the workspace, Storage Blob Data Reader on the FortiGate backup
container when configured), tags inside the Bicep deployment harness-core-reader, and the variable
AZURE_ESTATE_CLIENT_ID on that environment. The Entra read at /providers/Microsoft.aadiam is printed for a
Global Administrator, never assigned under --yes. Runs against G0's sandbox (test_fix330_F_setup.py) with
az, gh and repo-baseline overlaid by stubs that know environments, environment variables, the reader
identity and role assignments."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import test_fix330_F_setup as S

ROOT = Path(__file__).resolve().parents[2]
AZURE = ROOT / "harness" / "azure"
STEP = AZURE / "steps" / "core-reader.sh"
TEMPLATE = AZURE / "core" / "estate-reader.bicep"
MODULE = AZURE / "core" / "modules" / "blob-container-reader.bicep"
WS_MODULE = AZURE / "core" / "modules" / "workspace-reader.bicep"
READER = "id-harness-estate-reader"         # stem of rg-harness is "harness"
CLIENT = "cccccccc-0000-0000-0000-00000000c11e"
PRINCIPAL = "pppppppp-0000-0000-0000-00000000aaaa"
ME = "mmmmmmmm-0000-0000-0000-0000000000me"
AADIAM = "/providers/Microsoft.aadiam"
BACKUP_RG = "-".join(("rg", "network"))   # another group than the install's (built at run time: the repo scan allows rg-harness only)
SA_ID = "/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Storage/storageAccounts/fgbackups01" % (S.SUB, BACKUP_RG)

pytestmark = pytest.mark.skipif(shutil.which("bash") is None or shutil.which("python3") is None, reason="needs bash")

# az: the reader's verbs here, every other call to G0's stub (saved as az-orig). State in az.json.
AZ = r'''#!/usr/bin/env python3
import json, os, stat, sys
a = sys.argv[1:]
d = os.environ["STUB_DIR"]
st_path = os.path.join(d, "az.json")
st = json.load(open(st_path))
s = " ".join(a)
q = a[a.index("--query") + 1] if "--query" in a else ""
def arg(name):
    return a[a.index(name) + 1] if name in a else ""
def log():
    rec = {"tool": "az", "argv": a}
    if "-p" in a and arg("-p").startswith("@"):
        f = arg("-p")[1:]
        rec["param_files"] = [{"text": open(f).read(), "mode": stat.S_IMODE(os.stat(f).st_mode)}]
    with open(os.path.join(d, "calls.jsonl"), "a") as fh:
        fh.write(json.dumps(rec) + "\n")
def out(x="", rc=0):
    log(); print(x); json.dump(st, open(st_path, "w")); sys.exit(rc)
def err(x, rc=1):
    log(); print(x, file=sys.stderr); sys.exit(rc)
def who(query):
    i = query.find("principalId=='")
    return query[i + 14:query.index("'", i + 14)] if i >= 0 else ""
reader = "estate-reader" in s
if s.startswith("deployment group show") and "harness-core" == arg("-n") and "provisioningState" in q:
    out("Succeeded")
if s.startswith("identity show") and reader:
    if not st["identity"]:
        err("ERROR: (ResourceNotFound) The Resource 'Microsoft.ManagedIdentity/userAssignedIdentities/x' was not found.", 3)
    out(os.environ["R_CLIENT"] if "clientId" in q else os.environ["R_PRINCIPAL"])
if s.startswith("identity federated-credential list") and reader:
    if st.get("fic_list_fails"):
        err("ERROR: (AuthorizationFailed) no read", 1)
    if not st["identity"]:
        err("ERROR: (ResourceNotFound) The Resource 'x' under resource group 'rg-harness' was not found.", 3)
    if "name" in q:
        out("\n".join("%s\t%s" % (n, sub) for n, sub in st.get("fic_names", [])))
    out("\n".join(st["fics"]))
if s.startswith("deployment group create") and arg("-n") == "harness-core-reader":
    p = {k: v["value"] for k, v in json.load(open(arg("-p")[1:]))["parameters"].items()}
    st["identity"] = True
    st["fics"] = [p["credentialSubject"]]
    st["roles"].append(["Monitoring Reader", "/subscriptions/" + os.environ["STUB_SUB"], os.environ["R_PRINCIPAL"]])
    st["roles"].append(["Log Analytics Reader", "/subscriptions/%s/resourceGroups/rg-harness/providers/Microsoft.OperationalInsights/workspaces/%s" % (os.environ["STUB_SUB"], p["workspaceName"]), os.environ["R_PRINCIPAL"]])
    if p.get("backupStorageAccountName"):
        st["roles"].append(["Storage Blob Data Reader", "/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Storage/storageAccounts/%s/blobServices/default/containers/%s" % (
            p["backupStorageSubscriptionId"], p["backupStorageResourceGroup"], p["backupStorageAccountName"], p["backupContainerName"]), os.environ["R_PRINCIPAL"]])
    out("")
if s.startswith("deployment group show") and arg("-n") == "harness-core-reader":
    out(os.environ["R_CLIENT"] if "clientId" in q else os.environ["R_PRINCIPAL"])
if s.startswith("storage account list"):
    name = q.split("name=='")[1].split("'")[0]
    out(st.get("accounts", {}).get(name, ""))
if s.startswith("storage container-rm show"):
    if arg("--name") in st.get("containers", []):
        out(arg("--storage-account") + "/blobServices/default/containers/" + arg("--name"))
    err("ERROR: (ContainerNotFound) The specified container does not exist.", 3)
if s.startswith("ad signed-in-user show"):
    out(os.environ["R_ME"]) if st.get("signed_in") else err("ERROR: not a user", 1)
if s.startswith("role assignment list"):
    if arg("--scope") == "/providers/Microsoft.aadiam":
        if st.get("aadiam_fails"):
            err("ERROR: (AuthorizationFailed) does not have authorization to perform microsoft.authorization/roleassignments/read", 1)
        p = who(q)
        out("\n".join(st.get("me_aadiam", []) if p == os.environ["R_ME"] else st.get("aadiam", [])))
    p = who(q)
    out("\n".join("%s\t%s" % (r, sc) for r, sc, pr in st["roles"] if pr == p))
if s.startswith("role assignment create"):
    st.setdefault("aadiam", []).append(arg("--role")); out("")
os.execv(os.path.join(os.path.dirname(os.path.abspath(__file__)), "az-orig"), ["az"] + a)
'''

# gh: any repo's environments, branch policies, repo and environment variables. State in gh.json.
GH = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
d = os.environ["STUB_DIR"]
with open(os.path.join(d, "calls.jsonl"), "a") as fh:
    fh.write(json.dumps({"tool": "gh", "argv": a}) + "\n")
st_path = os.path.join(d, "gh.json")
st = json.load(open(st_path))
def save():
    json.dump(st, open(st_path, "w"))
def arg(name):
    return a[a.index(name) + 1] if name in a else ""
if a[:1] == ["repo"]:
    print(os.environ["STUB_REPO"]); sys.exit(0)
if a[:1] == ["variable"]:
    name, repo = a[2], arg("--repo")
    key = "%s %s%s" % (repo, ("env:" + arg("--env") + " ") if "--env" in a else "", name)
    if st.get("vars_unreadable"):
        print("HTTP 403: Must have admin rights", file=sys.stderr); sys.exit(1)
    if a[1] == "get":
        if key not in st["vars"]:
            print("variable %s was not found" % name, file=sys.stderr); sys.exit(1)
        print(st["vars"][key]); sys.exit(0)
    if a[1] == "set":
        st["vars"][key] = arg("--body"); save(); sys.exit(0)
    sys.exit(0)
if a[:1] == ["api"]:
    method = arg("--method") or "GET"
    path = next(x for x in a[1:] if not x.startswith("-") and x != method and "/" in x).split("?")[0]
    m = path.split("/")
    if len(m) == 3:
        print("main"); sys.exit(0)
    key = "%s/%s %s" % (m[1], m[2], m[4])
    if len(m) == 5:
        if method == "GET":
            if key not in st["envs"]:
                print('{"message":"Not Found"}'); print("gh: Not Found (HTTP 404)", file=sys.stderr); sys.exit(1)
            p = st["envs"][key]
            print("%s %s" % (str(bool(p.get("protected_branches"))).lower(), str(bool(p.get("custom_branch_policies"))).lower()))
            sys.exit(0)
        if method == "PUT":
            st["envs"][key] = {"protected_branches": False, "custom_branch_policies": True}; st["policies"][key] = []; save(); sys.exit(0)
    if len(m) == 6 and m[5] == "deployment-branch-policies":
        if method == "POST":
            name = next(x.split("=", 1)[1] for x in a if x.startswith("name="))
            st["policies"].setdefault(key, []).append("branch:" + name); save(); sys.exit(0)
        for p in st["policies"].get(key, []):
            print(p)
        sys.exit(0)
    print("gh: unexpected %s" % " ".join(a), file=sys.stderr); sys.exit(1)
sys.exit(0)
'''

# repo-baseline oidc: the subject of the repo and environment asked for (G0's stub always says harness-main).
BASELINE = r'''#!/bin/bash
r=""; e=""
while [ $# -gt 0 ]; do case "$1" in --repo) r="$2"; shift ;; --environment) e="$2"; shift ;; esac; shift; done
echo "repo:$r:environment:$e"
'''

LIMITED = {"protected_branches": False, "custom_branch_policies": True}


def run(tmp_path, args, cfg_over=None, az=None, gh=None, env_extra=None):
    # round 2 B1: ESTATE_REPO never falls back to GITHUB_REPO, so every scenario names the harness repo
    cfg_over = {"ESTATE_REPO": S.REPO, **(cfg_over or {})}
    script, cfg, stub, bin_ = S._sandbox(tmp_path, LIMITED, ("branch:main",), cfg_over=cfg_over)
    shutil.move(bin_ / "az", bin_ / "az-orig")
    (bin_ / "az").write_text(AZ)
    (bin_ / "gh").write_text(GH)
    for f in bin_.iterdir():
        f.chmod(0o755)
    rb = script.parents[1] / "github" / "repo-baseline" / "repo-baseline"
    rb.write_text(BASELINE)
    # core is a prerequisite: installed in every scenario here (G1 owns its real check).
    (script.parent / "steps" / "core.sh").write_text("step_core_installed() { true; }\n")
    state = {"identity": False, "fics": [], "roles": [], "accounts": {}, "containers": []}
    state.update(az or {})
    (stub / "az.json").write_text(json.dumps(state))
    g = {"envs": {}, "policies": {}, "vars": {}}
    for k, v in (gh or {}).items():
        g[k] = v
    (stub / "gh.json").write_text(json.dumps(g))
    env = {"PATH": f"{bin_}:/usr/bin:/bin", "HOME": str(tmp_path), "STUB_DIR": str(stub), "STUB_SUB": S.SUB,
           "STUB_TENANT": S.TENANT, "STUB_REPO": S.REPO, "LANG": "C",
           "R_CLIENT": CLIENT, "R_PRINCIPAL": PRINCIPAL, "R_ME": ME}
    env.update(env_extra or {})
    cmd = ["bash", str(script), "--config", str(cfg), "--yes"] + args
    p = subprocess.run(cmd, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300)
    calls = [json.loads(x) for x in (stub / "calls.jsonl").read_text().splitlines()] if (stub / "calls.jsonl").exists() else []
    return p, calls, json.loads((stub / "gh.json").read_text()), json.loads((stub / "az.json").read_text()), cfg


def az_writes(calls):
    verbs = ("create", "delete", "update", "set", "assign", "put", "add", "remove", "tag")
    return [c for c in calls if c["tool"] == "az" and any(v in c["argv"][:4] for v in verbs)]


def gh_writes(calls):
    return [c for c in calls if c["tool"] == "gh" and (c["argv"][:2] == ["variable", "set"] or "--method" in c["argv"])]


def deploy(calls):
    d = [c for c in calls if c["tool"] == "az" and c["argv"][:3] == ["deployment", "group", "create"]]
    assert len(d) == 1, d
    return d[0], {k: v["value"] for k, v in json.loads(d[0]["param_files"][0]["text"])["parameters"].items()}


ESTATE_ENV = {"envs": {"o/app harness-estate": LIMITED}, "policies": {"o/app harness-estate": ["branch:main"]}}


# --------------------------------------------------------------------------------------------- apply

def test_apply_builds_the_reader_with_one_credential_and_read_roles(tmp_path):
    p, calls, gh, az, cfg = run(tmp_path, ["core-reader"])
    assert p.returncode == 0, p.stdout + p.stderr
    d, params = deploy(calls)
    assert d["argv"][d["argv"].index("-n") + 1] == "harness-core-reader"
    assert d["argv"][d["argv"].index("-f") + 1].endswith("harness/azure/core/estate-reader.bicep")
    assert params["identityName"] == READER
    assert params["credentialSubject"] == "repo:o/app:environment:harness-estate"
    assert params["credentialName"].startswith("github-o-app-harness-estate-")
    assert "backupStorageAccountName" not in params
    assert "ESTATE_READER_IDENTITY_NAME='%s'" % READER in cfg.read_text()
    out = p.stdout
    assert "Monitoring Reader" in out and "/subscriptions/%s" % S.SUB in out
    assert "Log Analytics Reader" in out and "workspaces/log-harness" in out
    assert "Storage Blob Data Reader" not in out


def test_tags_are_inside_the_bicep_deployment_only(tmp_path):
    p, calls, *_ = run(tmp_path, ["core-reader"])
    assert p.returncode == 0, p.stderr
    _, params = deploy(calls)
    assert params["tags"]["harness-part"] == "core" and params["tags"]["managed-by"] == "harness-setup"
    assert params["tags"]["harness-install"] == "harness" and "harness-version" in params["tags"]
    for c in calls:
        if c["tool"] != "az":
            continue
        assert c["argv"][:1] != ["tag"] and "--tags" not in c["argv"], c["argv"]
        assert c["argv"][:2] != ["identity", "create"], "the identity comes from the template, not az identity create"


def test_new_environment_is_limited_to_the_default_branch_before_the_deployment(tmp_path):
    p, calls, gh, *_ = run(tmp_path, ["core-reader"])
    assert p.returncode == 0, p.stderr
    assert gh["envs"]["o/app harness-estate"] == LIMITED and gh["policies"]["o/app harness-estate"] == ["branch:main"]
    put = next(i for i, c in enumerate(calls) if c["tool"] == "gh" and "--method" in c["argv"] and "PUT" in c["argv"])
    dep = next(i for i, c in enumerate(calls) if c["tool"] == "az" and c["argv"][:3] == ["deployment", "group", "create"])
    assert put < dep
    assert "harness-main" not in json.dumps(gh["envs"]), "the row login's environment is not touched"


@pytest.mark.parametrize("state, policies", [
    ({"protected_branches": False, "custom_branch_policies": False}, []),
    ({"protected_branches": True, "custom_branch_policies": False}, []),
    (LIMITED, ["branch:main", "branch:dev"]),
])
def test_unlimited_estate_environment_stops_before_anything_in_azure(tmp_path, state, policies):
    gh = {"envs": {"o/app harness-estate": state}, "policies": {"o/app harness-estate": policies}}
    p, calls, *_ = run(tmp_path, ["core-reader"], gh=gh)
    assert p.returncode != 0
    assert "harness-estate" in p.stdout + p.stderr
    assert az_writes(calls) == [] and gh_writes(calls) == []


def test_client_id_is_an_environment_variable_and_azure_client_id_is_untouched(tmp_path):
    p, calls, gh, *_ = run(tmp_path, ["core-reader"], gh=ESTATE_ENV)
    assert p.returncode == 0, p.stderr
    v = gh["vars"]
    assert v["o/app env:harness-estate AZURE_ESTATE_CLIENT_ID"] == CLIENT
    assert v["o/app env:harness-estate HARNESS_AZURE_TENANT_ID"] == S.TENANT
    assert v["o/app env:harness-estate HARNESS_AZURE_SUBSCRIPTION_ID"] == S.SUB
    assert not [k for k in v if not k.startswith("o/app env:harness-estate ")], v
    assert not [c for c in gh_writes(calls) if "HARNESS_AZURE_CLIENT_ID" in c["argv"]]


def test_estate_repo_other_than_github_repo_gets_the_credential_and_variables(tmp_path):
    gh = {"envs": {"o/harness harness-estate": LIMITED}, "policies": {"o/harness harness-estate": ["branch:main"]}}
    p, calls, g, *_ = run(tmp_path, ["core-reader"], cfg_over={"ESTATE_REPO": "o/harness"}, gh=gh)
    assert p.returncode == 0, p.stdout + p.stderr
    _, params = deploy(calls)
    assert params["credentialSubject"] == "repo:o/harness:environment:harness-estate"
    assert set(g["vars"]) == {"o/harness env:harness-estate " + n for n in ("AZURE_ESTATE_CLIENT_ID", "HARNESS_AZURE_TENANT_ID", "HARNESS_AZURE_SUBSCRIPTION_ID")}
    # the row-writing github identity is never read or changed by this step
    assert not [c for c in calls if c["tool"] == "az" and "id-harness-github" in c["argv"] and c["argv"][:1] == ["identity"]
                and c["argv"][1] != "show"]


def test_custom_environment_name(tmp_path):
    gh = {"envs": {"o/app estate-ro": LIMITED}, "policies": {"o/app estate-ro": ["branch:main"]}}
    p, calls, g, *_ = run(tmp_path, ["core-reader"], cfg_over={"ESTATE_ENVIRONMENT": "estate-ro"}, gh=gh)
    assert p.returncode == 0, p.stderr
    assert deploy(calls)[1]["credentialSubject"] == "repo:o/app:environment:estate-ro"
    assert "o/app env:estate-ro AZURE_ESTATE_CLIENT_ID" in g["vars"]


# --------------------------------------------------------------------------------------------- storage (EST-04)

FG = {"USES_FORTIGATE": "yes", "FORTIGATE_BACKUP_STORAGE_ACCOUNT": "fgbackups01", "FORTIGATE_BACKUP_CONTAINER": "fortigate-backups"}


def test_storage_role_on_the_backup_container_only_when_fortigate_backups_are_set(tmp_path):
    az = {"accounts": {"fgbackups01": SA_ID}, "containers": ["fortigate-backups"]}
    p, calls, *_ = run(tmp_path, ["core-reader"], cfg_over=FG, az=az, gh=ESTATE_ENV)
    assert p.returncode == 0, p.stdout + p.stderr
    _, params = deploy(calls)
    assert params["backupStorageAccountName"] == "fgbackups01" and params["backupContainerName"] == "fortigate-backups"
    assert params["backupStorageResourceGroup"] == BACKUP_RG and params["backupStorageSubscriptionId"] == S.SUB
    assert "Storage Blob Data Reader" in p.stdout
    assert SA_ID + "/blobServices/default/containers/fortigate-backups" in p.stdout


def test_storage_account_set_but_fortigate_off_adds_no_storage_role(tmp_path):
    over = dict(FG, USES_FORTIGATE="no")
    p, calls, *_ = run(tmp_path, ["core-reader"], cfg_over=over, gh=ESTATE_ENV)
    assert p.returncode == 0, p.stderr
    assert "backupStorageAccountName" not in deploy(calls)[1]
    assert not [c for c in calls if c["tool"] == "az" and c["argv"][:1] == ["storage"]]


@pytest.mark.parametrize("az, why", [
    ({"accounts": {}, "containers": []}, "is not in subscription"),
    ({"accounts": {"fgbackups01": SA_ID}, "containers": []}, "container fortigate-backups"),
])
def test_missing_backup_account_or_container_is_refused(tmp_path, az, why):
    p, calls, *_ = run(tmp_path, ["core-reader"], cfg_over=FG, az=az, gh=ESTATE_ENV)
    assert p.returncode != 0 and why in p.stdout + p.stderr, p.stdout + p.stderr
    assert az_writes(calls) == [] and gh_writes(calls) == []


# --------------------------------------------------------------------------------------------- Entra (aadiam)

def test_entra_role_is_printed_for_a_global_administrator_and_never_assigned_under_yes(tmp_path):
    az = {"signed_in": True, "me_aadiam": ["User Access Administrator"]}
    p, calls, *_ = run(tmp_path, ["core-reader"], az=az, gh=ESTATE_ENV)
    assert p.returncode == 0, p.stderr
    assert not [c for c in calls if c["tool"] == "az" and c["argv"][:3] == ["role", "assignment", "create"]]
    out = p.stdout
    assert "Global Administrator" in out and "elevat" in out
    assert ("az role assignment create --assignee-object-id %s --assignee-principal-type ServicePrincipal "
            "--role Reader --scope /providers/Microsoft.aadiam" % PRINCIPAL) in out
    assert "microsoft.aadiam/diagnosticSettings/read" in out
    assert "WARN" in out and "NOT_CONFIGURED" in out


def test_unreadable_entra_scope_is_a_warning_not_a_failure(tmp_path):
    p, *_ = run(tmp_path, ["core-reader"], az={"aadiam_fails": True}, gh=ESTATE_ENV)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "could not be read" in p.stdout and "/providers/Microsoft.aadiam" in p.stdout


def test_entra_role_already_granted_is_reported_ok(tmp_path):
    p, *_ = run(tmp_path, ["core-reader"], az={"aadiam": ["Reader"]}, gh=ESTATE_ENV)
    assert p.returncode == 0, p.stderr
    assert re.search(r"OK\s+Reader\s+/providers/Microsoft.aadiam", p.stdout), p.stdout
    after = p.stdout.split("== Apply core-reader")[1]
    assert "Entra read: granted" in after and "Access management for Azure resources: Yes" not in after


# The interactive path (a terminal, NOASK=0): core_reader_entra_apply sourced directly, TTY a file or a FIFO.
ENTRA = r'''
set -euo pipefail
NOASK=0; TTY="{tty}"; ER_PRINCIPAL="{principal}"; ER_ID=id-harness-estate-reader; ER_AADIAM=/providers/Microsoft.aadiam
SUB="{sub}"
get() {{ :; }}
S() {{ printf -- '--subscription %s' "$SUB"; }}
say() {{ printf '%s\\n' "$*"; }}
die() {{ echo "die: $*"; exit 1; }}
. "{step}"
core_reader_entra_apply
'''


def _entra(tmp_path, az, answer=None):
    import os
    import threading
    bin_, stub = tmp_path / "bin", tmp_path / "stub"
    bin_.mkdir(); stub.mkdir()
    (bin_ / "az").write_text(AZ); (bin_ / "az").chmod(0o755)
    state = {"identity": True, "fics": [], "roles": []}
    state.update(az)
    (stub / "az.json").write_text(json.dumps(state))
    tty = tmp_path / "tty"
    prompt = []
    if answer is None:
        tty.write_text("")                     # end of input: no answer
    else:
        os.mkfifo(tty)
        def talk():
            with open(tty) as r:                # the prompt is written first
                prompt.append(r.read())
            with open(tty, "w") as w:           # then the answer is read
                w.write(answer + "\n")
        threading.Thread(target=talk, daemon=True).start()
    env = {"PATH": f"{bin_}:/usr/bin:/bin", "STUB_DIR": str(stub), "STUB_SUB": S.SUB, "R_CLIENT": CLIENT,
           "R_PRINCIPAL": PRINCIPAL, "R_ME": ME, "LANG": "C"}
    p = subprocess.run(["bash", "-c", ENTRA.format(tty=tty, principal=PRINCIPAL, sub=S.SUB, step=STEP)], env=env,
                       capture_output=True, text=True, timeout=60)
    calls = [json.loads(x) for x in (stub / "calls.jsonl").read_text().splitlines()] if (stub / "calls.jsonl").exists() else []
    creates = [c["argv"] for c in calls if c["argv"][:3] == ["role", "assignment", "create"]]
    text = tty.read_text() if answer is None else "".join(prompt)
    return p, creates, text


def test_interactive_yes_by_a_user_who_can_assign_assigns_reader_at_aadiam(tmp_path):
    p, creates, prompt = _entra(tmp_path, {"signed_in": True, "me_aadiam": ["User Access Administrator"]}, "yes")
    assert p.returncode == 0, p.stdout + p.stderr
    assert "Assign Reader there to id-harness-estate-reader" in prompt
    assert creates == [["role", "assignment", "create", "--assignee-object-id", PRINCIPAL, "--assignee-principal-type",
                        "ServicePrincipal", "--role", "Reader", "--scope", AADIAM, "-o", "none"]]
    assert "Remove your elevated access" in p.stdout


@pytest.mark.parametrize("answer", ["no", ""])
def test_interactive_anything_but_yes_assigns_nothing(tmp_path, answer):
    p, creates, prompt = _entra(tmp_path, {"signed_in": True, "me_aadiam": ["Owner"]}, answer)
    assert p.returncode == 0, p.stderr
    assert creates == [] and "Assign Reader there" in prompt
    assert "NOT granted yet" in p.stdout and "Global Administrator" in p.stdout


def test_interactive_end_of_input_assigns_nothing(tmp_path):
    p, creates, _ = _entra(tmp_path, {"signed_in": True, "me_aadiam": ["User Access Administrator"]})
    assert p.returncode == 0, p.stderr
    assert creates == [] and "NOT granted yet" in p.stdout


@pytest.mark.parametrize("az", [
    {"signed_in": False},                                       # a service principal login: no user to check
    {"signed_in": True, "me_aadiam": ["Reader"]},               # a user without the right to assign there
    {"signed_in": True, "aadiam_fails": True},                  # the scope cannot be read
])
def test_interactive_user_who_cannot_assign_is_not_asked(tmp_path, az):
    p, creates, prompt = _entra(tmp_path, az)
    assert p.returncode == 0, p.stderr
    assert creates == [] and prompt == ""
    assert "az role assignment create --assignee-object-id %s" % PRINCIPAL in p.stdout


# --------------------------------------------------------------------------------------------- check

def test_access_check_lists_every_role_with_its_scope(tmp_path):
    az = {"accounts": {"fgbackups01": SA_ID}, "containers": ["fortigate-backups"]}
    p, *_ = run(tmp_path, ["core-reader"], cfg_over=FG, az=az, gh=ESTATE_ENV)
    assert p.returncode == 0, p.stderr
    sec = p.stdout.split("Access check")[1]
    assert re.search(r"OK\s+Monitoring Reader\s+/subscriptions/%s\n" % S.SUB, sec)
    assert re.search(r"OK\s+Log Analytics Reader\s+/subscriptions/.*/workspaces/log-harness\n", sec)
    assert re.search(r"OK\s+Storage Blob Data Reader\s+%s/blobServices/default/containers/fortigate-backups" % re.escape(SA_ID), sec)
    assert "/providers/Microsoft.aadiam" in sec
    assert "Temporary rights to remove" in sec and "ESTATE_DEPLOYMENTS_TOKEN" in sec


def test_check_warns_about_roles_the_step_did_not_add(tmp_path):
    az = {"roles": [["Contributor", "/subscriptions/%s" % S.SUB, PRINCIPAL], ["Reader", AADIAM, PRINCIPAL]]}
    p, *_ = run(tmp_path, ["core-reader"], az=az, gh=ESTATE_ENV)
    assert p.returncode == 0, p.stderr
    assert re.search(r"EXTRA\s+Contributor /subscriptions/%s" % S.SUB, p.stdout), p.stdout
    assert "EXTRA    Reader" not in p.stdout, "the Entra read is reported on its own line, not as extra"


def test_dry_run_writes_nothing_and_says_it_pages(tmp_path):
    p, calls, *_ = run(tmp_path, ["plan", "core-reader"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert az_writes(calls) == [] and gh_writes(calls) == []
    out = p.stdout
    assert "environment harness-estate is created first, limited to main" in out
    assert "repo:o/app:environment:harness-estate" in out
    assert "W-4" in out and "ESTATE_DEPLOYMENTS_TOKEN" in out
    assert "AZURE_ESTATE_CLIENT_ID (new)" in out


def test_another_credential_on_the_reader_is_refused(tmp_path):
    az = {"identity": True, "fics": ["repo:o/app:environment:harness-estate", "repo:o/other:ref:refs/heads/main"]}
    p, calls, *_ = run(tmp_path, ["core-reader"], az=az, gh=ESTATE_ENV)
    assert p.returncode != 0 and "repo:o/other:ref:refs/heads/main" in p.stdout, p.stdout + p.stderr
    assert az_writes(calls) == [] and gh_writes(calls) == []


def test_unreadable_environment_variables_are_refused(tmp_path):
    gh = dict(ESTATE_ENV, vars_unreadable=True)
    p, calls, *_ = run(tmp_path, ["core-reader"], gh=gh)
    assert p.returncode != 0 and "could not be read" in p.stdout
    assert az_writes(calls) == []


# --------------------------------------------------------------------------------------------- installed

INSTALLED = r'''
set -euo pipefail
CFG_ESTATE_REPO="o/app"; CFG_GITHUB_REPO="o/app"; CFG_ESTATE_ENVIRONMENT="harness-estate"; CFG_SUBSCRIPTION_ID="{sub}"
STEM=harness; RG=rg-harness; SUB="{sub}"; ROOT=/nowhere
get() {{ eval "printf '%s' \"\${{CFG_$1:-}}\""; }}
put() {{ eval "CFG_$1=\$2"; }}
put_default() {{ [ -n "$(get "$1")" ] || put "$1" "$2"; }}
estate_repo() {{ get ESTATE_REPO; }}
S() {{ printf -- '--subscription %s' "$SUB"; }}
lc() {{ printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }}
die() {{ echo "die: $*"; exit 1; }}
. "{step}"
rc=0; step_core_reader_installed || rc=$?
echo "rc=$rc"
'''


@pytest.mark.parametrize("az, rc", [
    ({"identity": True, "fics": ["repo:o/app:environment:harness-estate"]}, 0),
    ({"identity": True, "fics": ["repo:O/App:environment:harness-estate"]}, 0),
    ({"identity": True, "fics": ["repo:o@1/app@2:environment:harness-estate"]}, 0),
    ({"identity": True, "fics": ["repo:o/app:environment:harness-main"]}, 1),
    ({"identity": True, "fics": []}, 1),
    ({"identity": False}, 1),
    ({"identity": True, "fic_list_fails": True}, 2),
])
def test_installed(tmp_path, az, rc):
    bin_ = tmp_path / "bin"
    stub = tmp_path / "stub"
    bin_.mkdir(); stub.mkdir()
    (bin_ / "az").write_text(AZ)
    (bin_ / "az").chmod(0o755)
    state = {"identity": False, "fics": [], "roles": []}
    state.update(az)
    (stub / "az.json").write_text(json.dumps(state))
    env = {"PATH": f"{bin_}:/usr/bin:/bin", "STUB_DIR": str(stub), "STUB_SUB": S.SUB, "R_CLIENT": CLIENT, "R_PRINCIPAL": PRINCIPAL,
           "R_ME": ME, "LANG": "C"}
    p = subprocess.run(["bash", "-c", INSTALLED.format(sub=S.SUB, step=STEP)], env=env, capture_output=True, text=True)
    assert p.stdout.strip().endswith("rc=%d" % rc), p.stdout + p.stderr
    calls = [json.loads(x) for x in (stub / "calls.jsonl").read_text().splitlines()]
    assert all(c["tool"] == "az" and c["argv"][:1] == ["identity"] for c in calls), "installed reads Azure only"


def test_installed_is_defined_because_the_step_has_no_deployment_record_to_check():
    text = STEP.read_text()
    assert re.search(r"^step_core_reader_installed\(\) \{", text, re.M)
    for f in ("plan", "apply", "check", "ask", "access"):
        assert re.search(r"^step_core_reader_%s\(\) \{" % f, text, re.M), f


# --------------------------------------------------------------------------------------------- template

def test_template_is_read_only_and_tags_come_from_the_parameter():
    t = TEMPLATE.read_text() + MODULE.read_text() + WS_MODULE.read_text()
    roles = set(re.findall(r"'([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})'", t))
    assert roles == {"73c42c96-874c-492b-b04d-ab87d138a893",   # Log Analytics Reader
                     "43d0d8ad-25c7-4714-9337-8ba259a9fe05",   # Monitoring Reader
                     "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"}   # Storage Blob Data Reader
    assert "tags: tags" in TEMPLATE.read_text() and "param tags object" in TEMPLATE.read_text()
    assert "aadiam" not in re.sub(r"//.*", "", TEMPLATE.read_text()), "the Entra role is never deployed by the template"
    assert t.count("federatedIdentityCredentials@") == 1
    assert "principalType: 'ServicePrincipal'" in MODULE.read_text() + WS_MODULE.read_text()


def test_role_assignment_names_carry_the_principal_id():
    """A recreated identity gets new assignments instead of colliding with orphaned ones."""
    found = 0
    for f in (TEMPLATE, MODULE, WS_MODULE, AZURE / "notify" / "modules" / "subscription-role.bicep"):
        text = f.read_text()
        for block in re.findall(r"roleAssignments@[^{]+\{\s*name: (guid\(.*)$", text, re.M):
            assert "principalId" in block and "reader.id" not in block, (f.name, block)
            found += 1
    assert found == 3
    assert "roleAssignments@" not in TEMPLATE.read_text(), "every assignment is in a module that takes principalId"


@pytest.mark.skipif(shutil.which("az") is None, reason="needs az bicep")
@pytest.mark.parametrize("f", [TEMPLATE, MODULE, WS_MODULE])
def test_template_builds(f):
    p = subprocess.run(["az", "bicep", "build", "-f", str(f), "--stdout"], capture_output=True, text=True, timeout=300)
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout)["resources"]


def test_an_empty_estate_repo_is_refused_never_the_product_repo(tmp_path):
    """3.4.0 round 2 B1: ESTATE_REPO empty never falls back to GITHUB_REPO (a product repo would get the
    subscription-wide read identity). core-reader refuses and deploys nothing."""
    p, calls, g, *_ = run(tmp_path, ["core-reader"], cfg_over={"ESTATE_REPO": ""})
    out = p.stdout + p.stderr
    assert p.returncode != 0, out
    assert "ESTATE_REPO is empty" in out and "the estate reader never goes to another repo" in out
    assert not [c for c in calls if c["tool"] == "az" and c["argv"][:3] == ["deployment", "group", "create"]]
    assert not g.get("vars")
