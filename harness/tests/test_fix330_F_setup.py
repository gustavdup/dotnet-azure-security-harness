"""v3.3.0 fix bucket F: harness/azure/setup.sh, run end to end against stub az and gh.

M11: the Teams webhook URL (a bearer secret) is never an argument of any process and never in a
shell trace (bash -x) or the script's output; it reaches the deployment through the mode-600
parameters file only.
M12: before any identity or federated credential is created, the harness-main environment must be
limited to the default branch: a new one is created limited; an existing one with no limit, with
"protected branches", or with more than the default branch stops setup (non-zero, with the
environment and the fix named), on the full run and on add-repo.

3.4.0: the M11 and M12 tests of the full run moved to test_340_core_notify.py (steps core and notify,
command add-repo), which uses this sandbox. The add-repo tests below run here unchanged.

Every process the script starts goes through a logging wrapper (az, gh and python3 stubs; real
sed, awk, grep, tr, mktemp and the rest), so "never an argument" is checked for all of them."""
import json
import re
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SETUP = ROOT / "harness" / "azure" / "setup.sh"
URL = "https://prod.example.invalid/workflows/MARKER-c0ffee/triggers/manual?sig=SECRET-MARKER-9f8e"
SUB = "11111111-2222-3333-4444-555555555555"
TENANT = "66666666-7777-8888-9999-000000000000"
REPO = "o/app"
# 3.3.1 (S, decision 8): setup refuses placeholder addresses and a page group without a number, so
# the sandbox has a deliverable-looking address and one SMS number. Both are made up and built at
# run time, so the contact scan (test_no_hardcoded_repo.py) never sees a literal.
MAIL = "oncall" + "@" + "harness-sandbox" + ".internal"
SMS = "1" + ":" + "555" + "5550100"
WRAPPED = ("sed", "awk", "grep", "tr", "mktemp", "chmod", "cat", "sort", "head", "rm", "dirname", "env")

pytestmark = pytest.mark.skipif(shutil.which("bash") is None or shutil.which("python3") is None, reason="needs bash")

AZ = r'''#!/usr/bin/env python3
import json, os, stat, sys
a = sys.argv[1:]
d = os.environ["STUB_DIR"]
rec = {"tool": "az", "argv": a}
# 3.4.0 round 4 B1: every az call must run with dynamic extension install and no question.
rec["ext_install"] = os.environ.get("AZURE_EXTENSION_USE_DYNAMIC_INSTALL", "")
for i, x in enumerate(a):
    if x == "-p" and i + 1 < len(a) and a[i + 1].startswith("@"):
        f = a[i + 1][1:]
        rec.setdefault("param_files", []).append({"text": open(f).read(), "mode": stat.S_IMODE(os.stat(f).st_mode)})
    if x == "--body" and i + 1 < len(a) and a[i + 1].startswith("@"):
        rec["body"] = open(a[i + 1][1:]).read()
with open(os.path.join(d, "calls.jsonl"), "a") as fh:
    fh.write(json.dumps(rec) + "\n")
s = " ".join(a)
def out(x=""):
    print(x); sys.exit(0)
q = a[a.index("--query") + 1] if "--query" in a else ""
# 3.3.1 (S): STUB_FAIL_ONCE fails the first call whose arguments hold that text (a transient
# "Not Found"), STUB_FAIL fails every such call; STUB_NO_RESULTS: no harness-results deployment
# until this run creates one (a new install).
def flag(name):
    return os.path.join(d, name)
once = os.environ.get("STUB_FAIL_ONCE")
if once and once in s and not os.path.exists(flag("failed-once")):
    open(flag("failed-once"), "w").close()
    print("ERROR: Operation returned an invalid status 'Not Found'", file=sys.stderr); sys.exit(1)
if os.environ.get("STUB_FAIL") and os.environ["STUB_FAIL"] in s:
    print("ERROR: Operation returned an invalid status 'Not Found'", file=sys.stderr); sys.exit(1)
if s.startswith("deployment group create") and "harness-results" in a:
    open(flag("results-deployed"), "w").close()
if (s.startswith("deployment group show") and "harness-results" in a and os.environ.get("STUB_NO_RESULTS")
        and not os.path.exists(flag("results-deployed"))):
    print("ERROR: Deployment 'harness-results' could not be found.", file=sys.stderr); sys.exit(3)
if s.startswith("account show"):
    out(os.environ["STUB_TENANT"] if "tenantId" in q else os.environ["STUB_SUB"])
if s.startswith("group show") and "tags" in q:
    out(os.environ.get("STUB_RG_TAG", "").replace("|", "\t"))
if s.startswith("group show"):
    out("eastus" if "location" in q else "rg-harness")
if s.startswith("identity federated-credential list"):
    if "name" in q:   # "name|subject" rows (3.3.0 final: a credential with the subject keeps its name)
        out(os.environ.get("STUB_FIC_ROWS", "").replace("|", "\t").replace(",", "\n"))
    out(os.environ.get("STUB_FICS", "").replace(",", "\n"))
if s.startswith("identity show"):
    out("aaaaaaaa-0000-0000-0000-000000000001")
if s.startswith("deployment group show"):
    if "schemaVersion" in q:
        out(os.environ.get("STUB_SCHEMA", "4"))   # 4.0.0: the core template outputs schema 4
    out("/subscriptions/x/resourceGroups/rg-harness/providers/Microsoft.Insights/x" if "Id" in q else "value-" + q.split(".")[-2])
# 3.4.0 (G5): a github-alerts deployment leaves its rules (the suffixes of setup-questions.json next to the
# template), scheduled-query list returns them; a dashboard shows under its own name (the step checks).
_ga = os.path.join(d, "github-alert-rules.json")
if s.startswith("deployment group create") and "harness-github-alerts" in a:
    import pathlib
    tpl = pathlib.Path(a[a.index("-f") + 1])
    pf = next(a[i + 1][1:] for i, x in enumerate(a) if x == "-p" and a[i + 1].startswith("@"))
    stem = json.load(open(pf))["parameters"]["installStem"]["value"]
    sfx = json.load(open(tpl.parent.parent / "setup-questions.json"))["rules"]["github"]
    json.dump([{"name": "alert-%s-%s" % (stem, x), "enabled": True} for x in sfx], open(_ga, "w"))
    out("Succeeded")
if s.startswith("monitor scheduled-query list"):
    rules = json.load(open(_ga)) if os.path.exists(_ga) else []
    out("\n".join(r["name"] for r in rules) if "[].name" in q else json.dumps(rules))
if s.startswith("resource show") and "Microsoft.Dashboard/dashboards" in a and "--query" in a:
    out(a[a.index("-n") + 1])
if s.startswith("deployment") and " create" in s:
    out("Succeeded")
if s.startswith("monitor log-analytics workspace show"):
    out("30" if "retention" in q else "/subscriptions/x/resourceGroups/rg-harness/providers/Microsoft.OperationalInsights/workspaces/log-harness")
if s.startswith("monitor log-analytics workspace table show"):
    out("365")
if s.startswith("provider show"):
    out("Registered")
# Diagnostic settings (3.3.0, I12): "name|workspace id" lines from the environment.
if s.startswith("monitor diagnostic-settings subscription list"):
    out(os.environ.get("STUB_SUB_EXPORTS", "").replace("|", "\t"))
if s.startswith("rest --method get") and "diagnosticSettings?" in s:
    out(os.environ.get("STUB_ENTRA_EXPORTS", "").replace("|", "\t"))
if s.startswith("rest --method get") and "diagnosticSettings/" in s:
    out(os.environ.get("STUB_ENTRA_SETTING", "{}"))
if s.startswith("resource list") and os.environ.get("STUB_TAGGED_LIST_FAILS") and "harness-install" in q:
    print("ERROR: listing failed", file=sys.stderr); sys.exit(1)
if s.startswith("resource list"):
    out(os.environ.get("STUB_RESOURCES", "").replace("|", "\t"))
out("")
'''

# 3.4.0 (G2): what the GitHub part reads back. A deployment of github/alerts.bicep leaves the rules its
# parameters ask for, a deployment of github/dashboards.bicep three small dashboards, a -drift deployment
# keeps its baseline; installed steps come from STUB_INSTALLED, stepRevision from STUB_REV_<deployment>
# (each only when set, so other tests keep the base stub's answers).
_GITHUB_PART = r'''
def _arg(name):
    return a[a.index(name) + 1] if name in a else ""
def _pfile():
    for i, x in enumerate(a):
        if x == "-p" and i + 1 < len(a) and a[i + 1].startswith("@"):
            return json.load(open(a[i + 1][1:]))["parameters"]
    return {}
_rules = os.path.join(d, "rules.json")
_name = _arg("-n")
if s.startswith("deployment group create") and _name.endswith("-drift"):
    json.dump(_pfile()["baseline"]["value"], open(os.path.join(d, "record-" + _name + ".json"), "w"))
    out("Succeeded")
if s.startswith("deployment group create") and _name == "harness-github-alerts":
    p = {k: v["value"] for k, v in _pfile().items()}
    have = {r["name"]: r for r in (json.load(open(_rules)) if os.path.exists(_rules) else [])}
    for suffix in json.loads(os.environ.get("STUB_RULES_GITHUB") or __RULES_GITHUB__):
        if suffix == "w4-monitoring-changed" and not p["activityRulesEnabled"]:
            continue
        if suffix == "estate-jobs-missed" and not p["estateRepo"]:
            continue
        if suffix in ("finding-opened", "item-overdue", "exploited-vulnerability-overdue") and not p["securityRulesEnabled"]:
            continue
        n = "alert-%s-%s" % (p["installStem"], suffix)
        have[n] = {"name": n, "displayName": "Security harness: " + suffix, "enabled": True, "severity": 2,
                   "evaluationFrequency": "PT1H", "windowSize": "P2D", "autoMitigate": False,
                   "criteria": {"allOf": [{"query": "HarnessResults_CL\n| where x == 1\n| " + suffix, "operator": "GreaterThan", "threshold": 0}]},
                   "actions": {"actionGroups": ["/subscriptions/x/resourceGroups/rg-harness/providers/microsoft.insights/actionGroups/" + p["notifyActionGroupName"]]},
                   "scopes": ["/subscriptions/x/resourceGroups/rg-harness/providers/Microsoft.OperationalInsights/workspaces/" + p["workspaceName"]],
                   "tags": p["tags"]}
    json.dump(list(have.values()), open(_rules, "w"))
    out("Succeeded")
if s.startswith("deployment group create") and _name == "harness-github-dashboards":
    p = {k: v["value"] for k, v in _pfile().items()}
    for key in ("actionNeededDashboardName", "healthDashboardName", "prsActionsDashboardName"):
        data = {"title": key, "version": 1, "panels": [{"title": "Heartbeat", "type": "table"}, {"title": "Late workflows", "type": "table"}]}
        json.dump({"properties": {"serializedData": json.dumps(data)}}, open(os.path.join(d, "dash-" + p[key] + ".json"), "w"))
    out("Succeeded")
if s.startswith("deployment group show") and _name.endswith("-drift"):
    f = os.path.join(d, "record-" + _name + ".json")
    if not os.path.exists(f):
        print("ERROR: (DeploymentNotFound) Deployment '%s' could not be found." % _name, file=sys.stderr); sys.exit(3)
    out(open(f).read())
if s.startswith("deployment group show") and "stepRevision" in q and "STUB_REV_" + _name.replace("-", "_") in os.environ:
    out(os.environ.get("STUB_REV_" + _name.replace("-", "_"), ""))
if s.startswith("deployment group show") and q == "properties.provisioningState" and "STUB_INSTALLED" in os.environ:
    if _name in os.environ["STUB_INSTALLED"].split(","):
        out("Succeeded")
    print("ERROR: (DeploymentNotFound) Deployment '%s' could not be found." % _name, file=sys.stderr); sys.exit(3)
# 3.4.0 round 4 B1: STUB_EXT_PROMPT makes the full rule listing print az's install question first, as
# az does on stdout when stdout is not a terminal and the extension is missing.
if s.startswith("monitor scheduled-query list") and os.environ.get("STUB_EXT_PROMPT") and "[].name" not in q:
    print("The command requires the extension scheduled-query. Do you want to install it now? The command will continue to run after the extension is installed. (Y/n): ")
if s.startswith("monitor scheduled-query list") and (os.path.exists(_rules) or "STUB_RULES_GITHUB" in os.environ):
    rules = json.load(open(_rules)) if os.path.exists(_rules) else []
    out("\n".join(r["name"] for r in rules) if "[].name" in q else json.dumps(rules))
if s.startswith("resource show") and "dashboardDefinitions" in s:
    name = _arg("--ids").split("/dashboards/")[1].split("/")[0]
    f = os.path.join(d, "dash-" + name + ".json")
    if not os.path.exists(f):
        print("ERROR: (ResourceNotFound) The Resource was not found.", file=sys.stderr); sys.exit(3)
    out(open(f).read())
if s.startswith("resource show") and "Microsoft.Dashboard/dashboards" in a:
    out(_name if os.path.exists(os.path.join(d, "dash-" + _name + ".json")) else "")
if s.startswith("provider show") and os.environ.get("STUB_PROVIDER"):
    out(os.environ["STUB_PROVIDER"])
'''
_RULES_GITHUB = json.loads((ROOT / "harness" / "azure" / "setup-questions.json").read_text())["rules"]["github"]
AZ = AZ.replace('if s.startswith("account show"):', _GITHUB_PART.replace("__RULES_GITHUB__", repr(json.dumps(_RULES_GITHUB))) + 'if s.startswith("account show"):', 1)

GH = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
d = os.environ["STUB_DIR"]
with open(os.path.join(d, "calls.jsonl"), "a") as fh:
    fh.write(json.dumps({"tool": "gh", "argv": a}) + "\n")
st_path = os.path.join(d, "env.json")
st = json.load(open(st_path))
s = " ".join(a)
def save():
    json.dump(st, open(st_path, "w"))
if a[:1] == ["repo"]:
    print(os.environ["STUB_REPO"]); sys.exit(0)
if a[:1] == ["variable"]:
    # Repo variables (3.3.0 final, R3-6): "OWNER/REPO NAME" -> value in env.json; gh's own words
    # for a variable that is not there.
    vars_ = st.setdefault("vars", {})
    name, repo = a[2], a[a.index("--repo") + 1]
    key = "%s %s" % (repo, name)
    if a[1] == "get":
        if key not in vars_:
            print("variable %s was not found" % name, file=sys.stderr); sys.exit(1)
        print(vars_[key]); sys.exit(0)
    if a[1] == "set":
        vars_[key] = a[a.index("--body") + 1]; save(); sys.exit(0)
    if a[1] == "delete":
        vars_.pop(key, None); save(); sys.exit(0)
    sys.exit(0)
if a[:1] == ["api"]:
    method = a[a.index("--method") + 1] if "--method" in a else "GET"
    path = next(x for x in a[1:] if not x.startswith("-") and x not in (method,) and "/" in x)
    path = path.split("?")[0]
    env = "repos/%s/environments/harness-main" % os.environ["STUB_REPO"]
    if path == "repos/%s" % os.environ["STUB_REPO"]:
        print("main"); sys.exit(0)
    if path == env and method == "GET":
        if st["env"] is None:
            print('{"message":"Not Found"}'); print("gh: Not Found (HTTP 404)", file=sys.stderr); sys.exit(1)
        p = st["env"]
        print("%s %s" % (str(bool(p.get("protected_branches"))).lower(), str(bool(p.get("custom_branch_policies"))).lower()))
        sys.exit(0)
    if path == env and method == "PUT":
        st["env"] = {"protected_branches": False, "custom_branch_policies": True}; st["policies"] = []; save(); sys.exit(0)
    if path == env + "/deployment-branch-policies":
        if method == "POST":
            name = next(x.split("=", 1)[1] for x in a if x.startswith("name="))
            st["policies"].append("branch:" + name); save(); sys.exit(0)
        for p in st["policies"]:
            print(p)
        sys.exit(0)
    # 3.4.0 round 4 S1: a harness repo holds harness/VERSION (STUB_HARNESS_REPOS, comma separated)
    if path.startswith("repos/") and path.endswith("/contents/harness/VERSION"):
        if path[len("repos/"):-len("/contents/harness/VERSION")] in os.environ.get("STUB_HARNESS_REPOS", "").split(","):
            print("{}"); sys.exit(0)
        print("gh: Not Found (HTTP 404)", file=sys.stderr); sys.exit(1)
    print("gh: unexpected %s" % s, file=sys.stderr); sys.exit(1)
sys.exit(0)
'''

# Pure bash (a Python start per sed or grep would make the run minutes long): the argument count,
# the tool name and the arguments, NUL separated, appended to argv.bin. printf writes each argument
# separately, so processes running at the same time (a pipeline, $(...) in parallel) interleaved
# their records and the reader failed now and then: a mkdir lock makes each record one append.
WRAP = '''#!/bin/bash
until mkdir "$STUB_DIR/argv.lock" 2>/dev/null; do :; done
printf '%s\\0' "$#" "{name}" "$@" >> "$STUB_DIR/argv.bin"
rmdir "$STUB_DIR/argv.lock"
exec "{real}" "$@"
'''


def _wrapped_calls(stub: Path) -> list[dict]:
    f = stub / "argv.bin"
    if not f.exists():
        return []
    parts, out, i = f.read_bytes().decode("utf-8", "replace").split("\0"), [], 0
    while i + 1 < len(parts):
        n = int(parts[i])
        out.append({"tool": parts[i + 1], "argv": parts[i + 2:i + 2 + n]})
        i += 2 + n
    return out

BASELINE = '''#!/bin/bash
echo "repo:o/app:environment:harness-main"
'''


def copy_setup(src: Path, dst: Path) -> None:
    """setup.sh and what it sources (3.4.0): lib/, steps/, setup-questions.json, dashboards/ (the
    JSONs step github-dashboards fills in) and harness/config/alert-routes.yml (the paging levels)."""
    shutil.copy(src / "setup.sh", dst / "setup.sh")
    for d in ("lib", "steps", "dashboards"):
        if (src / d).is_dir():
            shutil.copytree(src / d, dst / d, dirs_exist_ok=True)
    if (src / "setup-questions.json").exists():
        shutil.copy(src / "setup-questions.json", dst / "setup-questions.json")
    # 3.4.0 (G12): the paging levels come from harness/config/alert-routes.yml (ROOT is setup.sh/../..).
    routes = src.parent.parent / "harness" / "config" / "alert-routes.yml"
    if routes.exists():
        (dst.parent / "config").mkdir(parents=True, exist_ok=True)
        shutil.copy(routes, dst.parent / "config" / "alert-routes.yml")


def setup_text(azure: Path = SETUP.parent) -> str:
    """The setup code as text (3.4.0): setup.sh plus lib/*.sh plus steps/*.sh, for tests that read it."""
    files = [azure / "setup.sh"] + sorted((azure / "lib").glob("*.sh")) + sorted((azure / "steps").glob("*.sh"))
    return "\n".join(f.read_text() for f in files if f.exists())


def _sandbox(tmp_path: Path, env_state, policies=(), use_teams="no", wrap_all=False, cfg_over=None, repo_vars=None):
    tree = tmp_path / "tree"
    (tree / "harness" / "azure").mkdir(parents=True)
    copy_setup(SETUP.parent, tree / "harness" / "azure")
    rb = tree / "harness" / "github" / "repo-baseline"
    rb.mkdir(parents=True)
    (rb / "repo-baseline").write_text(BASELINE)
    (rb / "repo-baseline").chmod(0o755)
    stub = tmp_path / "stub"
    bin_ = tmp_path / "bin"
    stub.mkdir()
    bin_.mkdir()
    (stub / "env.json").write_text(json.dumps({"env": env_state, "policies": list(policies), "vars": dict(repo_vars or {})}))
    (bin_ / "az").write_text(AZ)
    (bin_ / "gh").write_text(GH)
    (bin_ / "sleep").write_text("#!/bin/bash\necho \"sleep $*\" >> \"$STUB_DIR/sleeps.log\"\n")   # a retry waits for nothing
    real_py = shutil.which("python3")
    if wrap_all:
        (bin_ / "python3").write_text(WRAP.format(real=real_py, name="python3"))
    for t in WRAPPED if wrap_all else ():
        real = shutil.which(t, path="/usr/bin:/bin")   # the system tool, not a shell guard or alias earlier on PATH
        if real:
            (bin_ / t).write_text(WRAP.format(real=real, name=t))
    for f in bin_.iterdir():
        f.chmod(0o755)
    cfg = tmp_path / "setup.env"
    cfg.write_text("\n".join([
        f"SUBSCRIPTION_ID='{SUB}'", f"TENANT_ID='{TENANT}'", "LOCATION='eastus'", "RESOURCE_GROUP='rg-harness'",
        "WORKSPACE_MODE='new'", "RETENTION_DAYS='30'", "HARNESS_TABLE_RETENTION_DAYS='365'", "FREQUENCY_MINUTES='15'",
        f"EMAILS='{MAIL}'", f"PAGE_SMS='{SMS}'", f"USE_TEAMS='{use_teams}'", f"GITHUB_REPO='{REPO}'", "GITHUB_ENVIRONMENT='harness-main'",
        "ACTIVITY_LOG_EXPORT='no'", "ENTRA_EXPORT='no'", "ENTRA_SIGNIN_LOGS='no'", "ESCALATION='no'",
        "ESCALATION_WAIT_MINUTES='15'", "MISSED_RUN_RULES='yes'", "SECURITY_ALERT_RULES='yes'", "RECOMMENDED='yes'",
        "DASHBOARD_NAME='security-harness'"]) + "\n")
    if cfg_over:
        lines = [l for l in cfg.read_text().splitlines() if l.split("=", 1)[0] not in cfg_over]
        cfg.write_text("\n".join(lines + [f"{k}='{v}'" for k, v in cfg_over.items() if v is not None]) + "\n")
    cfg.chmod(0o600)
    return tree / "harness" / "azure" / "setup.sh", cfg, stub, bin_


def _run(tmp_path, args, env_state, policies=(), use_teams="no", trace=False, url=None, cfg_over=None, stub_env=None, yes=True,
         repo_vars=None):
    # The M11 run logs every process (slow: a Python start per sed or grep); the others only az, gh and python3.
    script, cfg, stub, bin_ = _sandbox(tmp_path, env_state, policies, use_teams, wrap_all=trace, cfg_over=cfg_over, repo_vars=repo_vars)
    env = {"PATH": f"{bin_}:/usr/bin:/bin", "HOME": str(tmp_path), "STUB_DIR": str(stub), "STUB_SUB": SUB,
           "STUB_TENANT": TENANT, "STUB_REPO": REPO, "LANG": "C"}
    if url:
        env["TEAMS_WEBHOOK_URL"] = url
    env.update(stub_env or {})
    cmd = ["bash"] + (["-x"] if trace else []) + [str(script), "--config", str(cfg)] + (["--yes"] if yes else []) + args
    p = subprocess.run(cmd, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300)
    calls = [json.loads(x) for x in (stub / "calls.jsonl").read_text().splitlines()] if (stub / "calls.jsonl").exists() else []
    calls += _wrapped_calls(stub)
    return p, calls, json.loads((stub / "env.json").read_text())


def _created_credentials(calls):
    return [c for c in calls if c["tool"] == "az" and (c["argv"][:2] == ["identity", "create"]
                                                         or c["argv"][:3] == ["identity", "federated-credential", "create"])]


def _index(calls, pred):
    return next((i for i, c in enumerate(calls) if pred(c)), None)


UNLIMITED = {"protected_branches": False, "custom_branch_policies": False}
SELECTED = {"protected_branches": False, "custom_branch_policies": True}
PROTECTED = {"protected_branches": True, "custom_branch_policies": False}


# ---------------------------------------------------------------------------------------------- M12

def test_limited_environment_is_left_alone(tmp_path):
    p, calls, after = _run(tmp_path, ["add-repo", REPO], SELECTED, ("branch:main",))
    assert p.returncode == 0, p.stdout + p.stderr
    assert not [c for c in calls if c["tool"] == "gh" and ("PUT" in c["argv"] or "POST" in c["argv"])]
    assert _created_credentials(calls)


def test_selected_branches_with_none_listed_gets_main_first(tmp_path):
    p, calls, after = _run(tmp_path, ["add-repo", REPO], SELECTED, ())
    assert p.returncode == 0, p.stdout + p.stderr
    assert after["policies"] == ["branch:main"]
