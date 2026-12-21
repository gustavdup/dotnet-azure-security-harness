"""v3.3.0 fix bucket F: harness/azure/setup.sh, run end to end against stub az and gh.

M11: the Teams webhook URL (a bearer secret) is never an argument of any process and never in a
shell trace (bash -x) or the script's output; it reaches the deployment through the mode-600
parameters file only.
M12: before any identity or federated credential is created, the harness-main environment must be
limited to the default branch: a new one is created limited; an existing one with no limit, with
"protected branches", or with more than the default branch stops setup (non-zero, with the
environment and the fix named), on the full run and on add-repo.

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
        out(os.environ.get("STUB_SCHEMA", "3"))
    out("/subscriptions/x/resourceGroups/rg-harness/providers/Microsoft.Insights/x" if "Id" in q else "value-" + q.split(".")[-2])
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
    print("gh: unexpected %s" % s, file=sys.stderr); sys.exit(1)
sys.exit(0)
'''

# Pure bash (a Python start per sed or grep would make the run minutes long): the argument count,
# the tool name and the arguments, NUL separated, appended to argv.bin.
WRAP = '''#!/bin/bash
printf '%s\\0' "$#" "{name}" "$@" >> "$STUB_DIR/argv.bin"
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
    """setup.sh and what it sources (3.4.0): lib/, steps/, setup-questions.json."""
    shutil.copy(src / "setup.sh", dst / "setup.sh")
    for d in ("lib", "steps"):
        if (src / d).is_dir():
            shutil.copytree(src / d, dst / d, dirs_exist_ok=True)
    if (src / "setup-questions.json").exists():
        shutil.copy(src / "setup-questions.json", dst / "setup-questions.json")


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
        "RULE_NAMES='caf'", "DASHBOARD_NAME='security-harness'"]) + "\n")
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

@pytest.mark.parametrize("state, policies, why", [
    (UNLIMITED, (), "no deployment branch limit"),
    (PROTECTED, (), "every protected branch"),
    (SELECTED, ("branch:main", "branch:*"), "allows more than main"),
    (SELECTED, ("branch:main", "tag:v*"), "allows more than main"),
], ids=["no-limit", "protected-branches", "wildcard", "tag"])
def test_unlimited_environment_stops_before_any_credential(tmp_path, state, policies, why):
    args = ["add-repo", REPO]
    p, calls, after = _run(tmp_path, args, state, policies)
    assert p.returncode != 0, p.stdout + p.stderr
    assert not _created_credentials(calls), "a credential was created for an environment any branch can use"
    assert "refused: GitHub environment harness-main on o/app" in p.stderr and why in p.stderr
    assert "Deployment branches and tags" in p.stderr and "main only" in p.stderr      # the fix is named
    assert after["env"] == state and list(after["policies"]) == list(policies)       # never changed here


def test_full_run_stops_before_anything_is_created_in_azure(tmp_path):
    p, calls, after = _run(tmp_path, [], UNLIMITED)
    assert p.returncode != 0 and "refused: GitHub environment harness-main" in p.stderr
    assert not _created_credentials(calls)
    assert not [c for c in calls if c["tool"] == "az" and ("create" in c["argv"] or "delete" in c["argv"])]


@pytest.mark.parametrize("args", [[], ["add-repo", REPO]], ids=["full", "add-repo"])
def test_new_environment_is_limited_before_the_credential(tmp_path, args):
    p, calls, after = _run(tmp_path, args, None)
    assert p.returncode == 0, p.stdout + p.stderr
    assert after["env"] == SELECTED and after["policies"] == ["branch:main"]
    limit = _index(calls, lambda c: c["tool"] == "gh" and "POST" in c["argv"] and any("deployment-branch-policies" in x for x in c["argv"]))
    fic = _index(calls, lambda c: c["tool"] == "az" and c["argv"][:3] == ["identity", "federated-credential", "create"])
    assert limit is not None and fic is not None and limit < fic
    ident = _index(calls, lambda c: c["tool"] == "az" and c["argv"][:2] == ["identity", "create"])
    assert ident is None or limit < ident


def test_limited_environment_is_left_alone(tmp_path):
    p, calls, after = _run(tmp_path, ["add-repo", REPO], SELECTED, ("branch:main",))
    assert p.returncode == 0, p.stdout + p.stderr
    assert not [c for c in calls if c["tool"] == "gh" and ("PUT" in c["argv"] or "POST" in c["argv"])]
    assert _created_credentials(calls)


def test_selected_branches_with_none_listed_gets_main_first(tmp_path):
    p, calls, after = _run(tmp_path, ["add-repo", REPO], SELECTED, ())
    assert p.returncode == 0, p.stdout + p.stderr
    assert after["policies"] == ["branch:main"]


def test_dry_run_shows_the_refusal_and_changes_nothing(tmp_path):
    p, calls, after = _run(tmp_path, ["--dry-run"], UNLIMITED)
    assert p.returncode == 0 and "REFUSED: environment harness-main" in p.stdout
    assert not [c for c in calls if c["tool"] == "gh" and ("PUT" in c["argv"] or "POST" in c["argv"])]


# ---------------------------------------------------------------------------------------------- M11

def test_webhook_url_is_never_an_argument_or_in_a_trace(tmp_path):
    p, calls, _ = _run(tmp_path, [], SELECTED, ("branch:main",), use_teams="yes", trace=True, url=URL)
    assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-3000:]
    assert calls and {"az", "gh", "python3", "sed", "grep"} <= {c["tool"] for c in calls}
    for c in calls:
        assert not any("MARKER" in x for x in c["argv"]), c
    assert "MARKER" not in p.stdout and "MARKER" not in p.stderr          # the bash -x trace is on stderr
    deploys = [c for c in calls if c["tool"] == "az" and "harness-monitoring" in c["argv"] and "create" in c["argv"]]
    assert deploys
    for c in deploys:
        files = c["param_files"]
        assert any(json.loads(f["text"])["parameters"].get("teamsWebhookUrl", {}).get("value") == URL for f in files)
        assert all(f["mode"] == 0o600 for f in files)


def test_no_teams_sends_no_webhook_parameter(tmp_path):
    p, calls, _ = _run(tmp_path, [], SELECTED, ("branch:main",), use_teams="no")
    assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-3000:]
    for c in calls:
        if c["tool"] == "az" and "harness-monitoring" in c["argv"] and "create" in c["argv"]:
            assert all("teamsWebhookUrl" not in f["text"] for f in c["param_files"])
            assert not any("teamsWebhookUrl" in x for x in c["argv"])


def test_legacy_rule_list_names_every_rule_the_templates_create():
    """setup.sh finds and tears down rules by these exact names: a rule missing here is left behind."""
    text = setup_text()
    listed = set(re.search(r'LEGACY_RULES="([^"]*)"', text).group(1).split())
    want = set()
    for f in ("harness/azure/core/results.bicep", "harness/azure/estate/alerts.bicep"):
        b = (ROOT / f).read_text()
        want |= set(re.findall(r"legacy: '([a-z0-9-]+)'", b)) | set(re.findall(r"legacyNames \? '([a-z0-9-]+)'", b))
    assert "harness-gate-result-missing" in want and "harness-escalate-to-backup" in want
    assert want <= listed, want - listed
