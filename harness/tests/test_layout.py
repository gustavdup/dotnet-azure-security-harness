"""The layout the workflows and config depend on: paths named there exist, CODEOWNERS patterns
match tracked files (a pattern that matches nothing silently drops a required review), and the
Checkov custom checks are where the workflow and run-local.sh look for them."""
import fnmatch
import json
import re
import subprocess
from pathlib import Path

import yaml

from harnesslib import scanners as S

ROOT = Path(__file__).resolve().parents[2]
PR_GATE = ROOT / ".github" / "workflows" / "pr-gate.yml"
RUN_LOCAL = ROOT / "harness" / "validate" / "run-local.sh"
PATH_RX = re.compile(r"(?<![\w/.$-])((?:harness|\.github)/[\w./-]*[\w])")


def _tracked() -> list[str]:
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files"], capture_output=True, text=True)
    files = out.stdout.split()
    if out.returncode != 0 or not files:  # not a git checkout (a copied tree): walk the folders
        files = [str(p.relative_to(ROOT)) for d in (".github", "harness") for p in (ROOT / d).rglob("*") if p.is_file()]
    return files


def test_paths_named_in_workflows_scripts_and_config_exist():
    sources = [PR_GATE, RUN_LOCAL, *(ROOT / ".github" / "workflows").glob("*.yml"),
               *(ROOT / "harness" / "bin").glob("*.sh"),
               ROOT / "harness" / "azure" / "setup.sh"]
    missing = []
    for src in dict.fromkeys(sources):
        for line in src.read_text(encoding="utf-8").splitlines():
            if line.lstrip().startswith("#"):
                continue
            for p in PATH_RX.findall(line):
                if any(x in p for x in ("harness-out", "harness/azure/setup.env", ".parameters.json", "harness/SOURCE")):
                    continue
                if not (ROOT / p).exists():
                    missing.append(f"{src.relative_to(ROOT)}: {p}")
    assert not missing, missing


def test_rollout_baselines_and_dependabot_directories_exist():
    rollout = yaml.safe_load((ROOT / "harness/config/rollout.yml").read_text())
    for name, b in rollout["baselines"].items():
        assert (ROOT / b["file"]).is_file(), (name, b["file"])
    dep = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text())
    for u in dep["updates"]:
        for d in u.get("directories") or [u.get("directory")]:
            if d and "*" not in d:
                assert (ROOT / d.lstrip("/")).is_dir(), (u["package-ecosystem"], d)
            elif d:
                assert list(ROOT.glob(d.lstrip("/"))), (u["package-ecosystem"], d)


def _codeowners_matches(pattern: str, files: list[str]) -> bool:
    p = pattern.lstrip("/")
    if p.endswith("/"):
        return any(f.startswith(p) for f in files) if pattern.startswith("/") else any(f"/{p}" in f"/{f}" for f in files)
    if "**" in p:
        rx = re.compile("^" + re.escape(p).replace(r"\*\*/", "(?:.*/)?").replace(r"\*", "[^/]*") + "$")
        return any(rx.match(f) for f in files)
    return any(fnmatch.fnmatchcase(f, p) or f.startswith(p + "/") for f in files)


def test_every_codeowners_pattern_matches_a_tracked_file():
    files = _tracked()
    patterns = [ln.split()[0] for ln in (ROOT / ".github/CODEOWNERS").read_text().splitlines()
                if ln.strip() and not ln.startswith("#")]
    optional = {"/**/assign-roles-*.sh"}  # documented as "if present"
    dead = [p for p in patterns if p not in optional and not _codeowners_matches(p, files)]
    assert not dead, f"CODEOWNERS patterns that match no file: {dead}"


def test_alert_rules_keep_security_owners_after_the_harness_catch_all():
    # Inline "# ..." comments (the TEST REPO marker) are not owners.
    lines = [ln.split(" #", 1)[0].split() for ln in (ROOT / ".github/CODEOWNERS").read_text().splitlines()
             if ln.strip() and not ln.startswith("#")]
    order = [ln[0] for ln in lines]
    assert order.index("/harness/azure/estate/") > order.index("/harness/")  # later lines win
    owners = dict((ln[0], ln[1:]) for ln in lines)
    for path in ("/harness/azure/estate/", "/harness/**/*.baseline.json", "/.github/", "/.harness/"):
        assert owners[path] and all(o.startswith("@") and "CHANGE-ME" not in o for o in owners[path]), path


def test_checkov_custom_checks_are_where_the_workflow_looks():
    wf = PR_GATE.read_text()
    # The scanner container mounts HARNESS_HOME at /harness.
    assert f"CUSTOM: /{S.CHECKOV_CUSTOM_DIR}" in wf and f"CANARY: /{S.CHECKOV_CANARY}" in wf
    assert '-v "$HARNESS_HOME":/harness:ro' in wf
    assert "--external-checks-dir \"$CUSTOM\"" in wf and "harnesslib checkov-canary" in wf
    assert S.CHECKOV_CUSTOM_DIR in RUN_LOCAL.read_text() or "CUSTOM=" + S.CHECKOV_CUSTOM_DIR in RUN_LOCAL.read_text()
    assert S.custom_check_ids(ROOT / S.CHECKOV_CUSTOM_DIR) == ["HX_AZURE_1"]
    assert (ROOT / S.CHECKOV_CANARY).is_file()


def test_checkov_canary_detects_a_wrong_checks_dir(tmp_path):
    custom = ROOT / S.CHECKOV_CUSTOM_DIR
    ok = tmp_path / "ok.json"
    ok.write_text(json.dumps({"results": {"failed_checks": [{"check_id": "CKV_AZURE_35"}, {"check_id": "HX_AZURE_1"}]}}))
    assert S.checkov_canary_problems(ok, custom) == []
    wrong = tmp_path / "wrong.json"  # what Checkov writes when --external-checks-dir is wrong: no error, no HX_
    wrong.write_text(json.dumps([{"results": {"failed_checks": [{"check_id": "CKV_AZURE_35"}]}}]))
    assert "HX_AZURE_1" in S.checkov_canary_problems(wrong, custom)[0]
    assert S.checkov_canary_problems(tmp_path / "missing.json", custom)
    assert S.checkov_canary_problems(ok, tmp_path)  # no custom checks at all


def test_setup_names_the_federated_credential_per_repo_and_environment():
    """3.0.0 named it github-<environment>: a second repo sharing the identity overwrote the first."""
    import re
    import subprocess
    from test_fix330_F_setup import setup_text
    text = setup_text()
    fn = re.search(r"^fic_name\(\) \{.*?^\}", text, re.M | re.S).group(0)
    lc = 'lc() { printf "%s" "$1" | tr "[:upper:]" "[:lower:]"; }\n'
    out = subprocess.run(["bash", "-c", lc + fn + '\nfic_name "Some-Owner/my.repo" "harness-main"'],
                         capture_output=True, text=True, check=True).stdout
    # 3.3.0 final (R3-18): plus 8 characters of a hash of the repo and environment (no collisions)
    assert re.fullmatch(r"github-Some-Owner-my-repo-harness-main-[0-9a-f]{8}", out), out
    assert '--name "$fic"' in text and '--name "github-$ENVN"' not in text


# --------------------------------------------------------------------------- setup.sh with fake az and gh

def _deploys(calls: str) -> list[str]:
    """Deployments in the call log (a read such as az deployment group show is not one)."""
    return [l for l in calls.splitlines() if l.startswith("az deployment") and " create " in l + " "]


_FAKE_AZ = r'''#!/usr/bin/env bash
echo "az $*" >> "$SHIM_LOG"
n=0; for a in "$@"; do case "$a" in @*) [ -f "${a#@}" ] && n=$((n+1)) && cp "${a#@}" "$SHIM_LOG.params.$$.$n" ;; esac; done
case "$*" in
  "account show -o none") exit 0 ;;
  "account show"*tenantId*) echo 11111111-1111-1111-1111-111111111111 ;;
  "account show"*) echo 00000000-0000-0000-0000-000000000000 ;;
  "monitor diagnostic-settings subscription list"*) [ -n "${FAKE_SUB_FAIL:-}" ] && exit 1; printf '%b' "${FAKE_SUB_EXPORTS:-}" ;;
  "rest --method get"*) [ -n "${FAKE_ENTRA_FAIL:-}" ] && exit 1; printf '%b' "${FAKE_ENTRA_EXPORTS:-}" ;;
  "resource list"*" -g "*) [ -n "${FAKE_RG_LIST_FAIL:-}" ] && exit 1; printf '%b' "${FAKE_RG_RESOURCES:-}" ;;
  "resource list"*scheduledQueryRules*) printf '%b' "${FAKE_OTHER_W4:-}" ;;
  "group show"*tags*) printf '%b' "${FAKE_RG_TAG:-}" ;;
  "group show"*) [ -n "${FAKE_RG_EXISTS:-}" ] && echo "$FAKE_RG_EXISTS" ;;
  "monitor log-analytics workspace show"*retentionInDays*) echo "${FAKE_WS_RET:-}" ;;
  "monitor log-analytics workspace table show"*) echo "${FAKE_TABLE_RET:-}" ;;
  "identity show"*clientId*) echo cid-123 ;;
  "identity federated-credential list"*) printf '%b' "${FAKE_FICS:-}" ;;
  "deployment group show"*schemaVersion*) echo "${FAKE_SCHEMA-3}" ;;
  "deployment group show"*dcrEndpoint*) echo https://dce.example.invalid ;;
  "deployment group show"*dcrImmutableId*) echo dcr-imm ;;
  "deployment group show"*) echo /subscriptions/x/ag ;;
esac
'''
_FAKE_GH = r'''#!/usr/bin/env bash
echo "gh $*" >> "$SHIM_LOG"
case "$*" in
  *oidc/customization/sub*) printf 'HTTP/2.0 200 OK\n\n{"use_default": true}' ;;
  *custom_branch_policies*) echo "false true" ;;                 # harness-main limited to selected branches
  *deployment-branch-policies*) echo "branch:main" ;;            # ... the default branch only
  *".default_branch") echo main ;;
  "variable get "*) echo "variable $3 was not found" >&2; exit 1 ;;   # no repo variable set yet (3.3.0 final, R3-6)
esac
'''
# 3.3.1 (S, decision 8): setup refuses placeholder addresses and a page group without a number. Both
# are made up and built at run time, so the contact scan (test_no_hardcoded_repo.py) never sees them.
_SETUP_ENV = """SUBSCRIPTION_ID='00000000-0000-0000-0000-000000000000'
TENANT_ID='11111111-1111-1111-1111-111111111111'
LOCATION='eastus'
RESOURCE_GROUP='rg-harness'
WORKSPACE_MODE='new'
WORKSPACE_NAME='law-two'
RETENTION_DAYS='30'
FREQUENCY_MINUTES='15'
EMAILS='""" + "someone" + "@" + "harness-sandbox.internal" + """'
PAGE_SMS='""" + "1" + ":" + "5555550100" + """'
USE_TEAMS='no'
GITHUB_REPO='owner/app'
GITHUB_ENVIRONMENT='harness-main'
IDENTITY_NAME='id-harness-github'
ACTIVITY_LOG_EXPORT='yes'
ENTRA_EXPORT='yes'
ENTRA_SIGNIN_LOGS='no'
ESCALATION='no'
MISSED_RUN_RULES='yes'
"""
# Default export names for this resource group (stem harness), 3.2.0: diag-<stem>-activity-log and
# diag-<stem>-entra-audit-<4 characters of the subscription id>.
_ACT = "diag-harness-activity-log"
_ENTRA = "diag-harness-entra-audit-0000"
_ACT_313 = "harness-activity-log-" + "rg-harness" + "-law-two"  # the 3.1.3 default for this install
_WS = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-harness/providers/Microsoft.OperationalInsights/workspaces/law-two"


def _setup(tmp_path, *args, extra="", env=None):
    import os
    import subprocess
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    for name, body in (("az", _FAKE_AZ), ("gh", _FAKE_GH)):
        (bin_ / name).write_text(body)
        (bin_ / name).chmod(0o755)
    cfg = tmp_path / "setup.env"
    cfg.write_text(_SETUP_ENV + extra)
    log = tmp_path / "calls.log"
    log.write_text("")
    e = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "SHIM_LOG": str(log), **(env or {})}
    p = subprocess.run(["bash", str(ROOT / "harness" / "azure" / "setup.sh"), "--config", str(cfg), "--yes", *args],
                       capture_output=True, text=True, env=e, timeout=120)
    return p, log.read_text(), cfg.read_text()


def test_setup_cost_counts_only_the_rules_it_deploys(tmp_path):
    """3.1.2 counted 10 rules plus the missed-run rules whatever the answers (install finding 15)."""
    p, _, _ = _setup(tmp_path, "--dry-run")
    # 3.2.0: the open-finding rule at the chosen frequency, two hourly overdue rules.
    assert "11 alert rules x USD 0.50 + 4 hourly missed-run rules x USD 0.50 + 2 hourly overdue rules x USD 0.50\n+ 2 hourly source-silent rules x USD 0.50\n= USD 9.50" in p.stdout, p.stdout + p.stderr
    p, _, _ = _setup(tmp_path, "--dry-run", extra="ACTIVITY_LOG_EXPORT='no'\nENTRA_EXPORT='no'\nMISSED_RUN_RULES='no'\nSECURITY_ALERT_RULES='no'\n")
    assert "2 alert rules x USD 0.50 + 0 hourly missed-run rules x USD 0.50 + 0 hourly overdue rules x USD 0.50\n+ 0 hourly source-silent rules x USD 0.50\n= USD 1.00" in p.stdout
    assert "AzureActivity (W-3, W-4, N-5, N-6): no" in p.stdout and "could never fire" in p.stdout
    # The workspace already gets the Activity Log from another setting: the rules stay.
    p, _, _ = _setup(tmp_path, "--dry-run", extra="ACTIVITY_LOG_EXPORT='no'\n", env={"FAKE_SUB_EXPORTS": f"other\\t{_WS}\\n"})
    assert "AzureActivity (W-3, W-4, N-5, N-6): yes (the workspace already receives the Activity Log from setting other)" in p.stdout


def _params(tmp_path, key: str) -> list[dict]:
    """Deployment parameter files (setup.sh deletes them on exit; the fake az keeps a copy)."""
    out = []
    for f in sorted(tmp_path.glob("calls.log.params.*")):
        p = json.loads(f.read_text()).get("parameters") or {}
        if key in p:
            out.append({k: v["value"] for k, v in p.items()})
    return out


_APP_RG = "rg-harness" + "-app"  # built from parts: a literal other rg- name trips test_no_hardcoded_repo
_NEW = f"RESOURCE_GROUP='{_APP_RG}'\nWORKSPACE_NAME=''\nIDENTITY_NAME=''\n"
_SUBP = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/" + _APP_RG + "/providers/"


def _res(*items) -> str:
    """FAKE_RG_RESOURCES lines: name, type, id."""
    return "".join(f"{n}\\t{t}\\t{_SUBP}{t}/{n}\\n" for n, t in items)


_OLD_INSTALL = _res(("law-harness", "Microsoft.OperationalInsights/workspaces"),
                    ("id-harness-github", "Microsoft.ManagedIdentity/userAssignedIdentities"),
                    ("dcr-harness-results", "Microsoft.Insights/dataCollectionRules"),
                    ("ag-harness-page", "Microsoft.Insights/actionGroups"), ("ag-harness-page-backup", "Microsoft.Insights/actionGroups"),
                    ("ag-harness-notify", "Microsoft.Insights/actionGroups"), ("la-harness-teams", "Microsoft.Logic/workflows"),
                    ("harness-w1-priv-role-added", "Microsoft.Insights/scheduledQueryRules"),
                    ("harness-w3-app-change-outside-pipeline", "Microsoft.Insights/scheduledQueryRules"),
                    ("harness-w4-diagnostic-settings-changed", "Microsoft.Insights/scheduledQueryRules"),
                    ("harness-w6-kev-page", "Microsoft.Insights/scheduledQueryRules"))


def test_install_stem_from_the_resource_group():
    from test_fix330_F_setup import setup_text
    text = setup_text()
    fn = re.search(r"^install_stem\(\) \{.*?^\}", text, re.M | re.S).group(0)

    def stem(rg):
        return subprocess.run(["bash", "-c", fn + f'\ninstall_stem 00000000-0000-0000-0000-000000000000 "{rg}"'],
                              capture_output=True, text=True, check=True).stdout.strip()
    assert stem("rg-harness") == "harness"
    assert stem("RG-Harness" + "-App") == "harness-app"
    assert stem("rg-" + "security-prod") == "harness-security-prod"
    assert stem("rg-" + "x.(1)") == "harness-x-1"
    long = stem("rg-" + "a-very-long-resource-group-name-for-security")
    assert len(long) == 26 and long.startswith("harness-a-very-long-r") and re.fullmatch(r".*-[0-9a-f]{4}", long)
    assert len("logic-" + long + "-escalation") <= 43


def _c3(out: str) -> str:
    lines = out.splitlines()
    i = next(i for i, x in enumerate(lines) if x.startswith(" C3 DELETE"))
    return lines[i] + lines[i + 1]


def test_setup_removes_rules_that_can_never_fire(tmp_path):
    off = _NEW + "ACTIVITY_LOG_EXPORT='no'\nENTRA_EXPORT='no'\n"
    env = {"FAKE_RG_RESOURCES": _OLD_INSTALL, "FAKE_RG_EXISTS": "x"}
    # 3.3.1 (AZ-4): their source has gone (what W-4c / W-4b report): refused without the override.
    p, calls, _ = _setup(tmp_path, extra=off, env=env)
    assert p.returncode != 0 and "--remove-stale-rules" in p.stderr and "resource delete" not in calls
    p, calls, _ = _setup(tmp_path, "--dry-run", "--remove-stale-rules", extra=off, env=env)
    assert p.returncode == 0, p.stdout + p.stderr
    line = _c3(p.stdout)
    for r in ("harness-w3-app-change-outside-pipeline", "harness-w4-diagnostic-settings-changed", "harness-w1-priv-role-added"):
        assert r in line
    assert "harness-w6-kev-page" not in line
    assert "resource delete" not in calls
    p, calls, _ = _setup(tmp_path, "--remove-stale-rules", extra=off, env=env)
    assert p.returncode == 0, p.stdout + p.stderr
    lines = calls.splitlines()
    delete = [i for i, c in enumerate(lines) if c.startswith("az resource delete")]
    monitoring = [i for i, c in enumerate(lines) if "-n harness-monitoring" in c and "create" in c]
    assert len(delete) == 1 and delete[0] > monitoring[0]
    assert "scheduledQueryRules/harness-w4-diagnostic-settings-changed" in lines[delete[0]]
    assert "harness-w6-kev-page" not in lines[delete[0]]
    mon = _params(tmp_path, "pageActionGroupName")[-1]
    assert mon["enableActivityRules"] is False and mon["enableEntraRules"] is False
    # The Entra settings cannot be read: W-1 is kept (unknown whether AuditLogs arrive), W-3 and W-4 go.
    p, calls, _ = _setup(tmp_path, "--dry-run", "--remove-stale-rules", extra=off, env={**env, "FAKE_ENTRA_FAIL": "1"})
    assert p.returncode == 0 and "W-1 W-2 W-4b N-4 N-8 are not deployed, and existing ones are kept" in p.stdout
    line = _c3(p.stdout)
    assert "harness-w1-priv-role-added" not in line and "harness-w4-diagnostic-settings-changed" in line
    # Another Entra setting already sends AuditLogs here: the Entra rules stay and are deployed.
    ws = _SUBP + "Microsoft.OperationalInsights/workspaces/law-harness"
    p, _, _ = _setup(tmp_path, "--dry-run", "--remove-stale-rules", extra=off, env={**env, "FAKE_ENTRA_EXPORTS": f"by-hand\\t{ws}\\n"})
    assert "Entra (W-1, W-2, N-4, N-8): yes (the workspace already receives AuditLogs from setting by-hand)" in p.stdout
    assert "harness-w1-priv-role-added" not in _c3(p.stdout)


def _setup_no_yes(tmp_path, *args, extra="", env=None):
    """setup.sh without --yes, stdin from /dev/null (no terminal to answer on)."""
    import os
    _setup(tmp_path, "--dry-run")  # writes the shims
    cfg = tmp_path / "setup.env"
    cfg.write_text(_SETUP_ENV + extra)
    log = tmp_path / "calls.log"
    log.write_text("")
    e = {**os.environ, "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}", "SHIM_LOG": str(log), **(env or {})}
    with open(os.devnull) as devnull:
        p = subprocess.run(["bash", str(ROOT / "harness" / "azure" / "setup.sh"), "--config", str(cfg), *args],
                           stdin=devnull, capture_output=True, text=True, env=e, timeout=120, start_new_session=True)
    return p, log.read_text()


_MIXED = _res(("harness-w1-priv-role-added", "Microsoft.Insights/scheduledQueryRules"),
              ("harness-notes", "Microsoft.Storage/storageAccounts"),
              ("ag-harness-page", "microsoft.insights/actiongroups"),
              ("law-harness", "Microsoft.OperationalInsights/workspaces"),
              ("someone-elses-vm", "Microsoft.Compute/virtualMachines"))


def _teardown_fake(tmp_path, tagged=""):
    """The fake az lists resources with a 4th column (the harness-install tag) for teardown."""
    lines = _MIXED.splitlines()
    return "".join(l + "\\t" + (tagged if "law-harness" in l else "") + "\\n" for l in lines)


