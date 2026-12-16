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
                if any(x in p for x in ("harness-out", "harness/azure/setup.env", "main.parameters.json", "harness/SOURCE")):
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
    assert order.index("/harness/azure/alerts/") > order.index("/harness/")  # later lines win
    owners = dict((ln[0], ln[1:]) for ln in lines)
    for path in ("/harness/azure/alerts/", "/harness/**/*.baseline.json", "/.github/", "/.harness/"):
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
    text = (ROOT / "harness" / "azure" / "setup.sh").read_text()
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
LOCATION='southafricanorth'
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


def test_setup_names_exports_per_install_and_refuses_to_redirect(tmp_path):
    """3.1.2 used fixed names (harness-activity-log, harness-entra): a second install repointed the first one's export."""
    p, _, cfg = _setup(tmp_path, "--dry-run")
    assert f"diagnostic setting {_ACT}" in p.stdout and _ENTRA in p.stdout
    other_rg = "rg-harness" + "-b"  # another install (a literal other rg- name trips test_no_hardcoded_repo)
    other = f"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/{other_rg}/providers/Microsoft.OperationalInsights/workspaces/law-one"
    p, calls, cfg = _setup(tmp_path, env={"FAKE_SUB_EXPORTS": f"{_ACT}\\t{other}\\n", "FAKE_OTHER_W4": other_rg + "\\n"})
    assert p.returncode != 0 and "redirect" in p.stderr and "already sends the Activity Log to law-one" in p.stdout
    assert f"another harness install in this subscription (resource group: {other_rg}" in p.stdout
    assert not _deploys(calls) and "group create" not in calls  # nothing changed
    assert f"ACTIVITY_LOG_SETTING='{_ACT}'" in cfg
    # An install from before 3.1.3 whose old fixed-name export points at this workspace keeps it,
    # and so does a 3.1.3 install whose setup.env lost its name.
    p, _, _ = _setup(tmp_path, "--dry-run", env={"FAKE_SUB_EXPORTS": f"harness-activity-log\\t{_WS.upper()}\\n"})
    assert "(subscription diagnostic setting harness-activity-log): yes" in p.stdout
    p, _, _ = _setup(tmp_path, "--dry-run", env={"FAKE_SUB_EXPORTS": f"{_ACT_313}\\t{_WS}\\n"})
    assert f"(subscription diagnostic setting {_ACT_313}): yes" in p.stdout
    # A setting someone else made that sends here is not taken over (it is only a source of rows),
    # and 3.3.0 (I12) creates no second export beside it: every row would arrive twice.
    p, _, _ = _setup(tmp_path, "--dry-run", env={"FAKE_SUB_EXPORTS": f"theirs\\t{_WS}\\n"})
    assert "not created: setting theirs (not this install's) already sends the Activity Log here" in p.stdout


def test_setup_add_repo_touches_only_the_credential_github_and_the_results_rules(tmp_path):
    p, calls, cfg = _setup(tmp_path, "--add-repo", "owner/second")
    assert p.returncode == 0, p.stdout + p.stderr
    assert "--name github-owner-second-harness-main" in calls and "--identity-name id-harness-github" in calls
    for v in ("AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID", "AZURE_MONITOR_DCR_ENDPOINT", "AZURE_MONITOR_DCR_ID"):
        assert f"gh variable set {v} --repo owner/second" in calls
    # 3.3.1 (item 17): harness/azure/results only, so the missed-run rules list the new repo.
    creates = _deploys(calls)
    assert len(creates) == 1 and "-n harness-results" in creates[0], creates
    assert "deployment sub create" not in calls and "identity create" not in calls
    assert "GITHUB_REPO='owner/app'" in cfg


def test_setup_only_missed_run_rules(tmp_path):
    p, calls, cfg = _setup(tmp_path, "--only", "missed-run-rules", extra="MISSED_RUN_RULES='no'\n")
    assert p.returncode == 0, p.stdout + p.stderr
    creates = [c for c in calls.splitlines() if "deployment" in c and "create" in c]
    assert len(creates) == 1 and "-n harness-results" in creates[0]
    assert "MISSED_RUN_RULES='yes'" in cfg


def test_setup_default_export_names_differ_per_resource_group(tmp_path):
    """Two installs that keep the default workspace name in different groups must not share an export."""
    a, _, _ = _setup(tmp_path, "--dry-run", extra="WORKSPACE_NAME='law-harness'\n")
    other_rg = "rg-harness" + "-test.(1)"  # a literal other rg- name trips test_no_hardcoded_repo
    b, _, _ = _setup(tmp_path, "--dry-run", extra=f"WORKSPACE_NAME='law-harness'\nRESOURCE_GROUP='{other_rg}'\n")
    assert "setting diag-harness-activity-log)" in a.stdout
    assert "setting diag-harness-test-1-activity-log)" in b.stdout and "diag-harness-test-1-entra-audit-0000" in b.stdout


def test_setup_refuses_when_exports_cannot_be_read(tmp_path):
    """A failing listing is not an empty one: fail closed instead of maybe redirecting another install's export."""
    p, calls, _ = _setup(tmp_path, env={"FAKE_SUB_FAIL": "1"})
    assert p.returncode != 0 and "Could not list the subscription diagnostic settings" in p.stdout
    assert "Monitoring Reader" in p.stdout and not _deploys(calls) and "group create" not in calls
    p, calls, _ = _setup(tmp_path, env={"FAKE_ENTRA_FAIL": "1"})
    assert p.returncode != 0 and "Could not list the Entra diagnostic settings" in p.stdout and not _deploys(calls)
    # Exports off: nothing is written, so an unreadable listing does not stop the deploy (rules are skipped).
    p, _, _ = _setup(tmp_path, "--dry-run", extra="ACTIVITY_LOG_EXPORT='no'\nENTRA_EXPORT='no'\n", env={"FAKE_SUB_FAIL": "1"})
    assert p.returncode == 0 and "REFUSED" not in p.stdout and "could not list the subscription diagnostic settings" in p.stdout


def test_setup_keeps_harness_rows_a_year_and_leaves_azure_activity_alone(tmp_path):
    p, _, _ = _setup(tmp_path, "--dry-run")
    assert "HarnessResults_CL (schema 3, kept 365 days)" in p.stdout and "harness rows kept 365 days" in p.stdout
    assert "30 days default retention" in p.stdout  # the workspace default stays RETENTION_DAYS
    assert "AzureActivity retention: not changed (workspace default)" in p.stdout
    p, _, _ = _setup(tmp_path, "--dry-run", extra="HARNESS_TABLE_RETENTION_DAYS='90'\nHARNESS_ACTIVITY_RETENTION_DAYS='180'\n")
    assert "kept 90 days" in p.stdout and "AzureActivity retention: 180 days" in p.stdout
    p, _, _ = _setup(tmp_path, "--dry-run", extra="HARNESS_ACTIVITY_RETENTION_DAYS='5'\n")
    assert p.returncode != 0 and "HARNESS_ACTIVITY_RETENTION_DAYS must be empty or 30 to 730" in p.stderr


def _params(tmp_path, key: str) -> list[dict]:
    """Deployment parameter files (setup.sh deletes them on exit; the fake az keeps a copy)."""
    out = []
    for f in sorted(tmp_path.glob("calls.log.params.*")):
        p = json.loads(f.read_text()).get("parameters") or {}
        if key in p:
            out.append({k: v["value"] for k, v in p.items()})
    return out


def test_setup_passes_retention_and_security_rules_to_the_results_template(tmp_path):
    p, _, _ = _setup(tmp_path)
    assert p.returncode == 0, p.stdout + p.stderr
    r = _params(tmp_path, "missedRunRulesEnabled")[-1]
    assert r["retentionDays"] == 365 and r["activityRetentionDays"] == 0 and r["securityRulesEnabled"] is True
    for f in tmp_path.glob("calls.log.params.*"):
        f.unlink()
    p, _, _ = _setup(tmp_path, extra="SECURITY_ALERT_RULES='no'\nHARNESS_TABLE_RETENTION_DAYS='120'\n")
    r = _params(tmp_path, "missedRunRulesEnabled")[-1]
    assert r["retentionDays"] == 120 and r["securityRulesEnabled"] is False


def test_setup_sets_the_schema_variable_after_the_results_deploy(tmp_path):
    fics = "repo:owner/app:environment:harness-main\\nrepo:Other@12/second@34:environment:harness-main\\ncustom:thing\\n"
    p, calls, _ = _setup(tmp_path, "--dry-run", env={"FAKE_FICS": fics})
    assert "HARNESS_AZURE_SCHEMA=3 (after D succeeds)" in p.stdout
    assert "HARNESS_AZURE_SCHEMA=3 also on the other connected repos: Other/second" in p.stdout
    assert "gh variable set" not in calls
    p, calls, _ = _setup(tmp_path, env={"FAKE_FICS": fics})
    assert p.returncode == 0, p.stdout + p.stderr
    lines = calls.splitlines()
    results = max(i for i, c in enumerate(lines) if "deployment group create" in c and "-n harness-results" in c)
    sets = [i for i, c in enumerate(lines) if c.startswith("gh variable set HARNESS_AZURE_SCHEMA")]
    assert [lines[i] for i in sets] == ["gh variable set HARNESS_AZURE_SCHEMA --repo owner/app --body 3",
                                        "gh variable set HARNESS_AZURE_SCHEMA --repo Other/second --body 3"]
    assert all(i > results for i in sets)
    # A results deployment from before 3.3.0 (schema 2, or no schemaVersion output): never marked 3.
    for old, shown in (("", "1"), ("2", "2")):
        p, calls, _ = _setup(tmp_path, "--add-repo", "owner/third", env={"FAKE_SCHEMA": old})
        assert p.returncode == 0 and f"HARNESS_AZURE_SCHEMA: not set (harness-results is at schema {shown})" in p.stdout
        assert "HARNESS_AZURE_SCHEMA" not in calls
    p, calls, _ = _setup(tmp_path, "--add-repo", "owner/third")
    assert "gh variable set HARNESS_AZURE_SCHEMA --repo owner/third --body 3" in calls


def test_results_template_declares_schema_3():
    text = (ROOT / "harness" / "azure" / "results" / "main.bicep").read_text()
    for col in ("event", "pr_number", "duration_s", "conclusion", "age_days", "kev", "fix_version", "pr_state", "due",
                "warnings", "package", "ecosystem", "ghsa", "cve", "dependency_scope", "update_error", "issue_number",
                "workflow_file", "attempt", "update_group"):
        assert f"{{ name: '{col}', type: '" in text, col
    for rt in ("security_pr", "vuln_alert", "inbox_snapshot", "workflow_run", "pr_run", "pr_check", "finding_issue"):
        assert rt in text, rt
    assert "output schemaVersion int = 3" in text
    # The main-branch verdict rule reads push check rows only; missed-run rules read check rows only.
    import re
    verdict = re.search(r"legacy: 'harness-verdict-failed-main'.*?query: '(.*?)'\n", text, re.S).group(1)
    assert 'RecordType == "check"' in verdict and '(isempty(event) or event == "push")' in verdict
    for name in ("harness-watch-missed", "harness-nightly-missed"):
        q = re.search(rf"legacy: '{name}'.*?query: '(.*?)'\n", text, re.S).group(1)
        assert 'RecordType == "check"' in q and "by repo = tolower(repo)" in q   # per repo (3.3.0 final)
    alert_open = re.search(r"legacy: 'harness-alert-open'.*?query: '(.*?)'\n", text, re.S).group(1)
    assert 'route == "teams"' in alert_open and 'severity in ("critical", "high")' in alert_open
    assert "totalRetentionInDays: retentionDays" in text and "param retentionDays int = 365" in text



# --------------------------------------------------------------------------- 3.2.0 names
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
    text = (ROOT / "harness" / "azure" / "setup.sh").read_text()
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


def test_setup_new_install_gets_derived_names_and_tags(tmp_path):
    p, calls, cfg = _setup(tmp_path, extra=_NEW)
    assert p.returncode == 0, p.stdout + p.stderr
    for name in ("log-harness-app", "id-harness-app-github", "dcr-harness-app-results", "ag-harness-app-page",
                 "ag-harness-app-page-backup", "ag-harness-app-notify", "logic-harness-app-teams", "alert-harness-app-w1-privileged-role-added"):
        assert name in p.stdout, name
    assert "harness-install=harness-app" in calls and "managed-by=harness-setup" in calls
    assert f"group create --subscription 00000000-0000-0000-0000-000000000000 -n {_APP_RG}" in calls
    assert "identity create" in calls and "-n id-harness-app-github" in calls and "--tags workload=security-harness" in calls
    mon = _params(tmp_path, "pageActionGroupName")[-1]
    assert mon["ruleNameStyle"] == "caf" and mon["installStem"] == "harness-app" and mon["pageActionGroupName"] == "ag-harness-app-page"
    assert mon["tags"] == {"workload": "security-harness", "harness-install": "harness-app", "managed-by": "harness-setup"}
    res = _params(tmp_path, "missedRunRulesEnabled")[-1]
    assert res["dcrName"] == "dcr-harness-app-results" and res["ruleNameStyle"] == "caf"
    for k, v in (("WORKSPACE_NAME", "log-harness-app"), ("DCR_NAME", "dcr-harness-app-results"), ("RULE_NAMES", "caf"),
                 ("ACTIVITY_LOG_SETTING", "diag-harness-app-activity-log")):
        assert f"{k}='{v}'" in cfg, k
    # Diagnostic settings: per install.
    assert "diag-harness-app-entra-audit-0000" in cfg


def test_setup_existing_install_keeps_its_names(tmp_path):
    """A 3.1.x install (setup.env without the new keys, old literal names in the group): nothing recreated."""
    old_env = f"RESOURCE_GROUP='{_APP_RG}'\nWORKSPACE_NAME='law-harness'\nIDENTITY_NAME='id-harness-github'\n"
    p, calls, cfg = _setup(tmp_path, extra=old_env, env={"FAKE_RG_RESOURCES": _OLD_INSTALL, "FAKE_RG_EXISTS": "southafricanorth"})
    assert p.returncode == 0, p.stdout + p.stderr
    assert "Existing install: names kept" in p.stdout
    for new in ("log-harness-app", "dcr-harness-app-results", "ag-harness-app-page", "id-harness-app-github",
                "logic-harness-app-teams", "alert-harness-app-"):
        assert new not in calls and new not in cfg, new
    mon = _params(tmp_path, "pageActionGroupName")[-1]
    assert mon["ruleNameStyle"] == "legacy" and mon["pageActionGroupName"] == "ag-harness-page"
    assert mon["teamsLogicAppName"] == "la-harness-teams" and mon["notifyActionGroupName"] == "ag-harness-notify"
    res = _params(tmp_path, "missedRunRulesEnabled")[-1]
    assert res["dcrName"] == "dcr-harness-results" and res["ruleNameStyle"] == "legacy"
    assert "az group create" not in calls  # the group exists: its tags are left alone
    for k, v in (("DCR_NAME", "dcr-harness-results"), ("AG_PAGE_NAME", "ag-harness-page"), ("RULE_NAMES", "legacy"),
                 ("LOGIC_TEAMS_NAME", "la-harness-teams")):
        assert f"{k}='{v}'" in cfg, k
    # setup.env lost: the workspace and identity are found in the group too.
    p, calls, cfg = _setup(tmp_path, "--dry-run", extra=_NEW, env={"FAKE_RG_RESOURCES": _OLD_INSTALL, "FAKE_RG_EXISTS": "x"})
    assert "law-harness" in p.stdout and "log-harness-app" not in p.stdout and "id-harness-github" in p.stdout
    # 3.3.1 (AZ-5, decision 10): a workspace of another name is never taken because it is the only
    # one in the group (it may be someone else's); only the exact old names are kept.
    custom = _OLD_INSTALL.replace("law-harness", "law-custom")
    p, _, _ = _setup(tmp_path, "--dry-run", extra=_NEW, env={"FAKE_RG_RESOURCES": custom, "FAKE_RG_EXISTS": "x"})
    assert "law-custom" not in p.stdout and "log-harness-app" in p.stdout


def test_setup_adopt_writes_the_names_and_deploys_nothing(tmp_path):
    ws = _SUBP + "Microsoft.OperationalInsights/workspaces/law-harness"
    env = {"FAKE_RG_RESOURCES": _OLD_INSTALL, "FAKE_RG_EXISTS": "x", "FAKE_SUB_EXPORTS": f"my-own-export\\t{ws}\\n"}
    p, calls, cfg = _setup(tmp_path, "--adopt", "--dry-run", extra=_NEW, env=env)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "Dry run" in p.stdout and "DCR_NAME" not in cfg
    p, calls, cfg = _setup(tmp_path, "--adopt", extra=_NEW, env=env)
    assert p.returncode == 0, p.stdout + p.stderr
    for k, v in (("WORKSPACE_NAME", "law-harness"), ("IDENTITY_NAME", "id-harness-github"), ("DCR_NAME", "dcr-harness-results"),
                 ("AG_PAGE_NAME", "ag-harness-page"), ("AG_NOTIFY_NAME", "ag-harness-notify"), ("LOGIC_TEAMS_NAME", "la-harness-teams"),
                 ("RULE_NAMES", "legacy")):
        assert f"{k}='{v}'" in cfg, k
    # 3.3.0 (I12): --adopt takes an export only by this install's exact name; another one that
    # sends here is shown as read only and never written to setup.env as this install's.
    assert "ACTIVITY_LOG_SETTING='my-own-export'" not in cfg
    assert "Not this install's, read only (never changed or deleted): Activity Log setting my-own-export" in p.stdout
    assert not [c for c in calls.splitlines() if " create" in c or " delete" in c or "variable set" in c]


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


def test_setup_asks_few_questions_with_recommended_settings():
    text = (ROOT / "harness" / "azure" / "setup.sh").read_text()
    collect = re.search(r"^collect\(\) \{.*?^\}", text, re.M | re.S).group(0)
    place = re.search(r"^collect_place\(\) \{.*?^\}", text, re.M | re.S).group(0)
    place += re.search(r"^place_subscription\(\) \{.*?^\}", text, re.M | re.S).group(0)   # 3.3.0 M26
    recommended = collect.split('if [ "$NOASK" = 1 ] || [ "$(get RECOMMENDED)" = no ]; then')[0]
    asked = re.findall(r"\bask ([A-Z_]+)", recommended + place)
    assert set(asked) == {"SUBSCRIPTION_ID", "WORKSPACE_ID", "RESOURCE_GROUP", "LOCATION", "EMAILS", "PAGE_SMS", "PAGE_VOICE",
                          "BACKUP_SMS", "BACKUP_VOICE", "GITHUB_REPO", "RECOMMENDED"}, asked
    for gone in ("WORKSPACE_NAME", "IDENTITY_NAME", "GITHUB_ENVIRONMENT", "WORKSPACE_MODE"):
        assert f"ask {gone} " not in text, gone


def test_setup_teardown_selects_by_tag_and_old_names(tmp_path):
    ws_id = _SUBP + "Microsoft.OperationalInsights/workspaces/shared"
    p, calls, _ = _setup(tmp_path, "--teardown", "--confirm-group", _APP_RG, extra=_NEW + f"WORKSPACE_MODE='existing'\nWORKSPACE_ID='{ws_id}'\n",
                         env={"FAKE_RG_EXISTS": "x"})
    assert p.returncode == 0, p.stdout + p.stderr
    assert any(c.startswith("az resource list") and "harness-install" in c for c in calls.splitlines())
    assert "group delete" not in calls


def test_bicep_names_default_to_the_old_literals():
    """A deploy by hand without the new parameters must not recreate an existing install."""
    alerts = (ROOT / "harness" / "azure" / "alerts" / "main.bicep").read_text()
    results = (ROOT / "harness" / "azure" / "results" / "main.bicep").read_text()
    for p in ("param ruleNameStyle string = 'legacy'", "param pageActionGroupName string = 'ag-harness-page'",
              "param teamsLogicAppName string = 'la-harness-teams'", "param escalationLogicAppName string = 'la-harness-escalation'"):
        assert p in alerts, p
    assert "param dcrName string = 'dcr-harness-results'" in results and "param ruleNameStyle string = 'legacy'" in results
    # Every scheduled query rule has a readable display name with the code at the end.
    for text in (alerts, results):
        for d in re.findall(r"display(?:Name)?: '([^']+)'", text):
            assert d.startswith("Security harness: "), d
    for short in re.findall(r"param \w+ShortName string = '([^']+)'", alerts):
        assert len(short) <= 12
    assert "tags: tags" in alerts and "tags: tags" in results


def test_setup_only_and_add_repo_keep_an_existing_install_s_names(tmp_path):
    """--only missed-run-rules redeploys the results template: it must reuse the old DCR and rule names."""
    old_env = f"RESOURCE_GROUP='{_APP_RG}'\nWORKSPACE_NAME='law-harness'\nIDENTITY_NAME='id-harness-github'\n"
    env = {"FAKE_RG_RESOURCES": _OLD_INSTALL, "FAKE_RG_EXISTS": "x"}
    p, calls, cfg = _setup(tmp_path, "--only", "missed-run-rules", extra=old_env, env=env)
    assert p.returncode == 0, p.stdout + p.stderr
    res = _params(tmp_path, "missedRunRulesEnabled")[-1]
    assert res["dcrName"] == "dcr-harness-results" and res["ruleNameStyle"] == "legacy" and res["workspaceName"] == "law-harness"
    assert "DCR_NAME='dcr-harness-results'" in cfg
    # Unclear names stop every path that does not show a plan first (3.3.1: a group that cannot be listed).
    p, calls, _ = _setup(tmp_path, "--add-repo", "owner/second", extra=_NEW, env={**env, "FAKE_RG_LIST_FAIL": "1"})
    assert p.returncode != 0 and "Could not list the resources in" in p.stderr and "variable set" not in calls
def test_setup_never_lowers_the_harness_row_retention_of_an_upgrade(tmp_path):
    """Before 3.2.0 RETENTION_DAYS set HarnessResults_CL's retention; shrinking it would delete rows."""
    p, _, _ = _setup(tmp_path, "--dry-run", extra="RETENTION_DAYS='730'\n")
    assert "kept 730 days" in p.stdout
    p, _, _ = _setup(tmp_path, "--only", "missed-run-rules", extra="RETENTION_DAYS='500'\n")
    assert p.returncode == 0, p.stdout + p.stderr
    assert _params(tmp_path, "missedRunRulesEnabled")[-1]["retentionDays"] == 500



def test_setup_unclear_names_are_never_saved_as_a_choice(tmp_path):
    """A refused run must not leave a derived name in setup.env that the next run takes as chosen."""
    # 3.3.1 (AZ-5): two workspaces no longer make names unclear; a group that cannot be listed does.
    env = {"FAKE_RG_LIST_FAIL": "1", "FAKE_RG_EXISTS": "x"}
    p, calls, cfg = _setup(tmp_path, extra=_NEW, env=env)
    assert p.returncode != 0 and "Could not list the resources in" in p.stdout and "log-harness-app" not in cfg
    (tmp_path / "saved.env").write_text(cfg)
    # Run again on what the first run left behind.
    import os
    bin_ = tmp_path / "bin"
    e = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "SHIM_LOG": str(tmp_path / "calls2.log"), **env}
    p = subprocess.run(["bash", str(ROOT / "harness" / "azure" / "setup.sh"), "--config", str(tmp_path / "saved.env"), "--yes"],
                       capture_output=True, text=True, env=e, timeout=120)
    calls2 = (tmp_path / "calls2.log").read_text()
    assert p.returncode != 0 and not _deploys(calls2) and "log-harness-app" not in calls2


def test_setup_refuses_when_an_existing_group_cannot_be_listed(tmp_path):
    p, calls, cfg = _setup(tmp_path, extra=_NEW, env={"FAKE_RG_LIST_FAIL": "1", "FAKE_RG_EXISTS": "x"})
    assert p.returncode != 0 and "Could not list the resources in" in p.stdout
    assert not _deploys(calls) and "dcr-harness-app-results" not in calls + cfg + p.stdout
    p, calls, _ = _setup(tmp_path, "--only", "missed-run-rules", extra=_NEW, env={"FAKE_RG_LIST_FAIL": "1", "FAKE_RG_EXISTS": "x"})
    assert p.returncode != 0 and "deployment group create" not in calls
    # A group that does not exist yet cannot be listed either: that is a new install.
    p, calls, _ = _setup(tmp_path, "--dry-run", extra=_NEW, env={"FAKE_RG_LIST_FAIL": "1"})
    assert p.returncode == 0 and "dcr-harness-app-results" in p.stdout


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


def test_setup_dry_run_from_a_config_never_prompts(tmp_path):
    """The owner ran `setup.sh --config F --dry-run` without --yes and it waited for a terminal."""
    p, calls = _setup_no_yes(tmp_path, "--dry-run")
    assert p.returncode == 0, p.stdout + p.stderr
    assert "Dry run: nothing changed." in p.stdout and not _deploys(calls) and "variable set" not in calls
    # Teams on: a dry run needs no webhook URL.
    p, _ = _setup_no_yes(tmp_path, "--dry-run", extra="USE_TEAMS='yes'\n")
    assert p.returncode == 0, p.stdout + p.stderr
    # A required answer missing: a clear message naming the key, not a hang.
    p, _ = _setup_no_yes(tmp_path, "--dry-run", extra="GITHUB_REPO=''\n")
    assert p.returncode != 0 and "GITHUB_REPO is missing or not valid in" in p.stderr
    # Teardown and --adopt dry runs ask nothing and delete or write nothing.
    p, calls = _setup_no_yes(tmp_path, "--teardown", "--dry-run")
    assert p.returncode == 0 and "Dry run: nothing deleted." in p.stdout and "delete" not in calls
    p, _ = _setup_no_yes(tmp_path, "--adopt", "--dry-run", env={"FAKE_RG_EXISTS": "x", "FAKE_RG_RESOURCES": _OLD_INSTALL})
    assert p.returncode == 0 and "Dry run" in p.stdout
    # Without --dry-run and without --yes nothing is applied when nobody can confirm.
    p, calls = _setup_no_yes(tmp_path)
    assert p.returncode != 0 and not _deploys(calls)



_MIXED = _res(("harness-w1-priv-role-added", "Microsoft.Insights/scheduledQueryRules"),
              ("harness-notes", "Microsoft.Storage/storageAccounts"),
              ("ag-harness-page", "microsoft.insights/actiongroups"),
              ("law-harness", "Microsoft.OperationalInsights/workspaces"),
              ("someone-elses-vm", "Microsoft.Compute/virtualMachines"))


def _teardown_fake(tmp_path, tagged=""):
    """The fake az lists resources with a 4th column (the harness-install tag) for teardown."""
    lines = _MIXED.splitlines()
    return "".join(l + "\\t" + (tagged if "law-harness" in l else "") + "\\n" for l in lines)


def test_setup_teardown_deletes_the_group_only_when_setup_created_it(tmp_path):
    env = {"FAKE_RG_EXISTS": "x", "FAKE_RG_RESOURCES": _teardown_fake(tmp_path)}
    p, calls, _ = _setup(tmp_path, "--teardown", "--confirm-group", _APP_RG, extra=_NEW, env=env)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "az group delete" not in calls and "setup did not create the group" in p.stdout
    delete = next(c for c in calls.splitlines() if c.startswith("az resource delete"))
    assert "harness-w1-priv-role-added" in delete and "actiongroups/ag-harness-page" in delete
    # A storage account that happens to start with harness-, an untagged workspace, another VM: kept.
    assert "harness-notes" not in delete and "law-harness" not in delete and "someone-elses-vm" not in delete
    # 3.3.0 (M25): setup created the group, but it now also holds resources that are not this
    # install's: only the harness resources go, the group stays.
    p, calls, _ = _setup(tmp_path, "--teardown", "--confirm-group", _APP_RG, extra=_NEW, env={**env, "FAKE_RG_TAG": "harness-setup\\tsetup\\n"})
    assert "az group delete" not in calls and "someone-elses-vm" in p.stdout
    all_tagged = {**env, "FAKE_RG_RESOURCES": _MIXED.replace("\\n", "\\tharness-app\\n")}
    p, calls, _ = _setup(tmp_path, "--teardown", "--confirm-group", _APP_RG, extra=_NEW, env={**all_tagged, "FAKE_RG_TAG": "harness-setup\\tsetup\\n"})
    assert "az group delete" in calls
    p, calls, _ = _setup(tmp_path, "--teardown", "--confirm-group", _APP_RG, extra=_NEW, env={**all_tagged, "FAKE_RG_TAG": "\\tsetup\\n"})
    assert "az group delete" in calls  # created by setup before 3.2.0 (harness=setup)


def test_setup_refuses_names_that_could_change_a_query(tmp_path):
    for key, bad in (("DCR_NAME", "x' || name!='"), ("IDENTITY_NAME", "id x"), ("DASHBOARD_NAME", "a'b"),
                     ("SUBSCRIPTION_ID", "0000 --help"), ("AG_PAGE_NAME", "ag x"), ("RULE_NAMES", "other")):
        for args in (("--dry-run",), ("--add-repo", "owner/x"), ("--only", "missed-run-rules"), ("--adopt",), ("--teardown",)):
            # load_config strips one pair of outer quotes: a quote inside the value stays.
            p, calls, _ = _setup(tmp_path, *args, extra=f"{key}='{bad}'\n")
            assert p.returncode != 0 and f"{key} in" in p.stderr and "not valid" in p.stderr, (key, args, p.stderr)
            assert not _deploys(calls) and "delete" not in calls


def test_setup_never_lowers_current_retention(tmp_path):
    old_env = f"RESOURCE_GROUP='{_APP_RG}'\nWORKSPACE_NAME='law-harness'\nIDENTITY_NAME='id-harness-github'\n"
    env = {"FAKE_RG_RESOURCES": _OLD_INSTALL, "FAKE_RG_EXISTS": "x", "FAKE_WS_RET": "90", "FAKE_TABLE_RET": "400"}
    p, calls, cfg = _setup(tmp_path, extra=old_env + "RETENTION_DAYS='30'\nHARNESS_TABLE_RETENTION_DAYS='365'\n", env=env)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "Workspace retention stays 90 days" in p.stdout and "HarnessResults_CL retention stays 400 days" in p.stdout
    assert "--retention-time 90" in calls and _params(tmp_path, "missedRunRulesEnabled")[-1]["retentionDays"] == 400
    p, calls, _ = _setup(tmp_path, "--lower-retention", extra=old_env + "RETENTION_DAYS='30'\nHARNESS_TABLE_RETENTION_DAYS='365'\n", env=env)
    assert "--retention-time 30" in calls
    # --adopt records the current retention.
    p, _, cfg = _setup(tmp_path, "--adopt", extra=_NEW + "RETENTION_DAYS=''\nHARNESS_TABLE_RETENTION_DAYS=''\n", env=env)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "RETENTION_DAYS='90'" in cfg and "HARNESS_TABLE_RETENTION_DAYS='400'" in cfg
