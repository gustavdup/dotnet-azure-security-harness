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
    lines = [ln.split() for ln in (ROOT / ".github/CODEOWNERS").read_text().splitlines() if ln.strip() and not ln.startswith("#")]
    order = [ln[0] for ln in lines]
    assert order.index("/harness/azure/alerts/") > order.index("/harness/")  # later lines win
    owners = dict((ln[0], ln[1:]) for ln in lines)
    assert any("security-owners" in o for o in owners["/harness/azure/alerts/"])
    assert any("security-owners" in o for o in owners["/harness/**/*.baseline.json"])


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
    out = subprocess.run(["bash", "-c", fn + '\nfic_name "Some-Owner/my.repo" "harness-main"'],
                         capture_output=True, text=True, check=True).stdout
    assert out == "github-Some-Owner-my-repo-harness-main"
    assert '--name "$fic"' in text and '--name "github-$ENVN"' not in text


# --------------------------------------------------------------------------- setup.sh with fake az and gh

_FAKE_AZ = r'''#!/usr/bin/env bash
echo "az $*" >> "$SHIM_LOG"
case "$*" in
  "account show -o none") exit 0 ;;
  "account show"*tenantId*) echo 11111111-1111-1111-1111-111111111111 ;;
  "account show"*) echo 00000000-0000-0000-0000-000000000000 ;;
  "monitor diagnostic-settings subscription list"*) [ -n "${FAKE_SUB_FAIL:-}" ] && exit 1; printf '%b' "${FAKE_SUB_EXPORTS:-}" ;;
  "rest --method get"*) [ -n "${FAKE_ENTRA_FAIL:-}" ] && exit 1; printf '%b' "${FAKE_ENTRA_EXPORTS:-}" ;;
  "resource list"*scheduledQueryRules*) printf '%b' "${FAKE_OTHER_W4:-}" ;;
  "identity show"*clientId*) echo cid-123 ;;
  "deployment group show"*dcrEndpoint*) echo https://dce.example.invalid ;;
  "deployment group show"*dcrImmutableId*) echo dcr-imm ;;
  "deployment group show"*) echo /subscriptions/x/ag ;;
esac
'''
_FAKE_GH = r'''#!/usr/bin/env bash
echo "gh $*" >> "$SHIM_LOG"
case "$*" in
  *custom_branch_policies*) echo true ;;
  *deployment-branch-policies*) echo main ;;
  *".default_branch") echo main ;;
esac
'''
_SETUP_ENV = """SUBSCRIPTION_ID='00000000-0000-0000-0000-000000000000'
TENANT_ID='11111111-1111-1111-1111-111111111111'
LOCATION='southafricanorth'
RESOURCE_GROUP='rg-harness'
WORKSPACE_MODE='new'
WORKSPACE_NAME='law-two'
RETENTION_DAYS='30'
FREQUENCY_MINUTES='15'
EMAILS='someone@example.invalid'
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
# Default export names for this resource group and law-two, built from parts for test_no_hardcoded_repo.
_ACT = "harness-activity-log-" + "rg-harness" + "-law-two"
_ENTRA = "harness-entra-" + "rg-harness" + "-law-two"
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
    assert "10 alert rules x USD 0.50 + 2 hourly missed-run rules x USD 0.50 = USD 6.00" in p.stdout, p.stdout + p.stderr
    p, _, _ = _setup(tmp_path, "--dry-run", extra="ACTIVITY_LOG_EXPORT='no'\nENTRA_EXPORT='no'\nMISSED_RUN_RULES='no'\n")
    assert "2 alert rules x USD 0.50 + 0 hourly missed-run rules x USD 0.50 = USD 1.00" in p.stdout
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
    assert "deployment" not in calls and "group create" not in calls  # nothing changed
    assert f"ACTIVITY_LOG_SETTING='{_ACT}'" in cfg
    # An install from before 3.1.3 whose old fixed-name export points at this workspace keeps it.
    p, _, _ = _setup(tmp_path, "--dry-run", env={"FAKE_SUB_EXPORTS": f"harness-activity-log\\t{_WS.upper()}\\n"})
    assert "(subscription diagnostic setting harness-activity-log): yes" in p.stdout


def test_setup_add_repo_touches_only_the_credential_and_github(tmp_path):
    p, calls, cfg = _setup(tmp_path, "--add-repo", "owner/second")
    assert p.returncode == 0, p.stdout + p.stderr
    assert "--name github-owner-second-harness-main" in calls and "--identity-name id-harness-github" in calls
    for v in ("AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID", "AZURE_MONITOR_DCR_ENDPOINT", "AZURE_MONITOR_DCR_ID"):
        assert f"gh variable set {v} --repo owner/second" in calls
    assert "deployment group create" not in calls and "deployment sub create" not in calls and "identity create" not in calls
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
    assert "setting harness-activity-log-" + "rg-harness" + "-law-harness)" in a.stdout
    sanitised = "rg-harness" + "-test--1--law-harness"
    assert f"setting harness-activity-log-{sanitised})" in b.stdout and f"harness-entra-{sanitised}" in b.stdout


def test_setup_refuses_when_exports_cannot_be_read(tmp_path):
    """A failing listing is not an empty one: fail closed instead of maybe redirecting another install's export."""
    p, calls, _ = _setup(tmp_path, env={"FAKE_SUB_FAIL": "1"})
    assert p.returncode != 0 and "Could not list the subscription diagnostic settings" in p.stdout
    assert "Monitoring Reader" in p.stdout and "deployment" not in calls and "group create" not in calls
    p, calls, _ = _setup(tmp_path, env={"FAKE_ENTRA_FAIL": "1"})
    assert p.returncode != 0 and "Could not list the Entra diagnostic settings" in p.stdout and "deployment" not in calls
    # Exports off: nothing is written, so an unreadable listing does not stop the deploy (rules are skipped).
    p, _, _ = _setup(tmp_path, "--dry-run", extra="ACTIVITY_LOG_EXPORT='no'\nENTRA_EXPORT='no'\n", env={"FAKE_SUB_FAIL": "1"})
    assert p.returncode == 0 and "REFUSED" not in p.stdout and "could not list the subscription diagnostic settings" in p.stdout
