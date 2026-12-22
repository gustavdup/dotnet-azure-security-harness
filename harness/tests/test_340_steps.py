"""3.4.0 (G2): the GitHub part's steps and upgrade (plan 2.1, 2.6, 4.1; decisions D9, D12; group V).

Against the stub az and gh of test_fix330_F_setup.py, extended here (STEPS_AZ) with what the GitHub
part reads: deployment records (installed steps, stepRevision, the drift record), the scheduled query
rules and dashboards a deployment leaves behind, and az resource show. Proves: each step issues
exactly its deployment (plus its drift record) and nothing else; W-4 follows ACTIVITY_LOG_IN_WORKSPACE
(recorded by estate-logs), never a read of the subscription's diagnostic settings; the stale W-4 is
deleted only with --remove-stale-rules; upgrade asks nothing, says up front that it pages through W-4,
deploys the GitHub part and core or notify only when their revision rose; no delete and no complete
mode anywhere in the GitHub part; the Bicep files carry the rule list, the 3.4.0 workflow keys, the
W-4 tags filter and the dashboard link markers."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import test_fix330_F_setup as S

ROOT = Path(__file__).resolve().parents[2]
AZURE = ROOT / "harness" / "azure"
QUESTIONS = json.loads((AZURE / "setup-questions.json").read_text())
RULES_GITHUB = QUESTIONS["rules"]["github"]
# The revision of step core this harness ships (4.0.0 raised it): the sandbox has it deployed.
CORE_REV = str(next(s["revision"] for s in QUESTIONS["steps"] if s["id"] == "core"))
STEM = "harness"   # rg-harness

STEPS_AZ = S.AZ   # the shared stub knows the GitHub part (test_fix330_F_setup._GITHUB_PART)
INSTALLED = "harness-core,harness-notify"
BASE_CFG = {"AG_PAGE_NAME": "ag-harness-page", "AG_NOTIFY_NAME": "ag-harness-notify", "WORKSPACE_NAME": "log-harness"}


class Sandbox:
    """One install: the sandbox tree, its answers and the stub state survive between runs."""

    def __init__(self, tmp_path, cfg_over=None, steps=None):
        self.tmp = tmp_path
        self.script, self.cfg, self.stub, self.bin = S._sandbox(tmp_path, S.SELECTED, ("branch:main",),
                                                                 cfg_over={**BASE_CFG, **(cfg_over or {})})
        (self.bin / "az").write_text(STEPS_AZ)
        for name, text in (steps or {}).items():
            (self.script.parent / "steps" / name).write_text(text)

    def run(self, args, env=None, yes=True):
        calls_file = self.stub / "calls.jsonl"
        start = len(calls_file.read_text().splitlines()) if calls_file.exists() else 0
        e = {"PATH": f"{self.bin}:/usr/bin:/bin", "HOME": str(self.tmp), "STUB_DIR": str(self.stub), "STUB_SUB": S.SUB,
             "STUB_TENANT": S.TENANT, "STUB_REPO": S.REPO, "LANG": "C", "STUB_INSTALLED": INSTALLED,
             "STUB_RULES_GITHUB": json.dumps(RULES_GITHUB), "STUB_REV_harness_core": CORE_REV,
             # notify is deployed at the shipped revision (3.4.0 G12 raised it for the page-text group)
             "STUB_REV_harness_notify": str(next(s["revision"] for s in QUESTIONS["steps"] if s["id"] == "notify"))}
        e.update(env or {})
        cmd = ["bash", str(self.script), "--config", str(self.cfg)] + (["--yes"] if yes else []) + args
        p = subprocess.run(cmd, env=e, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300)
        calls = [json.loads(x) for x in calls_file.read_text().splitlines()[start:]] if calls_file.exists() else []
        return p, calls

    def rules(self):
        f = self.stub / "rules.json"
        return json.loads(f.read_text()) if f.exists() else []

    def set_rules(self, rules):
        (self.stub / "rules.json").write_text(json.dumps(rules))


def deployments(calls):
    return [c["argv"][c["argv"].index("-n") + 1] for c in calls
            if c["tool"] == "az" and c["argv"][:3] == ["deployment", "group", "create"]]


def writes(calls):
    verbs = ("create", "delete", "update", "set", "assign", "put", "add", "remove", "register", "tag")
    return [c for c in calls if c["argv"][:2] != ["account", "show"]
            and any(v in c["argv"][:4] for v in verbs)]


def params(calls, name):
    for c in calls:
        if c["tool"] == "az" and c["argv"][:3] == ["deployment", "group", "create"] and name in c["argv"]:
            return {k: v["value"] for k, v in json.loads(c["param_files"][0]["text"])["parameters"].items()}
    raise AssertionError(f"no deployment {name}")


# --------------------------------------------------------------------------------------------- github-alerts

def test_github_alerts_deploys_only_its_rules_and_its_drift_record(tmp_path):
    sb = Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    p, calls = sb.run(["github-alerts"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert deployments(calls) == ["harness-github-alerts", "harness-github-alerts-drift"]
    assert [c for c in writes(calls) if c["argv"][:3] != ["deployment", "group", "create"]] == []
    pr = params(calls, "harness-github-alerts")
    assert pr["installStem"] == STEM and pr["pageActionGroupName"] == "ag-harness-page"
    assert pr["notifyActionGroupName"] == "ag-harness-notify" and pr["activityRulesEnabled"] is True
    assert pr["tags"]["harness-part"] == "github" and pr["tags"]["managed-by"] == "harness-setup"
    assert pr["expectedRepos"] == [S.REPO]
    # the template is github/alerts.bicep, and no other file
    create = next(c for c in calls if c["argv"][:3] == ["deployment", "group", "create"])
    assert create["argv"][create["argv"].index("-f") + 1].endswith("harness/azure/github/alerts.bicep")
    names = {r["name"] for r in sb.rules()}
    # round 2 B1 (replaces round 1 S1): no ESTATE_REPO is never GITHUB_REPO: no estate rule for a product repo
    assert f"alert-{STEM}-w4-monitoring-changed" in names and f"alert-{STEM}-estate-jobs-missed" not in names
    assert pr.get("estateRepo", "") == ""
    assert "16 harness rules in rg-harness, W-4 included" in p.stdout


def test_github_alerts_plan_says_it_pages_and_changes_nothing(tmp_path):
    sb = Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes", "ESTATE_REPO": "o/harness"})
    p, calls = sb.run(["plan", "github-alerts"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "NOTE: this run pages the on-call owner through W-4" in p.stdout and "github-alerts" in p.stdout
    assert "Cost: 4 rules every 15 minutes x USD 0.50 + 7 hourly rules x USD 0.50 = USD 5.50 per month" in p.stdout
    assert writes(calls) == []


@pytest.mark.parametrize("recorded, w4, text", [
    ("yes", True, "the Activity Log reaches"),
    ("no", False, "ACTIVITY_LOG_IN_WORKSPACE=no"),
    ("", False, "ACTIVITY_LOG_IN_WORKSPACE is not recorded yet"),
])
def test_w4_follows_the_value_estate_logs_records(tmp_path, recorded, w4, text):
    sb = Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": recorded or None})
    p, calls = sb.run(["github-alerts"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert text in p.stdout
    assert params(calls, "harness-github-alerts")["activityRulesEnabled"] is w4
    # group V: github-alerts never reads the subscription's diagnostic settings (Owner on the group is enough)
    assert not [c for c in calls if "diagnostic-settings" in c["argv"] or any("aadiam" in x for x in c["argv"])]


def test_stale_w4_is_refused_and_deleted_only_with_the_override(tmp_path):
    rid = f"/subscriptions/{S.SUB}/resourceGroups/rg-harness/providers/Microsoft.Insights/scheduledQueryRules/alert-{STEM}-w4-monitoring-changed"
    env = {"STUB_RESOURCES": f"alert-{STEM}-w4-monitoring-changed|Microsoft.Insights/scheduledQueryRules|{rid}"}
    sb = Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "no"})
    p, calls = sb.run(["github-alerts"], env=env)
    assert p.returncode == 1 and "--remove-stale-rules" in p.stdout, p.stdout + p.stderr
    assert writes(calls) == []
    p, calls = sb.run(["github-alerts", "--remove-stale-rules"], env=env)
    assert p.returncode == 0, p.stdout + p.stderr
    deletes = [c["argv"] for c in calls if c["argv"][:2] == ["resource", "delete"]]
    assert deletes == [["resource", "delete", "--subscription", S.SUB, "--ids", rid, "-o", "none"]]


def test_estate_jobs_missed_only_with_estate_repo(tmp_path):
    sb = Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes", "ESTATE_REPO": "o/harness"})
    p, calls = sb.run(["github-alerts"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert params(calls, "harness-github-alerts")["estateRepo"] == "o/harness"
    assert f"alert-{STEM}-estate-jobs-missed" in {r["name"] for r in sb.rules()}
    assert "estate-jobs-missed" in p.stdout


def test_upgrade_style_run_uses_defaults_for_unanswered_advanced_keys(tmp_path):
    sb = Sandbox(tmp_path, {"FREQUENCY_MINUTES": None, "MISSED_RUN_RULES": None, "SECURITY_ALERT_RULES": None,
                            "ACTIVITY_LOG_IN_WORKSPACE": "yes"}, )
    # An installed step has its drift record (3.4.0 review S5: a missing one is refused). These name no
    # live resource, so the plan finds nothing to refuse.
    for rec in ("harness-github-alerts-drift", "harness-github-dashboards-drift"):
        (sb.stub / f"record-{rec}.json").write_text(json.dumps({"resources": {"earlier": {"kind": "rule", "fields": {}}}}))
    p, calls = sb.run(["upgrade"], env={"STUB_INSTALLED": INSTALLED + ",harness-github-alerts,harness-github-dashboards"})
    assert p.returncode == 0, p.stdout + p.stderr
    pr = params(calls, "harness-github-alerts")
    assert pr["evaluationFrequencyMinutes"] == 15 and pr["missedRunRulesEnabled"] is True and pr["securityRulesEnabled"] is True


def test_rule_flag_is_refused_for_the_harness_rules(tmp_path):
    sb = Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    p, calls = sb.run(["plan", "github-alerts", "--rule", "w6-exploited-vulnerability"])
    assert p.returncode == 3 and "--rule applies to the team's starter rules" in p.stdout


# --------------------------------------------------------------------------------------------- github-dashboards

def test_github_dashboards_deploys_the_three_named_dashboards(tmp_path):
    sb = Sandbox(tmp_path)
    p, calls = sb.run(["github-dashboards"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert deployments(calls) == ["harness-github-dashboards", "harness-github-dashboards-drift"]
    pr = params(calls, "harness-github-dashboards")
    assert (pr["actionNeededDashboardName"], pr["healthDashboardName"], pr["prsActionsDashboardName"]) == (
        "security-harness-action-needed", "security-harness-health", "security-harness-prs-actions")
    assert pr["tags"]["harness-part"] == "github"
    # 3.4.0 (G10): the definitions come with their markers replaced (lib/dashboard_definition.py)
    for key in ("actionNeededJson", "healthJson", "prsActionsJson"):
        assert "harness-default-" not in pr[key] and "#harness-dashboard-" not in pr[key], key
        assert "/resourceGroups/" in pr[key], key
    assert "Microsoft.Dashboard/dashboards/security-harness-azure-entra" in pr["healthJson"]
    assert "dynamic([])" in pr["healthJson"]   # no ESTATE_REPO: no estate job is expected
    assert not [c for c in calls if c["argv"][:2] == ["provider", "register"]], "registered already: not registered again"
    assert "Action needed:" in p.stdout and "security-harness-prs-actions" in p.stdout
    assert "pages the on-call owner" not in p.stdout   # dashboards are not watched by W-4


def test_github_dashboards_registers_the_provider_only_when_needed(tmp_path):
    sb = Sandbox(tmp_path)
    p, calls = sb.run(["github-dashboards"], env={"STUB_PROVIDER": "NotRegistered"})
    assert p.returncode == 0, p.stdout + p.stderr
    assert [c for c in calls if c["argv"][:2] == ["provider", "register"]]


def test_old_331_dashboards_are_named_not_deleted(tmp_path):
    rows = "|".join(["security-harness-action", "Microsoft.Dashboard/dashboards", "/x/security-harness-action"])
    sb = Sandbox(tmp_path)
    p, calls = sb.run(["plan", "github-dashboards"], env={"STUB_RESOURCES": rows})
    assert "dashboard security-harness-action has a harness 3.3 name" in p.stdout
    assert writes(calls) == []


# --------------------------------------------------------------------------------------------- upgrade

def test_upgrade_redeploys_only_the_github_part_and_says_it_pages_first(tmp_path):
    sb = Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    p, calls = sb.run(["upgrade"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert deployments(calls) == ["harness-github-alerts", "harness-github-alerts-drift",
                                  "harness-github-dashboards", "harness-github-dashboards-drift"]
    out = p.stdout
    assert out.index("PAGES: this upgrade writes resources W-4") < out.index("== github-alerts")
    assert "github-alerts (the harness alert rules)" in out
    for s in ("estate-logs", "estate-alerts", "estate-dashboard", "estate-vpn"):
        assert re.search(rf"^ {s}\s.*never touched by upgrade$", out, re.M), s
    assert re.search(rf"^ core\s+core\s+installed, revision {CORE_REV} \(current\)\s+skipped$", out, re.M)
    assert not [c for c in writes(calls) if c["argv"][:3] != ["deployment", "group", "create"]]


def test_upgrade_asks_no_question(tmp_path):
    """No --yes and no terminal: the only stop is the final yes, never a setting."""
    sb = Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes", "FREQUENCY_MINUTES": None})
    p, calls = sb.run(["upgrade", "--dry-run"], yes=False)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "Dry run: nothing changed." in p.stdout and "missing or not valid" not in p.stderr
    assert writes(calls) == []


FAKE_CORE = """
step_core_plan() { say "PLAN core"; }
step_core_apply() { say "APPLY core"; }
step_core_check() { say "CHECK core"; }
"""


@pytest.mark.parametrize("rev, included", [(CORE_REV, False), (str(int(CORE_REV) - 1), True), ("0", True), ("", True)])
def test_upgrade_includes_core_only_when_its_revision_rose(tmp_path, rev, included):
    sb = Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"}, steps={"core.sh": FAKE_CORE})
    p, calls = sb.run(["upgrade"], env={"STUB_REV_harness_core": rev})
    assert p.returncode == 0, p.stdout + p.stderr
    assert ("APPLY core" in p.stdout) is included
    if included:
        assert "core (the data collection rule and the results table)" in p.stdout
        assert p.stdout.index("APPLY core") < p.stdout.index("Apply github-alerts")


def test_upgrade_stops_when_a_needed_core_step_is_not_built(tmp_path):
    # every step is built in 3.4.0: the sandbox's core.sh defines no apply
    sb = Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"}, steps={"core.sh": 'step_core_plan() { say "PLAN core"; }\n'})
    p, calls = sb.run(["upgrade"], env={"STUB_REV_harness_core": "0"})
    assert p.returncode == 1 and "has no implementation of step" in p.stderr
    assert writes(calls) == []


def test_upgrade_refuses_when_core_is_not_installed(tmp_path):
    sb = Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    p, calls = sb.run(["upgrade"], env={"STUB_INSTALLED": ""})
    assert p.returncode == 1, p.stdout + p.stderr
    assert "github-alerts needs step core first" in p.stdout
    assert writes(calls) == []


# --------------------------------------------------------------------------------------------- static

GITHUB_PART = [AZURE / "steps" / "github-alerts.sh", AZURE / "steps" / "github-dashboards.sh", AZURE / "steps" / "upgrade.sh",
               AZURE / "lib" / "drift.sh"]


def test_no_delete_no_complete_mode_no_tags_api_in_the_github_part():
    for f in GITHUB_PART:
        text = f.read_text()
        assert "--mode Complete" not in text and "group delete" not in text, f.name
        assert not re.search(r"az tag |az resource tag|tags/write", text), f.name   # group V: tags only inside Bicep
        deletes = re.findall(r".*az resource delete.*", text)
        if f.name == "github-alerts.sh":
            assert len(deletes) == 1 and "$sid" in deletes[0]   # the stale-rules override only (GA_STALE, round 3 R3-4)
        else:
            assert not deletes, f.name


def test_alert_rule_suffixes_equal_the_rules_github_list():
    text = (AZURE / "github" / "alerts.bicep").read_text()
    assert re.findall(r"suffix: '([a-z0-9-]+)'", text) == RULES_GITHUB
    assert "legacy:" not in text and "ruleNameStyle" not in text   # D5: one naming style


def test_w4_has_the_tags_write_filter():
    text = (AZURE / "github" / "alerts.bicep").read_text()
    w4 = text[text.index("suffix: 'w4-monitoring-changed'"):text.index("suffix: 'estate-jobs-missed'")]
    assert '| where tostring(parse_json(Authorization).action) !~ "Microsoft.Resources/tags/write"' in w4
    # 3.4.0 (G12): pages at W-4's level in alert-routes.yml (text by default), not a page flag
    assert "deploy: activityRulesEnabled" in w4 and "item: 'W-4'" in w4 and "page:" not in w4


def test_rules_use_the_340_workflow_keys():
    text = (AZURE / "github" / "alerts.bicep").read_text()
    assert 'workflow == "nightly-estate"' not in text and 'workflow == "advisory-watch"' not in text
    assert text.count('workflow == "repo-nightly"') == 2 and text.count('workflow == "repo-watch"') == 1
    est = text[text.index("suffix: 'estate-jobs-missed'"):]
    for key in ("estate-github", "estate-azure", "estate-watch"):
        assert key in est
    assert 'iff(workflow == "estate-watch", 10, 26)' in est and "deploy: !empty(estateRepo)" in est
    assert "dimension: 'workflow'" in est and "stateful: true" in est and "item: 'missed run'" in est and "page:" not in est


def test_dashboard_markers_are_the_340_names_and_none_is_a_prefix_of_another():
    # 3.4.0 (G10): lib/dashboard_definition.py replaces the markers (Azure refuses a template string
    # over 131072 characters, and Harness health is longer); github/dashboards.bicep takes the result.
    text = (AZURE / "lib" / "dashboard_definition.py").read_text()
    markers = sorted(re.findall(r'"([a-z-]+)"', re.search(r"^KEYS = \((.*)\)$", text, re.M).group(1)))
    assert markers == ["action-needed", "azure-entra", "health", "prs-actions"]
    assert 'f"{PORTAL}/#harness-dashboard-{key}"' in text
    for a in markers:
        for b in markers:
            assert a == b or not b.startswith(a), (a, b)
    bicep = (AZURE / "github" / "dashboards.bicep").read_text()
    for old in ("dashboardName string", "activityDashboardName", "#harness-dashboard-activity", "#harness-dashboard-action'"):
        assert old not in bicep.replace("DashboardName string", ""), old
    assert "ESTATE_REPO_MARKER = \"'harness-estate-repo'\"" in text and "estate_repo.lower()" in text
    step = (AZURE / "steps" / "github-dashboards.sh").read_text()
    assert '"$HERE/dashboards/$key.json"' in step
    for d in QUESTIONS["dashboards"]:
        if d["part"] == "github":
            assert Path(d["file"]).name == f"{d['key']}.json"
            assert f"{d['key']}:" in step


@pytest.mark.skipif(shutil.which("az") is None, reason="needs az with Bicep")
@pytest.mark.parametrize("name", ["alerts.bicep", "dashboards.bicep"])
def test_bicep_builds(name, tmp_path):
    p = subprocess.run(["az", "bicep", "build", "-f", str(AZURE / "github" / name), "--outfile", str(tmp_path / "out.json")],
                       capture_output=True, text=True, timeout=300)
    assert p.returncode == 0, p.stderr
    assert "Error" not in p.stderr


def test_every_rule_carries_the_github_part_tags():
    """G4 contract: Harness health lists fired alerts by the rule's harness-part tag (Resource Graph), so every rule
    resource takes the tags parameter (required, no default), which setup fills with tags_json github."""
    text = (AZURE / "github" / "alerts.bicep").read_text()
    resources = re.findall(r"^resource \w+ 'Microsoft\.Insights/scheduledQueryRules@[^']+' = .*?^}", text, re.M | re.S)
    assert resources
    for r in resources:
        assert re.search(r"^  tags: tags$", r, re.M), r[:80]
    assert re.search(r"^param tags object$", text, re.M)


def test_the_rules_deployment_gets_workload_and_part_tags(tmp_path):
    sb = Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    p, calls = sb.run(["github-alerts"])
    assert p.returncode == 0, p.stdout + p.stderr
    tags = params(calls, "harness-github-alerts")["tags"]
    assert tags["workload"] == "security-harness" and tags["harness-part"] == "github" and tags["harness-install"] == STEM
    assert all(r["tags"] == tags for r in sb.rules())


def test_expected_repos_are_github_repo_and_every_credential_repo(tmp_path):
    """Moved from the 3.3.1 results deploy (G1): the missed-run rules expect GITHUB_REPO and every repo with a
    federated credential on the GitHub identity, once each (case ignored); dailyWatchRepos comes from setup.env."""
    sb = Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes", "DAILY_WATCH_REPOS": "o/harness"})
    fics = "repo:o/second:environment:harness-main,repo:O/App:environment:harness-main,repo:o@1/third@2:environment:harness-main"
    p, calls = sb.run(["github-alerts"], env={"STUB_FICS": fics})
    assert p.returncode == 0, p.stdout + p.stderr
    pr = params(calls, "harness-github-alerts")
    assert pr["expectedRepos"] == [S.REPO, "o/second", "o/third"]
    assert pr["dailyWatchRepos"] == ["o/harness"]
    assert "repos expected to report: o/app o/second o/third" in p.stdout


def test_estate_jobs_missed_never_falls_back_to_github_repo(tmp_path):
    """3.4.0 round 2 B1: with ESTATE_REPO empty the rule is not deployed for GITHUB_REPO (a product repo
    whose estate rows never come would keep three alerts open); the plan says why. The question is
    asked by github-alerts and offered from this clone's repo."""
    sb = Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes", "ESTATE_REPO": ""})
    p, calls = sb.run(["github-alerts"])   # --yes: the clone's repo (the stub's o/app) is never taken silently
    assert p.returncode == 0, p.stdout + p.stderr
    assert params(calls, "harness-github-alerts").get("estateRepo", "") == ""
    assert f"alert-{STEM}-estate-jobs-missed" not in {r["name"] for r in sb.rules()}
    assert "ESTATE_REPO is empty" in p.stdout
    q = next(k for k in json.loads((ROOT / "harness" / "azure" / "setup-questions.json").read_text())["keys"] if k["id"] == "ESTATE_REPO")
    assert (q["step"], q["ask"], q["default_from"]) == ("github-alerts", "always", "default_estate_repo")
    text = (ROOT / "harness" / "azure" / "lib" / "common.sh").read_text()
    assert "estate_repo() { get ESTATE_REPO; }" in text


# ------------------------------------------------------------------------------------- round 3 (G17)

def _estate_rule_env():
    rid = f"/subscriptions/{S.SUB}/resourceGroups/rg-harness/providers/Microsoft.Insights/scheduledQueryRules/alert-{STEM}-estate-jobs-missed"
    return rid, {"STUB_RESOURCES": f"alert-{STEM}-estate-jobs-missed|Microsoft.Insights/scheduledQueryRules|{rid}"}


def test_r3_4_an_estate_rule_left_by_an_empty_estate_repo_is_refused_then_deleted_with_the_override(tmp_path):
    """round 3 R3-4: estate-jobs-missed exists but ESTATE_REPO is empty. The plan says so and refuses
    (the rule would stay enabled, watching the old repo, outside the drift record); with
    --remove-stale-rules it is deleted and the drift record holds the rules that remain."""
    rid, env = _estate_rule_env()
    sb = Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes", "ESTATE_REPO": ""})
    p, calls = sb.run(["plan", "github-alerts"], env=env)
    assert p.returncode == 3, p.stdout + p.stderr
    assert f"alert-{STEM}-estate-jobs-missed exists, but ESTATE_REPO is empty" in p.stdout and "--remove-stale-rules" in p.stdout
    p, calls = sb.run(["github-alerts"], env=env)
    assert p.returncode == 1 and "REFUSED" in p.stdout, p.stdout + p.stderr
    assert writes(calls) == []
    p, calls = sb.run(["upgrade"], env=env)                                   # upgrade no longer passes silently
    assert p.returncode != 0 and "ESTATE_REPO is empty" in p.stdout, p.stdout + p.stderr
    assert not [c for c in calls if c["argv"][:3] == ["deployment", "group", "create"]]
    p, calls = sb.run(["github-alerts", "--remove-stale-rules"], env=env)
    assert p.returncode == 0, p.stdout + p.stderr
    deletes = [c["argv"] for c in calls if c["argv"][:2] == ["resource", "delete"]]
    assert deletes == [["resource", "delete", "--subscription", S.SUB, "--ids", rid, "-o", "none"]]
    assert "estate-jobs-missed" not in json.dumps(params(calls, "harness-github-alerts"))


def test_r3_4_no_refusal_when_estate_repo_is_set_or_the_rule_is_absent(tmp_path):
    rid, env = _estate_rule_env()
    sb = Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes", "ESTATE_REPO": "o/harness"})
    p, calls = sb.run(["plan", "github-alerts"], env=env)
    assert p.returncode == 0 and "REFUSED" not in p.stdout, p.stdout + p.stderr
    sb2 = Sandbox(tmp_path / "b", {"ACTIVITY_LOG_IN_WORKSPACE": "yes", "ESTATE_REPO": ""})
    p, calls = sb2.run(["plan", "github-alerts"])
    assert p.returncode == 0 and "no estate-jobs-missed rule" in p.stdout, p.stdout + p.stderr


def test_r3_4_status_and_upgrade_name_an_estate_reader_with_an_empty_estate_repo(tmp_path):
    """round 3 R3-4: the estate reader identity exists but ESTATE_REPO is empty: status and upgrade say
    that, not "not installed (optional)"."""
    sb = Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes", "ESTATE_REPO": ""})
    for cmd in (["status"], ["plan", "upgrade"]):
        p, calls = sb.run(cmd)
        line = [x for x in p.stdout.splitlines() if x.strip().startswith("core-reader")]
        assert line and "exists, but ESTATE_REPO is empty" in line[0], p.stdout + p.stderr
