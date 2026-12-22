"""3.4.0 round-4 review fixes (G18): B1 (az extensions never ask; drift survives non-JSON output),
S1 (the harness repo's own daily watch), S2 (estate job order), S3 (the harness repo's environments
before the first scheduled run), S4 (estate-logs writes the Activity Log export only when it differs),
S5 (release notes carry the upgrade steps), S6 (Dependabot access to a private harness repo) and the
NITs (N1 guide numbers, N2/N3 TODO row and drift comment, N4 date, N5 install-hooks on the upgrade card,
N7 red jobs before a channel exists).

Against the stub az and gh of test_fix330_F_setup.py (through test_340_steps.Sandbox)."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

import test_340_steps as T

ROOT = Path(__file__).resolve().parents[2]
AZURE = ROOT / "harness" / "azure"
DOCS = ROOT / "harness" / "docs"
JOURNEY = json.loads((ROOT / "harness" / "setup-guide" / "journey.json").read_text())
CHANGELOG = (ROOT / "harness" / "CHANGELOG.md").read_text()


def _cards():
    out = {}
    for group in ("github", "azure_more"):   # "azure" is a dict of step id -> success and if_fails
        for c in JOURNEY.get(group, []):
            out[c["id"]] = c
    return out


def _text(card):
    return json.dumps(card)


# ------------------------------------------------------------------------------------------------ B1

def test_b1_every_az_call_runs_with_dynamic_install_and_no_question(tmp_path):
    sb = T.Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    p, calls = sb.run(["github-alerts"])
    assert p.returncode == 0, p.stdout + p.stderr
    az = [c for c in calls if c["tool"] == "az"]
    assert az and {c.get("ext_install") for c in az} == {"yes_without_prompt"}


def test_b1_setup_exports_it_before_any_command():
    text = (AZURE / "setup.sh").read_text()
    head = text[:text.index('HERE="$(cd')]
    assert "export AZURE_EXTENSION_USE_DYNAMIC_INSTALL=yes_without_prompt" in head


def test_b1_a_question_in_the_rule_listing_is_a_clear_warning_not_a_traceback(tmp_path):
    sb = T.Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    p, calls = sb.run(["github-alerts"], env={"STUB_EXT_PROMPT": "1"})
    out = p.stdout + p.stderr
    assert p.returncode == 0, out
    assert "Traceback" not in out and "JSONDecodeError" not in out
    assert "az extension add -n scheduled-query" in out and "No drift record" in out
    assert "harness-github-alerts-drift" not in T.deployments(calls)
    # The next plan names the cause and the way out; --overwrite-drift then records it.
    deployed = {"STUB_INSTALLED": T.INSTALLED + ",harness-github-alerts"}
    p, _ = sb.run(["plan", "github-alerts"], env=deployed)
    assert p.returncode == 3 and "drift record harness-github-alerts-drift is missing" in p.stdout
    assert "az printed a question instead of the rule list" in p.stdout
    p, calls = sb.run(["github-alerts", "--overwrite-drift"], env=deployed)
    assert p.returncode == 0 and "harness-github-alerts-drift" in T.deployments(calls), p.stdout + p.stderr


def test_b1_a_question_at_plan_time_refuses_with_the_hint(tmp_path):
    sb = T.Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    assert sb.run(["github-alerts"])[0].returncode == 0
    p, _ = sb.run(["plan", "github-alerts"], env={"STUB_EXT_PROMPT": "1"})
    out = p.stdout + p.stderr
    assert p.returncode == 3, out
    assert "Traceback" not in out and "az extension add -n scheduled-query" in out


def test_b1_drift_py_says_not_json_in_one_line(tmp_path):
    f = tmp_path / "raw.json"
    f.write_text("Do you want to install it now? (Y/n): \n[]")
    p = subprocess.run([sys.executable, "-I", str(AZURE / "lib" / "drift.py"), "canon", "rule", str(f), "x"],
                       capture_output=True, text=True)
    assert p.returncode == 2 and "Traceback" not in p.stderr and "not JSON" in p.stderr


def test_b1_doctor_names_both_extensions(tmp_path):
    sb = T.Sandbox(tmp_path)
    p, calls = sb.run(["doctor"])
    for ext in ("scheduled-query", "monitor-control-service"):
        assert f"extension {ext}" in p.stdout and f"az extension add -n {ext}" in p.stdout, p.stdout
    assert any(c["argv"][:2] == ["extension", "show"] for c in calls if c["tool"] == "az")


def test_b1_guide_names_the_extensions():
    guide = (DOCS / "SETUP-GUIDE.md").read_text()
    sec = guide[guide.index("### 0.4 Tools on your machine"):guide.index("### 0.5 Time")]
    assert "scheduled-query" in sec and "monitor-control-service" in sec
    prep = json.dumps(JOURNEY["prep"])
    assert "scheduled-query" in prep and "monitor-control-service" in prep


# ------------------------------------------------------------------------------------------------ S1

@pytest.mark.parametrize("cfg, env, want", [
    ({}, {}, []),                                                          # a product repo only: 10 hours
    ({}, {"STUB_HARNESS_REPOS": "o/app"}, ["o/app"]),                      # GITHUB_REPO is the harness repo
    ({"ESTATE_REPO": "o/harness"}, {}, ["o/harness"]),                     # the estate repo is the harness repo
    ({"DAILY_WATCH_REPOS": "o/x,O/App"}, {"STUB_HARNESS_REPOS": "o/app"}, ["o/x", "O/App"]),   # no duplicate
])
def test_s1_the_harness_repo_is_in_the_daily_list_without_a_second_run(tmp_path, cfg, env, want):
    sb = T.Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes", **cfg})
    p, calls = sb.run(["github-alerts"], env=env)
    assert p.returncode == 0, p.stdout + p.stderr
    assert T.params(calls, "harness-github-alerts")["dailyWatchRepos"] == want
    if want:
        assert "repo watch once a day, 30 hours: " + ",".join(want) in p.stdout
    reads = [c for c in calls if c["tool"] == "gh" and "contents/harness/VERSION" in " ".join(c["argv"])]
    assert len(reads) <= 2, "one read per step run (plan and apply)"


def test_s1_the_dashboards_take_the_same_list(tmp_path):
    sb = T.Sandbox(tmp_path)
    p, calls = sb.run(["github-dashboards"], env={"STUB_HARNESS_REPOS": "o/app"})
    assert p.returncode == 0, p.stdout + p.stderr
    pr = T.params(calls, "harness-github-dashboards")
    assert "'o/app'" in pr["healthJson"] or "\\'o/app\\'" in pr["healthJson"], "the daily marker holds the harness repo"


def test_s1_the_guide_no_longer_asks_for_a_second_github_alerts_run():
    text = _text(_cards()["repos"]) + (DOCS / "SETUP-GUIDE.md").read_text()
    assert "run github-alerts again, or its watch-missed alert fires every day" not in text


# ------------------------------------------------------------------------------------------------ S4

import test_340_estate as E  # noqa: E402

_S4_AZ = E.AZ_340.replace(
    'if s.startswith("monitor diagnostic-settings subscription show"):',
    'if s.startswith("monitor diagnostic-settings subscription show") and "--query" not in a and os.environ.get("STUB_ACT_SETTING"):\n'
    '    out(os.environ["STUB_ACT_SETTING"])\n'
    'if s.startswith("monitor diagnostic-settings subscription show"):', 1)
assert _S4_AZ != E.AZ_340
CATS = ["Administrative", "Security", "Policy", "Alert", "ServiceHealth", "Recommendation", "Autoscale", "ResourceHealth"]


def _s4_run(tmp_path, args, setting, monkeypatch):
    monkeypatch.setattr(E, "AZ_340", _S4_AZ)
    own = "diag-harness-activity-log"
    return E.run(tmp_path, args,
                 cfg_over={"ACTIVITY_LOG_EXPORT": "yes", "ACTIVITY_LOG_SETTING": own, "ACTIVITY_LOG_SETTING_CREATED": "yes"},
                 stub_env={"STUB_SUB_EXPORTS": f"{own}|{E.WS_ID}", "STUB_ACT_SETTING": json.dumps(setting)})


def _setting(cats, ws=E.WS_ID):
    return {"workspaceId": ws, "logs": [{"category": c, "enabled": c in cats} for c in CATS]}


def test_s4_the_categories_are_those_of_the_template():
    bicep = (AZURE / "estate" / "activity-log.bicep").read_text()
    listed = re.search(r"for c in \[([^\]]+)\]", bicep).group(1)
    assert [x.strip(" '") for x in listed.split(",")] == CATS
    assert 'ACTIVITY_LOG_CATEGORIES="' + " ".join(CATS) + '"' in (AZURE / "steps" / "estate-logs.sh").read_text()


def test_s4_a_rerun_with_the_export_as_it_should_be_writes_nothing(tmp_path, monkeypatch):
    p, calls, cfg = _s4_run(tmp_path, ["estate-logs"], _setting(CATS), monkeypatch)
    assert p.returncode == 0, E._ok(p)
    assert E._az(calls, "deployment", "sub", "create") == []
    assert "B1 unchanged" in p.stdout and "W-4c does not page" in p.stdout
    assert cfg["ACTIVITY_LOG_IN_WORKSPACE"] == "yes" and cfg["ACTIVITY_LOG_SETTING_CREATED"] == "yes"


@pytest.mark.parametrize("setting", [_setting(CATS[:-1]), _setting(CATS, ws="/subscriptions/x/other"), "not json"])
def test_s4_a_differing_or_unreadable_export_is_written_and_the_plan_says_it_pages(tmp_path, monkeypatch, setting):
    p, _, _ = _s4_run(tmp_path / "plan", ["estate-logs", "--dry-run"], setting, monkeypatch)
    assert "B1 is written" in p.stdout and "pages at call level" in p.stdout, E._ok(p)
    p, calls, _ = _s4_run(tmp_path / "apply", ["estate-logs"], setting, monkeypatch)
    assert p.returncode == 0, E._ok(p)
    assert len(E._az(calls, "deployment", "sub", "create")) == 1


def test_s4_side_effects_say_it():
    q = json.loads((AZURE / "setup-questions.json").read_text())
    se = " ".join(next(s for s in q["steps"] if s["id"] == "estate-logs")["side_effects"])
    assert "only when it differs" in se and "W-4c" in se and "call level" in se


# ------------------------------------------------------------------------------------------------ S5

sys.path.insert(0, str(ROOT / "harness" / "lib"))
from harnesslib import releasecheck as RC  # noqa: E402


def test_s5_notes_hold_the_lead_the_breaking_changes_and_the_upgrade_steps():
    text = RC.release_notes(CHANGELOG, "3.4.0", "o/h")
    heads = [l for l in text.splitlines() if l.startswith("### ")]
    assert heads == ["### Breaking changes", "### Upgrading from 3.3.0"]
    assert "A setup and structure release" in text and "### What is new" not in text
    assert "https://github.com/o/h/blob/v3.4.0/harness/CHANGELOG.md" in text
    assert not re.search(r"\]\((?!https://)", text), "every link is absolute at the tag"
    assert len(text) < RC.NOTES_LIMIT


def test_s5_an_entry_with_only_upgrade_steps_and_one_with_neither():
    assert "### Upgrading from 3.2.0" in RC.release_notes(CHANGELOG, "3.2.1", "o/h")
    log = "# c\n\n## 9.9.9 (1 Jan 2027)\n\nSmall fix.\n\n### Other changes\n\n- x\n\n## 9.9.8\n"
    text = RC.release_notes(log, "9.9.9", "o/h")
    assert "Small fix." in text and "No breaking changes and no upgrade steps" in text and "- x" not in text
    with pytest.raises(ValueError):
        RC.release_notes(log, "1.0.0", "o/h")


def test_s5_long_notes_are_cut_with_a_link():
    log = "## 9.9.9\n\nLead.\n\n### Breaking changes\n\n" + "\n".join(f"- item {i} " + "x" * 200 for i in range(800))
    text = RC.release_notes(log, "9.9.9", "o/h")
    assert len(text) <= RC.NOTES_LIMIT and "Cut here to fit a GitHub release" in text


def test_s5_notes_read_the_changelog_at_the_tag(tmp_path, capsys):
    g = lambda *a: subprocess.run(["git", "-C", str(tmp_path), *a], check=True, capture_output=True)  # noqa: E731
    g("init", "-q")
    (tmp_path / "harness").mkdir()
    (tmp_path / "harness" / "CHANGELOG.md").write_text("## 9.9.9 (x)\n\nAt the tag.\n\n### Upgrading from 9.9.8\n\n1. Do it.\n")
    g("add", "-A")
    g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x")
    g("tag", "v9.9.9")
    (tmp_path / "harness" / "CHANGELOG.md").write_text("## 9.9.9\n\nMoved on.\n")
    assert RC.main(["notes", "--version", "9.9.9", "--repo", "o/h", "--git", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "At the tag." in out and "1. Do it." in out and "Moved on." not in out
    assert RC.main(["notes", "--version", "9.9.7", "--repo", "o/h", "--git", str(tmp_path)]) == 1


def test_s5_publish_appends_the_notes():
    wf = (ROOT / ".github" / "workflows" / "release.yml").read_text()
    assert re.search(r"harnesslib\.releasecheck notes \\\n\s+--version \"\$VERSION\" --repo \"\$GITHUB_REPOSITORY\" >> \"\$RUNNER_TEMP/notes\.md\"", wf)
    card = _cards()["gh-release"]
    assert "upgrade steps" in _text(card) and "breaking changes" in _text(card)


# ------------------------------------------------------------------------------------------- S2, S3

def test_s2_the_estate_watch_runs_twice_before_estate_github():
    c = _cards()["estate-jobs"]
    # One item per run (a pasted block would start all four at once): watch, watch, github, azure.
    runs = [[l.split()[3] for l in d.get("cmd", "").splitlines() if l.startswith("gh workflow run")] for d in c["do"]]
    runs = [r for r in runs if r]
    assert runs == [["estate-watch.yml"], ["estate-watch.yml"], ["estate-github.yml"], ["estate-azure.yml"]]
    assert all("wait until it finishes" in d["label"] for d in c["do"] if "gh workflow run estate-watch" in d.get("cmd", ""))
    assert "red (state_reset, by design)" in c["success"] and "AW-HEARTBEAT-ESTATE is not FAIL" in c["success"]
    step5 = CHANGELOG[CHANGELOG.index("5. **Run the estate jobs once,**"):CHANGELOG.index("**Each product repo**")]
    assert "**twice**" in step5 and "watch_never_succeeded" in step5 and "state_reset" in step5
    assert step5.index('"estate-watch"') < step5.index('"estate-github"') < step5.index('"estate-azure"')
    guide = (DOCS / "SETUP-GUIDE.md").read_text()
    assert "`estate-watch` twice" in guide


def test_s3_the_harness_repo_environments_come_first_and_limited():
    sys.path.insert(0, str(ROOT / "harness" / "github" / "repo-baseline"))
    from repobaseline import config as C
    own = C.load_config(ROOT / ".harness" / "baseline.toml")["environments"]
    for env in ("harness-main", "harness-estate"):
        assert own[env]["deploy_from"] == "default_branch" and own[env]["required_reviewers"] == []
    prep = " ".join(JOURNEY["prep"]["items"])
    assert "harness-main and harness-estate exist with Selected branches" in prep and "before any secret" in prep
    for step in ("core", "core-reader"):
        assert "no deployment branch limit" in JOURNEY["azure"][step]["if_fails"], step
    c = _cards()["estate-jobs"]
    labels = [d.get("label", "") for d in c["do"]]
    assert labels.index(next(l for l in labels if l.startswith("Before any secret"))) < labels.index("Set and check (names only, never values)")
    step1_2 = CHANGELOG[CHANGELOG.index("1. **Move the harness repo to v3.4.0**"):CHANGELOG.index("**Azure (with Azure)**")]
    assert "harness-estate" in step1_2 and ".deployment_branch_policy" in step1_2


# ------------------------------------------------------------------------------------------------ S6

def test_s6_dependabot_access_to_a_private_harness_repo_is_named():
    readme = (ROOT / "harness" / "README.md").read_text()
    sec = readme[readme.index("**Private harness repo.**"):readme.index('<a id="ghcr-housekeeping">')]
    assert "Grant Dependabot access to private repositories" in sec
    assert "Grant Dependabot access to private repositories" in (DOCS / "USING.md").read_text().split("## 28. Hand-over checklist")[1][:3000]
    assert "Private harness repo: Dependabot access" in (DOCS / "TO-CONFIGURE.md").read_text()
    assert re.search(r"^\| 22e \| \*\*The harness-bump pull request still arrives", (DOCS / "TO-TEST.md").read_text(), re.M)


# ----------------------------------------------------------------------------------------------- NITs

def test_n1_no_setup_guide_number_in_read_more_labels():
    sys.path.insert(0, str(ROOT / "harness" / "setup-guide"))
    import build
    assert build._SETUP_NUM.sub("", "5.1 Plant findings") == "Plant findings"
    assert build._SETUP_NUM.sub("", "6.4b Change the paging level") == "Change the paging level"
    page = (ROOT / "harness" / "setup-guide" / "index.html").read_text()
    assert not re.search(r"Setup guide: \d+\.\d+", page)


def test_n2_n3_todo_row_and_drift_rule():
    assert re.search(r"^\| 64 \| \*\*Upgrade: defaults for keys added after install", (DOCS / "TODO.md").read_text(), re.M)
    assert "must compare a\nrecord written by an older version in the old form" in (AZURE / "lib" / "drift.py").read_text()


def test_n4_the_entry_is_dated_on_or_after_the_review():
    m = re.search(r"^## 3\.4\.0 \((\d+) Dec 2026\)", CHANGELOG, re.M)
    assert m and int(m.group(1)) >= 22


def test_n5_the_upgrade_card_runs_install_hooks_again():
    assert "install-hooks.sh" in json.dumps(JOURNEY["day_two"]["upgrade"])


def test_n7_the_prep_card_says_the_jobs_are_red_until_a_channel_exists():
    assert "red on every run until a channel exists" in " ".join(JOURNEY["prep"]["items"])
