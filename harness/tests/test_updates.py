"""updates.yml: auto-merge decisions (never major, never docker, never without verdict) and the Semgrep rule source."""
from pathlib import Path

import pytest
import yaml

from harnesslib import updates as U
from harnesslib.policy import PolicyError

REPO = Path(__file__).resolve().parents[2]
SHIPPED = REPO / "harness" / "config" / "updates.yml"
BOT = "dependabot[bot]"
PATCH, MINOR, MAJOR = "version-update:semver-patch", "version-update:semver-minor", "version-update:semver-major"
GATED = {"verdict"}


# The app root's NuGet directory as shipped (sample-app/ in this repo, "/" in a repo with the app at the root).
NUGET_DIR = yaml.safe_load(SHIPPED.read_text())["jobs"]["nuget"]["directories"][0]


def _cfg(tmp_path, **auto):
    data = yaml.safe_load(SHIPPED.read_text())
    for job, value in auto.items():
        data["jobs"][job.replace("_", "-")]["auto_merge"] = value
    p = tmp_path / "updates.yml"
    p.write_text(yaml.safe_dump(data))
    return U.load_updates(p)


def test_shipped_settings_are_all_off_and_live():
    cfg = U.load_updates(SHIPPED)
    assert cfg.semgrep_rules == "live" and not U.semgrep_rules_error(cfg)
    assert cfg.jobs and all(j.auto_merge == "off" for j in cfg.jobs)
    assert not U.any_enabled(cfg)  # the workflow's config job stops here: nothing else runs


def test_shipped_settings_match_dependabot_yml():
    assert U.config_drift(U.load_updates(SHIPPED), U.dependabot_entries(REPO / ".github" / "dependabot.yml")) == []


def test_drift_is_reported(tmp_path):
    cfg = U.load_updates(SHIPPED)
    entries = U.dependabot_entries(REPO / ".github" / "dependabot.yml") + [("npm", ["/web"])]
    assert any("npm" in p for p in U.config_drift(cfg, entries))


def test_bare_off_reads_as_off(tmp_path):
    p = tmp_path / "u.yml"
    p.write_text("version: 1\njobs:\n  nuget: { ecosystem: nuget, directories: ['/'], auto_merge: off }\n")
    assert U.load_updates(p).jobs[0].auto_merge == "off"


def test_bad_values_are_config_errors(tmp_path):
    p = tmp_path / "u.yml"
    p.write_text("version: 1\njobs:\n  nuget: { ecosystem: nuget, directories: ['/'], auto_merge: always }\n")
    with pytest.raises(PolicyError):
        U.load_updates(p)
    p.write_text("version: 1\nsemgrep_rules: offline\njobs: {}\n")
    with pytest.raises(PolicyError):
        U.load_updates(p)


def test_docker_auto_merge_is_refused_at_load(tmp_path):
    with pytest.raises(PolicyError, match="never auto-merged"):
        _cfg(tmp_path, docker_scanners="patch")


@pytest.mark.parametrize("setting,update_type,allow", [
    ("off", PATCH, False), ("off", MINOR, False),
    ("patch", PATCH, True), ("patch", MINOR, False), ("patch", MAJOR, False),
    ("patch-and-minor", PATCH, True), ("patch-and-minor", MINOR, True), ("patch-and-minor", MAJOR, False),
    ("patch-and-minor", "", False), ("patch-and-minor", "version-update:semver-unknown", False),
])
def test_decision_matrix(tmp_path, setting, update_type, allow):
    cfg = _cfg(tmp_path, nuget=setting)
    d = U.decide(cfg, BOT, "nuget", NUGET_DIR, update_type, GATED)
    assert d.allow is allow, d.reason


def test_major_is_never_auto_merged(tmp_path):
    cfg = _cfg(tmp_path, nuget="patch-and-minor", github_actions="patch-and-minor", pip_harness="patch-and-minor")
    for eco, d in (("nuget", NUGET_DIR), ("github_actions", "/"), ("pip", "/harness")):
        r = U.decide(cfg, BOT, eco, d, MAJOR, GATED)
        assert not r.allow and "major" in r.reason


def test_docker_is_never_auto_merged_even_if_the_config_were_bypassed(tmp_path):
    cfg = _cfg(tmp_path)
    for j in cfg.jobs:  # simulate a config that slipped past the loader
        j.auto_merge = "patch-and-minor"
    r = U.decide(cfg, BOT, "docker", "/harness/images/gitleaks", PATCH, GATED)
    assert not r.allow and "never auto-merged" in r.reason


def test_only_dependabot_pull_requests(tmp_path):
    cfg = _cfg(tmp_path, nuget="patch-and-minor")
    assert not U.decide(cfg, "someone", "nuget", NUGET_DIR, PATCH, GATED).allow
    assert U.decide(cfg, BOT, "nuget", NUGET_DIR, PATCH, GATED).allow


def test_never_without_verdict_as_a_required_check(tmp_path):
    cfg = _cfg(tmp_path, nuget="patch-and-minor")
    assert not U.decide(cfg, BOT, "nuget", NUGET_DIR, PATCH, set()).allow
    assert not U.decide(cfg, BOT, "nuget", NUGET_DIR, PATCH, {"something-else"}).allow
    assert not U.decide(cfg, BOT, "nuget", NUGET_DIR, PATCH, None).allow


def test_job_matching_by_directory(tmp_path):
    cfg = _cfg(tmp_path, pip_tools="patch")
    assert U.decide(cfg, BOT, "pip", "/harness/github/advisory-watch", PATCH, GATED).allow
    assert not U.decide(cfg, BOT, "pip", "/harness", PATCH, GATED).allow          # pip-harness is still off
    assert U.decide(cfg, BOT, "pip", "/somewhere/else", PATCH, GATED).reason.startswith("no single update job")
    cfg = _cfg(tmp_path, github_actions="patch")
    assert U.decide(cfg, BOT, "github_actions", "/.github/actions/notify", PATCH, GATED).allow


def test_required_checks_from_rulesets_and_protection():
    def gh(path):
        if "/rules/branches/" in path:
            return 200, [{"type": "pull_request"}, {"type": "required_status_checks", "parameters": {
                "required_status_checks": [{"context": "verdict"}]}}]
        return 404, None
    assert U.required_checks(gh, "o/r", "main") == {"verdict"}

    def gh2(path):
        if "/branches/main" in path and "/rules/" not in path:
            return 200, {"protection": {"required_status_checks": {"contexts": ["verdict"]}}}
        return 200, []
    assert U.required_checks(gh2, "o/r", "main") == {"verdict"}
    assert U.required_checks(lambda p: (403, None), "o/r", "main") is None


def test_vendored_semgrep_rules_is_a_clear_config_error(tmp_path):
    data = yaml.safe_load(SHIPPED.read_text())
    data["semgrep_rules"] = "vendored"
    p = tmp_path / "u.yml"
    p.write_text(yaml.safe_dump(data))
    err = U.semgrep_rules_error(U.load_updates(p))
    assert "not implemented" in err and "live" in err


def test_norm_dir():
    assert U.norm_dir("/.") == "/" and U.norm_dir("/") == "/" and U.norm_dir("harness/") == "/harness"


def test_npm_aliases():
    from harnesslib.updates import norm_ecosystem
    assert norm_ecosystem("npm_and_yarn") == "npm"
    assert norm_ecosystem("github_actions") == "github-actions"


# ---------------------------------------------------------------- schedule and groups (one place, checked)

DEPENDABOT = REPO / ".github" / "dependabot.yml"


def test_shipped_schedule_is_weekly_and_dependabot_yml_follows_it():
    cfg = U.load_updates(SHIPPED)
    assert (cfg.schedule.interval, cfg.schedule.day, cfg.schedule.cooldown_days, cfg.schedule.open_pull_requests_limit) == \
        ("weekly", "monday", 7, 5)
    assert U.schedule_drift(cfg, DEPENDABOT) == []
    assert U.sync_problems(SHIPPED, DEPENDABOT) == []


def test_every_job_has_security_minor_patch_and_major_groups():
    data = yaml.safe_load(DEPENDABOT.read_text())
    cfg = U.load_updates(SHIPPED)
    for u in data["updates"]:
        groups = u["groups"]
        sec = [g for g in groups.values() if g.get("applies-to") == "security-updates"]
        assert len(sec) == 1 and sec[0]["patterns"] == ["*"] and "update-types" not in sec[0]
        assert sorted(sorted(g["update-types"]) for g in groups.values() if g.get("applies-to") == "version-updates") == \
            [["major"], ["minor", "patch"]]
        app = u["package-ecosystem"] in ("nuget", "npm")
        assert u["open-pull-requests-limit"] == (0 if app else 5) and u["cooldown"]["default-days"] == 7
        assert u["schedule"]["interval"] == "weekly" and u["schedule"]["day"] == "monday"
    assert len(data["updates"]) == len(cfg.jobs) == 6


def _with_schedule(tmp_path, **sched):
    data = yaml.safe_load(SHIPPED.read_text())
    data["schedule"].update(sched)
    p = tmp_path / "updates.yml"
    p.write_text(yaml.safe_dump(data))
    return p


def test_schedule_change_in_updates_yml_alone_fails_with_the_fix(tmp_path):
    p = _with_schedule(tmp_path, interval="daily")
    problems = U.sync_problems(p, DEPENDABOT)
    assert len([x for x in problems if "schedule.interval is weekly, updates.yml says daily" in x]) == 6
    assert any("Set `interval: daily`" in x for x in problems)
    assert any("Remove `day`" in x for x in problems)  # day only belongs to weekly


def test_dependabot_yml_change_alone_fails(tmp_path):
    data = yaml.safe_load(DEPENDABOT.read_text())
    data["updates"][1]["schedule"]["interval"] = "monthly"
    data["updates"][2]["open-pull-requests-limit"] = 10
    del data["updates"][2]["groups"]["github-actions-major"]
    data["updates"][3]["groups"]["pip-harness-minor-patch"]["update-types"] = ["major", "minor", "patch"]
    data["updates"][4]["groups"]["extra"] = {"patterns": ["*"]}
    d = tmp_path / "dependabot.yml"
    d.write_text(yaml.safe_dump(data))
    problems = U.sync_problems(SHIPPED, d)
    text = "\n".join(problems)
    assert "job npm): schedule.interval is monthly, updates.yml says weekly" in text
    assert "open-pull-requests-limit is 10, updates.yml says 5" in text
    assert "group github-actions-major is missing" in text
    assert "group pip-harness-minor-patch is" in text and "expected" in text
    assert "group extra is not one of" in text


def test_monthly_and_daily_are_allowed_and_bad_values_are_config_errors(tmp_path):
    assert U.load_updates(_with_schedule(tmp_path, interval="monthly")).schedule.run_limit_days() == 32
    assert U.load_updates(_with_schedule(tmp_path, interval="daily")).schedule.day == ""
    for bad in ({"interval": "hourly"}, {"day": "someday"}, {"time": "6am"}, {"cooldown_days": "x"}):
        with pytest.raises(PolicyError):
            U.load_updates(_with_schedule(tmp_path, **bad))


def test_schedule_defaults_when_absent(tmp_path):
    p = tmp_path / "u.yml"
    p.write_text("version: 1\njobs: {}\n")
    s = U.load_updates(p).schedule
    assert (s.interval, s.day, s.time, s.cooldown_days, s.open_pull_requests_limit) == ("weekly", "monday", "06:00", 7, 5)


# ---------------------------------------------------------------- auto-merge of grouped pull requests

def _deps(*types):
    import json
    return json.dumps([{"dependencyName": f"p{i}", "updateType": t} for i, t in enumerate(types)])


@pytest.mark.parametrize("group,update_type,deps,allow", [
    ("nuget-minor-patch", MINOR, _deps(PATCH, MINOR), True),
    ("nuget-minor-patch", PATCH, _deps(PATCH, PATCH), True),
    # fetch-metadata says minor, but one dependency in the group is major: refuse
    ("nuget-minor-patch", MINOR, _deps(PATCH, MAJOR), False),
    ("nuget-minor-patch", PATCH, _deps(PATCH, "version-update:semver-unknown"), False),
    ("nuget-minor-patch", PATCH, _deps(PATCH, None), False),
    ("nuget-minor-patch", PATCH, "", False),             # a group without the dependency list
    ("nuget-minor-patch", PATCH, "not json", False),
    ("nuget-major", PATCH, _deps(PATCH), False),         # the major group is never taken
    ("nuget-major", MAJOR, _deps(MAJOR, MINOR), False),
    ("nuget-security", PATCH, _deps(PATCH, PATCH), False),  # app security updates: never auto-merged
    ("nuget-security", MAJOR, _deps(MAJOR, PATCH), False),
    ("", PATCH, _deps(PATCH), True),                     # a single-package pull request
])
def test_group_decisions(tmp_path, group, update_type, deps, allow):
    cfg = _cfg(tmp_path, nuget="patch-and-minor")
    d = U.decide(cfg, BOT, "nuget", NUGET_DIR, update_type, GATED, dependency_group=group, updated_dependencies_json=deps)
    assert d.allow is allow, d.reason


def test_group_with_minor_under_patch_only_waits(tmp_path):
    # the aggregate says patch, but a dependency in the group is minor: patch-only waits
    cfg = _cfg(tmp_path, nuget="patch")
    d = U.decide(cfg, BOT, "nuget", NUGET_DIR, PATCH, GATED, dependency_group="nuget-minor-patch",
                 updated_dependencies_json=_deps(PATCH, MINOR))
    assert not d.allow and "minor" in d.reason


def test_docker_group_is_never_auto_merged(tmp_path):
    cfg = _cfg(tmp_path, nuget="patch-and-minor")
    d = U.decide(cfg, BOT, "docker", "/harness/images/gitleaks", PATCH, GATED, dependency_group="docker-scanners-minor-patch",
                 updated_dependencies_json=_deps(PATCH))
    assert not d.allow and "never" in d.reason


def test_harness_security_group_follows_the_setting(tmp_path):
    cfg = _cfg(tmp_path, github_actions="patch")
    d = U.decide(cfg, BOT, "github_actions", "/", PATCH, GATED, dependency_group="github-actions-security",
                 updated_dependencies_json=_deps(PATCH))
    assert d.allow, d.reason


# ---------------------------------------------------------------- harness updates vs app updates

def test_shipped_app_jobs_are_security_only_and_harness_jobs_on():
    cfg = U.load_updates(SHIPPED)
    kinds = {j.id: (j.kind, j.version_updates, j.security_updates) for j in cfg.jobs}
    assert kinds["nuget"] == kinds["npm"] == ("app", "off", "on")
    assert all(kinds[j] == ("harness", "on", "on") for j in ("github-actions", "pip-harness", "pip-tools", "docker-scanners"))


def _app(tmp_path, **settings):
    data = yaml.safe_load(SHIPPED.read_text())
    data["jobs"]["nuget"].update(settings)
    p = tmp_path / "updates.yml"
    p.write_text(yaml.safe_dump(data))
    return p


def test_app_version_updates_switch_on_needs_dependabot_yml_too(tmp_path):
    p = _app(tmp_path, app_version_updates="monthly")
    text = "\n".join(U.sync_problems(p, DEPENDABOT))
    assert "job nuget): open-pull-requests-limit is 0, updates.yml says 5" in text
    assert "job nuget): schedule.interval is weekly, updates.yml says monthly (app_version_updates: monthly)" in text
    assert "Remove `day`" in text
    assert "job npm)" not in text


def test_app_version_updates_off_needs_limit_zero(tmp_path):
    data = yaml.safe_load(DEPENDABOT.read_text())
    data["updates"][0]["open-pull-requests-limit"] = 5
    d = tmp_path / "dependabot.yml"
    d.write_text(yaml.safe_dump(data))
    assert any("open-pull-requests-limit is 5, updates.yml says 0 (app_version_updates: off" in x for x in U.sync_problems(SHIPPED, d))


def test_app_settings_are_validated(tmp_path):
    for bad, match in (({"app_version_updates": "daily"}, "app_version_updates must be"),
                       ({"app_security_updates": "off"}, "no per-ecosystem switch"),
                       ({"app_security_updates": False}, "no per-ecosystem switch"),
                       ({"kind": "other"}, "kind must be")):
        with pytest.raises(PolicyError, match=match):
            U.load_updates(_app(tmp_path, **bad))
    data = yaml.safe_load(SHIPPED.read_text())
    data["jobs"]["pip-tools"]["app_version_updates"] = "weekly"
    p = tmp_path / "h.yml"
    p.write_text(yaml.safe_dump(data))
    with pytest.raises(PolicyError, match="harness updates are always on"):
        U.load_updates(p)
    jobs = {j.id: j for j in U.load_updates(_app(tmp_path, app_version_updates=False)).jobs}
    assert jobs["nuget"].version_updates == "off"  # a bare off
