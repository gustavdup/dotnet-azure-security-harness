"""updates.yml: auto-merge decisions (never major, never docker, never without the required "Final verdict") and the Semgrep rule source."""
from pathlib import Path

import pytest
import yaml

from harnesslib import updates as U
from harnesslib.policy import PolicyError

REPO = Path(__file__).resolve().parents[2]
SHIPPED = REPO / "harness" / "config" / "updates.yml"
BOT = "dependabot[bot]"
PATCH, MINOR, MAJOR = "version-update:semver-patch", "version-update:semver-minor", "version-update:semver-major"
GATED = {("Final verdict", 15368)}   # (context, app id): required from GitHub Actions (3.3.1)


# The NuGet directory as shipped (the app root, harness/config/app.yml).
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
    assert not U.decide(cfg, BOT, "nuget", NUGET_DIR, PATCH, {("something-else", 15368)}).allow
    assert not U.decide(cfg, BOT, "nuget", NUGET_DIR, PATCH, None).allow


def test_only_final_verdict_counts_as_the_gate(tmp_path):
    """3.3: the required check is "Final verdict" (exact name). A base branch whose ruleset still
    requires the old `verdict`, or only the draft check, or a look-alike, is not gated: refuse."""
    cfg = _cfg(tmp_path, nuget="patch-and-minor")
    assert U.REQUIRED_CHECK == "Final verdict"
    for names in ({"verdict"}, {"Draft verdict"}, {"Draft: quick checks"}, {"Verdict"}, {"final verdict"},
                  {"Final verdict "}, {"Final Verdict"}, {"Security checks / Results and fix-it summary"},
                  {"verdict", "Draft verdict", "CodeQL"}):
        checks = {(n, 15368) for n in names}
        d = U.decide(cfg, BOT, "nuget", NUGET_DIR, PATCH, checks)
        assert not d.allow and "'Final verdict' is not a required status check" in d.reason, (checks, d)
    assert U.decide(cfg, BOT, "nuget", NUGET_DIR, PATCH, {("Final verdict", 15368), ("CodeQL", None)}).allow


def test_job_matching_by_directory(tmp_path):
    cfg = _cfg(tmp_path, pip_tools="patch")
    assert U.decide(cfg, BOT, "pip", "/harness/github/advisory-watch", PATCH, GATED).allow
    assert not U.decide(cfg, BOT, "pip", "/harness", PATCH, GATED).allow          # pip-harness is still off
    assert U.decide(cfg, BOT, "pip", "/somewhere/else", PATCH, GATED).reason.startswith("no single update job")
    cfg = _cfg(tmp_path, github_actions="patch")
    assert U.decide(cfg, BOT, "github_actions", "/", PATCH, GATED).allow


def test_required_checks_from_rulesets_and_protection():
    def gh(path):
        if "/rules/branches/" in path:
            return 200, [{"type": "pull_request"}, {"type": "required_status_checks", "parameters": {
                "required_status_checks": [{"context": "Final verdict", "integration_id": 15368}]}}]
        return 404, None
    assert U.required_checks(gh, "o/r", "main") == {("Final verdict", 15368)}

    def gh2(path):
        if "/branches/main" in path and "/rules/" not in path:
            return 200, {"protection": {"required_status_checks": {"contexts": ["Final verdict"]}}}
        return 200, []
    assert U.required_checks(gh2, "o/r", "main") == {("Final verdict", None)}   # legacy contexts: any source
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


def test_shipped_schedule_is_daily_and_dependabot_yml_follows_it():
    """3.2.0: the harness repo's update jobs run daily (7-day cooldown and grouping kept)."""
    cfg = U.load_updates(SHIPPED)
    assert (cfg.schedule.interval, cfg.schedule.day, cfg.schedule.cooldown_days, cfg.schedule.open_pull_requests_limit,
            cfg.schedule.app_limit()) == ("daily", "monday", 7, 5, 3)
    assert U.schedule_drift(cfg, DEPENDABOT) == []
    assert U.sync_problems(SHIPPED, DEPENDABOT) == []


def test_every_job_has_the_agreed_groups():
    data = yaml.safe_load(DEPENDABOT.read_text())
    cfg = U.load_updates(SHIPPED)
    for u in data["updates"]:
        groups = u["groups"]
        eco = u["package-ecosystem"]
        app = eco in ("nuget", "npm")
        sec = {n: g for n, g in groups.items() if g.get("applies-to") == "security-updates"}
        if eco == "npm":
            assert {n: g.get("dependency-type") for n, g in sec.items()} == {"npm-security-prod": "production",
                                                                             "npm-security-dev": "development"}
        else:
            assert len(sec) == 1 and list(sec.values())[0]["patterns"] == ["*"]
        assert all("update-types" not in g for g in sec.values())
        version = [sorted(g["update-types"]) for g in groups.values() if g.get("applies-to") == "version-updates"]
        if app:
            assert all(t == ["minor", "patch"] for t in version)       # majors: one pull request each
        else:
            assert sorted(version) == [["major"], ["minor", "patch"]]
        assert u["open-pull-requests-limit"] == (0 if app else 5) and u["cooldown"]["default-days"] == 7
        assert u["schedule"]["interval"] == "daily" and "day" not in u["schedule"]
    nuget = next(u for u in data["updates"] if u["package-ecosystem"] == "nuget")
    assert list(nuget["groups"]) == ["nuget-security", "nuget-abp", "nuget-microsoft", "nuget-test-tools", "nuget-minor-patch"]
    assert {i["dependency-name"] for i in nuget["ignore"]} == {"Abp*", "Microsoft.*"}
    assert all(i["update-types"] == ["version-update:semver-major"] for i in nuget["ignore"])
    # One job per entry, whatever the number: an added entry with its job passes (#272), one side alone fails.
    assert len(data["updates"]) == len(cfg.jobs) > 0
    assert U.sync_problems(SHIPPED, DEPENDABOT) == []


def _with_schedule(tmp_path, **sched):
    data = yaml.safe_load(SHIPPED.read_text())
    data["schedule"].update(sched)
    p = tmp_path / "updates.yml"
    p.write_text(yaml.safe_dump(data))
    return p


def test_schedule_change_in_updates_yml_alone_fails_with_the_fix(tmp_path):
    p = _with_schedule(tmp_path, interval="weekly", day="monday")
    problems = U.sync_problems(p, DEPENDABOT)
    jobs = len(U.load_updates(SHIPPED).jobs)
    assert len([x for x in problems if "schedule.interval is daily, updates.yml says weekly" in x]) == jobs
    assert any("Set `interval: weekly`" in x for x in problems)
    assert any("schedule.day is missing, updates.yml says monday" in x for x in problems)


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
    assert "job npm): schedule.interval is monthly, updates.yml says daily" in text
    assert "open-pull-requests-limit is 10, updates.yml says 5" in text
    assert "group github-actions-major is missing" in text
    assert "group pip-harness-minor-patch is" in text and "expected" in text
    assert "group extra is not one of" in text


def test_monthly_and_daily_are_allowed_and_bad_values_are_config_errors(tmp_path):
    assert U.load_updates(_with_schedule(tmp_path, interval="monthly")).schedule.run_limit_days() == 32
    assert U.load_updates(_with_schedule(tmp_path, interval="daily")).schedule.day == "monday"
    for bad in ({"interval": "hourly"}, {"interval": "weekly", "day": "someday"}, {"interval": "daily", "day": "someday"}, {"time": "6am"}, {"cooldown_days": "x"},
                {"app_open_pull_requests_limit": -1}, {"app_open_pull_requests_limit": "x"}):
        with pytest.raises(PolicyError):
            U.load_updates(_with_schedule(tmp_path, **bad))


def test_schedule_defaults_when_absent(tmp_path):
    p = tmp_path / "u.yml"
    p.write_text("version: 1\njobs: {}\n")
    s = U.load_updates(p).schedule
    assert (s.interval, s.day, s.time, s.cooldown_days, s.open_pull_requests_limit) == ("weekly", "monday", "06:00", 7, 5)
    assert s.app_open_pull_requests_limit is None and s.app_limit() == 3   # 3.3.0: never the shared limit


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
    assert "job nuget): open-pull-requests-limit is 0, updates.yml says 3 (app job with version updates on)" in text
    assert "job nuget): schedule.interval is daily, updates.yml says monthly (app_version_updates: monthly)" in text
    assert "job npm)" not in text


def test_weekly_app_job_keeps_the_day_when_the_shared_schedule_is_daily(tmp_path):
    """3.4.2: a daily shared schedule (the harness job) with a weekly app job. The app job's
    dependabot.yml entry keeps `day` (3.4.1 and earlier dropped schedule.day for a daily schedule
    and then asked for an empty day on the weekly app entry)."""
    p = _app(tmp_path, app_version_updates="weekly")
    data = yaml.safe_load(DEPENDABOT.read_text())
    for u in data["updates"]:
        if u["package-ecosystem"] == "nuget":
            u["schedule"] = {"interval": "weekly", "day": "monday", "time": "06:00", "timezone": u["schedule"]["timezone"]}
            u["open-pull-requests-limit"] = 3
    dep = tmp_path / "dependabot.yml"
    dep.write_text(yaml.safe_dump(data))
    cfg = U.load_updates(p)
    assert cfg.schedule.interval == "daily" and cfg.schedule.day == "monday"
    assert [x for x in U.schedule_drift(cfg, dep) if "job nuget)" in x and "schedule." in x] == []
    for u in data["updates"]:
        if u["package-ecosystem"] == "nuget":
            del u["schedule"]["day"]
    dep.write_text(yaml.safe_dump(data))
    text = "\n".join(U.schedule_drift(cfg, dep))
    assert "job nuget): schedule.day is missing, updates.yml says monday" in text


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


# ---------------------------------------------------------------- 3.2.0 group shapes (and the 3.1.x shape)

TEMPLATE_UPDATES = REPO / "harness" / "templates" / "settings" / "updates.yml"
TEMPLATE_DEPENDABOT = REPO / "harness" / "templates" / "dependabot" / "dependabot.yml"

# The product template files as shipped in 3.1.3 (harness/templates/{settings/updates.yml,dependabot/dependabot.yml}).
V313_UPDATES = """version: 1
semgrep_rules: live
schedule: {interval: weekly, day: monday, time: "06:00", timezone: UTC, cooldown_days: 7, open_pull_requests_limit: 5}
jobs:
  nuget: {name: n, kind: app, ecosystem: nuget, directories: ["/"], app_version_updates: "off", app_security_updates: "on", auto_merge: "off"}
  npm: {name: n, kind: app, ecosystem: npm, directories: ["**/*"], app_version_updates: "off", app_security_updates: "on", auto_merge: "off"}
  github-actions: {name: g, kind: harness, ecosystem: github-actions, directories: ["/"], auto_merge: "off"}
"""


def _v313_dependabot(limit_nuget=0):
    def entry(eco, dirs, job, limit):
        e = {"package-ecosystem": eco, "schedule": {"interval": "weekly", "day": "monday", "time": "06:00",
                                                    "timezone": "UTC"},
             "cooldown": {"default-days": 7}, "open-pull-requests-limit": limit, "groups": U.harness_groups(job)}
        e.update({"directories": dirs} if len(dirs) > 1 or "*" in dirs[0] else {"directory": dirs[0]})
        return e
    return {"version": 2, "updates": [entry("nuget", ["/"], "nuget", limit_nuget), entry("npm", ["**/*"], "npm", 0),
                                      entry("github-actions", ["/"], "github-actions", 5)]}


def _template_dependabot_as_313() -> dict:
    """The shipped product dependabot.yml with the 3.1.3 schedule values (UTC, app
    version updates off), so only the value under test differs from V313_UPDATES."""
    dep = yaml.safe_load(TEMPLATE_DEPENDABOT.read_text())
    for u in dep["updates"]:
        u["schedule"]["timezone"] = "UTC"
        if u["package-ecosystem"] in ("nuget", "npm"):
            u["open-pull-requests-limit"] = 0
    return dep


def test_product_template_files_agree():
    assert U.sync_problems(TEMPLATE_UPDATES, TEMPLATE_DEPENDABOT) == []
    cfg = U.load_updates(TEMPLATE_UPDATES)
    assert cfg.schedule.interval == "weekly" and cfg.schedule.app_limit() == 3


def test_313_app_group_shape_is_refused_with_the_groups_to_write(tmp_path):
    """3.3.0: an app entry still in the 3.1.x three-group shape (accepted in 3.2.x only) is a
    configuration error naming the groups to write, with old or new updates.yml. Harness jobs keep
    that shape."""
    d = tmp_path / "dependabot.yml"
    d.write_text(yaml.safe_dump(_v313_dependabot()))
    old = tmp_path / "updates.yml"
    old.write_text(V313_UPDATES)
    for upd in (old, TEMPLATE_UPDATES):
        # Only the group-shape lines: the 3.3.1 template's schedule (UTC, app versions weekly) differs too.
        problems = [x for x in U.sync_problems(upd, d) if U.REMOVED_SHAPE in x]
        assert len(problems) == 2, problems                   # nuget and npm; github-actions is fine
        nuget = next(x for x in problems if "(job nuget)" in x)
        npm = next(x for x in problems if "(job npm)" in x)
        for x in (nuget, npm):
            assert U.REMOVED_SHAPE in x and "refused from 3.3.0" in x and "harness/templates/dependabot/dependabot.yml" in x
        assert "nuget-security, nuget-abp, nuget-microsoft, nuget-test-tools, nuget-minor-patch" in nuget
        assert "npm-security-prod, npm-security-dev, npm-minor-patch" in npm


def test_313_app_group_shape_goes_to_wf01_so_no_baseline_hides_it(tmp_path):
    from harnesslib import guards as G
    from harnesslib.scanners import Outcome
    d = tmp_path / "dependabot.yml"
    d.write_text(yaml.safe_dump(_v313_dependabot()))
    old = tmp_path / "updates.yml"
    old.write_text(V313_UPDATES)
    problems = U.sync_problems(old, d)
    both = G.with_dependabot_sync(Outcome("PASS", "ok", 5, 5), problems)
    keys = {G.wf_baseline_key(f) for f in both.findings}
    out = G.split_workflow_outcome(both, baseline=keys)        # even with every finding in the WF-02 baseline
    assert out["WF-01"].status == "FAIL" and out["WF-01"].new_findings == 2
    assert out["WF-02"].status == "PASS"


def test_app_open_pull_requests_limit_from_313_is_refused(tmp_path):
    """A 3.1.x updates.yml (no app_open_pull_requests_limit) with version updates on: 3.2.x accepted
    the shared limit (5) for an app job; 3.3.0 wants 3 and says the 5 is the 3.1.x value."""
    data = yaml.safe_load(V313_UPDATES)
    data["jobs"]["nuget"]["app_version_updates"] = "weekly"
    old = tmp_path / "updates.yml"
    old.write_text(yaml.safe_dump(data))
    dep = _template_dependabot_as_313()
    nuget = next(u for u in dep["updates"] if u["package-ecosystem"] == "nuget")
    d = tmp_path / "dependabot.yml"
    nuget["open-pull-requests-limit"] = 3
    d.write_text(yaml.safe_dump(dep))
    assert not any("open-pull-requests-limit" in x for x in U.sync_problems(old, d))
    nuget["open-pull-requests-limit"] = 5
    d.write_text(yaml.safe_dump(dep))
    msg = next(x for x in U.sync_problems(old, d) if "open-pull-requests-limit" in x)
    assert "open-pull-requests-limit is 5, updates.yml says 3" in msg and "refused from 3.3.0" in msg
    assert "Set `open-pull-requests-limit: 3`" in msg and "app_open_pull_requests_limit" in msg
    nuget["open-pull-requests-limit"] = 10
    d.write_text(yaml.safe_dump(dep))
    msg = next(x for x in U.sync_problems(old, d) if "open-pull-requests-limit" in x)
    assert "updates.yml says 3" in msg and "3.1.x" not in msg


def test_app_limit_set_explicitly_is_the_only_value(tmp_path):
    data = yaml.safe_load(V313_UPDATES)
    data["jobs"]["nuget"]["app_version_updates"] = "weekly"
    data["schedule"]["app_open_pull_requests_limit"] = 5
    u = tmp_path / "updates.yml"
    u.write_text(yaml.safe_dump(data))
    dep = _template_dependabot_as_313()
    nuget = next(x for x in dep["updates"] if x["package-ecosystem"] == "nuget")
    d = tmp_path / "dependabot.yml"
    for lim, ok in ((5, True), (3, False)):
        nuget["open-pull-requests-limit"] = lim
        d.write_text(yaml.safe_dump(dep))
        assert (not any("open-pull-requests-limit" in x for x in U.sync_problems(u, d))) == ok, lim


def test_a_mixed_or_extra_group_is_refused(tmp_path):
    data = yaml.safe_load(TEMPLATE_DEPENDABOT.read_text())
    npm = next(u for u in data["updates"] if u["package-ecosystem"] == "npm")
    npm["groups"]["npm-major"] = {"applies-to": "version-updates", "update-types": ["major"], "patterns": ["*"]}
    nuget = next(u for u in data["updates"] if u["package-ecosystem"] == "nuget")
    nuget["groups"]["nuget-everything"] = {"patterns": ["*"]}
    d = tmp_path / "dependabot.yml"
    d.write_text(yaml.safe_dump(data))
    text = "\n".join(U.sync_problems(TEMPLATE_UPDATES, d))
    assert "group npm-major is not one of npm-security-prod, npm-security-dev, npm-minor-patch" in text
    assert "3.1.x" not in text            # a mixed shape is a plain mismatch, not the removed shape
    assert "group nuget-everything is not one of" in text
    # a wrong dependency-type is a mismatch, not a new shape
    npm["groups"].pop("npm-major")
    npm["groups"]["npm-security-dev"]["dependency-type"] = "production"
    nuget["groups"].pop("nuget-everything")
    d.write_text(yaml.safe_dump(data))
    assert any("group npm-security-dev is" in x and "expected" in x for x in U.sync_problems(TEMPLATE_UPDATES, d))


@pytest.mark.parametrize("group,kind,label", [
    ("npm-security-prod", "security-prod", "security-update"), ("npm-security-dev", "security-dev", "security-update"),
    ("nuget-security", "security", "security-update"), ("github-actions-security", "security", "security-update"),
    ("nuget-abp", "abp", "routine-update"), ("nuget-microsoft", "microsoft", "routine-update"),
    ("nuget-test-tools", "test-tools", "routine-update"), ("npm-minor-patch", "minor-patch", "routine-update"),
    ("pip-harness-major", "major", "routine-update"), ("", "", ""), ("something", "", ""),
])
def test_group_kinds_and_labels(group, kind, label):
    assert U.group_kind(group) == kind and U.update_label(group) == label


@pytest.mark.parametrize("group", ["npm-security-prod", "npm-security-dev"])
def test_split_npm_security_groups_are_never_auto_merged(tmp_path, group):
    data = yaml.safe_load(SHIPPED.read_text())
    data["jobs"]["npm"]["auto_merge"] = "patch-and-minor"
    p = tmp_path / "updates.yml"
    p.write_text(yaml.safe_dump(data))
    d = U.decide(U.load_updates(p), BOT, "npm_and_yarn", "/src/Web", PATCH, GATED, dependency_group=group,
                 updated_dependencies_json=_deps(PATCH))
    assert not d.allow and "app security updates" in d.reason


def test_workflow_label_rule_matches_update_label():
    """dependabot-auto-merge.yml labels without a checkout, so it repeats update_label in shell."""
    import re
    wf = (REPO / ".github" / "workflows" / "dependabot-auto-merge.yml").read_text()
    job = yaml.safe_load(wf)["jobs"]["labels"]
    run = next(s["run"] for s in job["steps"] if "run" in s and "case" in s["run"])
    sec = re.search(r"\n\s*(\*-security[^)]*)\)", run).group(1).split("|")
    routine = re.search(r"\n\s*(\*-minor-patch[^)]*)\)", run).group(1).split("|")
    assert {p.strip().lstrip("*-") for p in sec} == set(U.SECURITY_KINDS)
    assert {p.strip().lstrip("*-") for p in routine} == set(U.GROUP_KINDS) - set(U.SECURITY_KINDS)


def test_labels_job_is_least_privilege_and_dependabot_only():
    """The labels job never runs for a person's pull request (or a person pushing to a Dependabot
    branch: github.actor), holds only pull-requests: write, checks out nothing and runs no repo or
    harness code, and never puts an expression into the shell script (the group name comes from
    the pull request, so it is passed through env)."""
    import re
    wf = yaml.safe_load((REPO / ".github" / "workflows" / "dependabot-auto-merge.yml").read_text())
    jobs = wf["jobs"]
    job = jobs["labels"]
    assert job["if"] == jobs["config"]["if"] == \
        "github.event.pull_request.user.login == 'dependabot[bot]' && github.actor == 'dependabot[bot]'"
    assert job["permissions"] == {"pull-requests": "write"}
    assert "needs" not in job                                   # runs whether auto-merge is on or off
    uses = [s["uses"] for s in job["steps"] if "uses" in s]
    assert len(uses) == 1 and re.fullmatch(r"dependabot/fetch-metadata@[0-9a-f]{40}", uses[0])
    assert uses[0] == next(s["uses"] for s in jobs["merge"]["steps"] if "fetch-metadata" in s.get("uses", ""))
    for s in job["steps"]:
        assert "${{" not in s.get("run", "")
    # The 3.1.3 caller grants contents: write, pull-requests: write and packages: read; a reusable
    # job asking for more would fail the whole workflow in an installed repo.
    caller = yaml.safe_load((REPO / "harness" / "templates" / "caller" / "dependabot-auto-merge.yml").read_text())
    granted = caller["jobs"]["harness"]["permissions"]
    for name, j in jobs.items():
        for scope, level in (j.get("permissions") or {}).items():
            assert granted.get(scope) == "write" or (level == "read" and granted.get(scope) in ("read", "write")), (name, scope)
