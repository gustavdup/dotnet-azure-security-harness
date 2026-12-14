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
    d = U.decide(cfg, BOT, "nuget", "/", update_type, GATED)
    assert d.allow is allow, d.reason


def test_major_is_never_auto_merged(tmp_path):
    cfg = _cfg(tmp_path, nuget="patch-and-minor", github_actions="patch-and-minor", pip_harness="patch-and-minor")
    for eco, d in (("nuget", "/"), ("github_actions", "/"), ("pip", "/harness")):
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
    assert not U.decide(cfg, "someone", "nuget", "/", PATCH, GATED).allow
    assert U.decide(cfg, BOT, "nuget", "/", PATCH, GATED).allow


def test_never_without_verdict_as_a_required_check(tmp_path):
    cfg = _cfg(tmp_path, nuget="patch-and-minor")
    assert not U.decide(cfg, BOT, "nuget", "/", PATCH, set()).allow
    assert not U.decide(cfg, BOT, "nuget", "/", PATCH, {"something-else"}).allow
    assert not U.decide(cfg, BOT, "nuget", "/", PATCH, None).allow


def test_job_matching_by_directory(tmp_path):
    cfg = _cfg(tmp_path, pip_tools="patch")
    assert U.decide(cfg, BOT, "pip", "/harness/tools/advisory-watch", PATCH, GATED).allow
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
