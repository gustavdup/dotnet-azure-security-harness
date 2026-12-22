"""4.0.0 group D2: the Dependabot detector (plan 3.7). Classification in code (red main,
infrastructure, security, flaky, fixable), the "failed twice" rule, the signal (identity, data, issue
only), and the fix pull request that starts at Dependabot's commit and supersedes it."""
from __future__ import annotations

import json
import sys
from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from harnesslib import updates
from harnesslib.selfimprove import config, detect, names
from harnesslib.selfimprove import detect_dependabot as D

HARNESS = Path(__file__).resolve().parents[1]
PLANTS = HARNESS / "validate" / "plants"
sys.path.insert(0, str(PLANTS / "fakegh"))
sys.path.insert(0, str(PLANTS / "fakegh" / "handlers"))
import d2_signals as H  # noqa: E402
import fakeapi  # noqa: E402

REPO = "acme/app"
SHA = "a" * 40
SHA2 = "b" * 40
NOW = datetime(2026, 12, 22, 3, 0, tzinfo=timezone.utc)


def row(check_id, status, reason, outcome=None, tests=()):
    return {"check_id": check_id, "status": status, "reason": reason,
            "outcome": outcome or ("ERROR" if status == "ERROR" else "BLOCK"), "tests": list(tests)}


def facts(*rows, main=True, attempt=2, conclusion="failure", quarantine=None, jobs=()):
    return {"main_green": main, "conclusion": conclusion, "rows": list(rows), "attempt": attempt,
            "quarantine": quarantine or {}, "jobs": list(jobs)}


BUILD = row("PR-01-CA", "ERROR", "build_failed")


# ---------------------------------------------------------------- classify


@pytest.mark.parametrize("main", [False, None])
def test_red_or_unknown_main_is_never_the_update(main):
    assert D.classify(facts(BUILD, main=main)) == "main_red"
    assert D.decide(facts(BUILD, main=main)) == ("main_red", "none")


def test_a_compile_error_is_fixable_even_though_the_build_reports_error():
    # The build step writes a compile break as STATUS=ERROR build_failed; ERROR alone is not infrastructure.
    assert D.classify(facts(BUILD, row("PR-06", "ERROR", "no_trx_files"), row("PR-01-CA", "ERROR", "build_failed_before_analysis"))) == "fixable"


def test_a_restore_conflict_is_fixable_not_security():
    assert D.classify(facts(row("PR-01", "FAIL", "restore_failed"))) == "fixable"


@pytest.mark.parametrize("r", [row("PR-06", "FAIL", "tests_failed", tests=["T.A"]), row("PR-06-SEC", "FAIL", "tests_failed"),
                               row("PR-10", "FAIL", "app_did_not_start"), row("PR-01-CA", "FAIL", "security_analyser_warnings")])
def test_build_test_and_startup_failures_are_fixable(r):
    assert D.classify(facts(r)) == "fixable"


@pytest.mark.parametrize("rows,conclusion,jobs", [
    ((), "failure", ()),
    ((row("PR-02", "ERROR", "check_started"),), "failure", ()),
    ((BUILD,), "cancelled", ()),
    ((BUILD,), "failure", ({"name": "build-test", "conclusion": "timed_out"},)),
])
def test_infrastructure(rows, conclusion, jobs):
    assert D.classify(facts(*rows, conclusion=conclusion, jobs=jobs)) == "infrastructure"


def test_a_vulnerable_package_is_issue_only_even_with_a_build_break():
    vuln = row("PR-01", "FAIL", "nuget_audit_high_or_critical")
    assert D.classify(facts(vuln)) == "security"
    assert D.classify(facts(vuln, BUILD)) == "security"
    assert D.decide(facts(vuln, attempt=1)) == ("security", "issue")


def test_a_scan_finding_alone_is_issue_only():
    assert D.classify(facts(row("PR-02", "FAIL", "new_findings"))) == "security"


def test_a_warn_only_failure_does_not_count():
    warn = row("PR-01-MED", "FAIL", "nuget_audit_moderate", outcome="WARN")
    assert D.classify(facts(warn, BUILD)) == "fixable"
    assert D.classify(facts(warn)) == "infrastructure"


def test_quarantined_unit_tests_only_are_flaky_and_security_tests_never_are():
    q = {"ordertests.creates": {}}
    assert D.classify(facts(row("PR-06", "FAIL", "tests_failed", tests=["OrderTests.Creates"]), quarantine=q)) == "flaky"
    assert D.classify(facts(row("PR-06", "FAIL", "tests_failed", tests=["OrderTests.Creates", "OrderTests.Other"]),
                            quarantine=q)) == "fixable"
    assert D.classify(facts(row("PR-06-SEC", "FAIL", "tests_failed", tests=["OrderTests.Creates"]), quarantine=q)) == "fixable"
    assert D.classify(facts(row("PR-06", "FAIL", "tests_failed", tests=["OrderTests.Creates"]), BUILD, quarantine=q)) == "fixable"


def test_failed_twice_rule():
    assert D.decide(facts(BUILD, attempt=1)) == ("fixable", "rerun")
    assert D.decide(facts(BUILD, attempt=2)) == ("fixable", "task")
    assert D.decide(facts(attempt=1)) == ("infrastructure", "rerun")
    assert D.decide(facts(attempt=2)) == ("infrastructure", "none")
    q = {"t.a": {}}
    assert D.decide(facts(row("PR-06", "FAIL", "tests_failed", tests=["T.A"]), attempt=2, quarantine=q)) == ("flaky", "none")


def test_security_checks_come_from_the_registry():
    assert {"PR-01", "PR-01-MED", "PR-03"} <= D.security_checks()
    assert "PR-01-CA" not in D.security_checks() and "PR-06" not in D.security_checks()


# ---------------------------------------------------------------- the detector against the fake GitHub

MSG = """Bump Newtonsoft.Json from 12.0.3 to 13.0.3

Bumps [Newtonsoft.Json](https://example.test/pkg) from 12.0.3 to 13.0.3.

---
updated-dependencies:
- dependency-name: Newtonsoft.Json
  dependency-version: 13.0.3
  dependency-type: direct:production
  update-type: version-update:semver-major
..."""


GROUP_MSG = """Bump the minor-patch group with 2 updates

Updates `Serilog` from 3.0.0 to 3.1.1
Updates `Polly` from 8.0.0 to 8.2.0

---
updated-dependencies:
- dependency-name: Serilog
  dependency-version: 3.1.1
- dependency-name: Polly
  dependency-version: 8.2.0
..."""


def world(tmp_path, *, msg=MSG, title="Bump Newtonsoft.Json from 12.0.3 to 13.0.3", ref="dependabot/nuget/src/newtonsoft.json-13.0.3",
          main="success", attempt=2, rows=None, author=H.DEPENDABOT, extra_commits=(), verdict_run=None):
    f = fakeapi.FakeGitHub.empty(REPO)
    H.add_workflow_run(f, REPO, "c" * 40, "main", conclusion=main)
    n = H.add_dependabot_pr(f, REPO, SHA, ref, title, [H.dependabot_commit(SHA, msg), *extra_commits], author=author)
    run = H.add_workflow_run(f, REPO, SHA, ref, conclusion="failure", event="pull_request", run_attempt=attempt, pr_number=n)
    res = tmp_path / "results" / "archive"
    res.mkdir(parents=True)
    rows = rows if rows is not None else [
        {"check_id": "PR-01-CA", "outcome": "ERROR", "status": "ERROR", "reason": "build_failed",
         "findings": [{"file": "src/App/Startup.cs", "line": 12, "message": "CS0246: type not found", "rule": "CS0246"}]},
        {"check_id": "PR-02", "outcome": "PASS", "status": "PASS", "reason": "ok", "findings": []}]
    # The verdict records GITHUB_SHA (the merge commit on a pull request) and "<run id>-<attempt>".
    (res / "verdict.json").write_text(json.dumps({"commit": "f" * 40, "run_id": verdict_run or f"{run['id']}-{attempt}", "rows": rows}))
    event = {"workflow_run": {**run, "pull_requests": [{"number": n}]}, "repository": {"default_branch": "main"}}
    ctx = detect.DetectContext(repo=REPO, repo_root=tmp_path / "repo", harness_home=HARNESS, settings=config.load(today=date(2026, 12, 22)),
                               gh=f.as_actor("harness-reader"), now=NOW, results_dir=tmp_path / "results", event=event,
                               harness_repo="acme/harness")
    (tmp_path / "repo").mkdir()
    return f, ctx, n


def test_a_twice_red_update_on_a_green_main_makes_one_dependency_fix_signal(tmp_path):
    f, ctx, n = world(tmp_path)
    before = len(f.writes())
    [s] = D.detect(ctx)
    assert len(f.writes()) == before                      # read only
    assert (s.kind, s.category, s.issue_only) == ("dependabot", "dependency-fix", False)
    assert s.identity == "dependabot:nuget:newtonsoft.json"
    assert s.data["dependabot_pr"] == n and s.data["head_sha"] == SHA and s.data["fix_branch"] == f"harness-si/dep-{n}"
    assert s.data["failing"] == [{"check_id": "PR-01-CA", "reason": "build_failed"}] and s.data["class"] == "fixable"
    assert s.data["packages"] == [{"name": "Newtonsoft.Json", "from": "12.0.3", "to": "13.0.3"}]
    assert s.affected == ["Newtonsoft.Json 12.0.3 -> 13.0.3"]
    assert s.evidence[0].code == "CS0246" and s.evidence[0].file == "src/App/Startup.cs"
    assert not any(p.startswith((".github", ".harness")) for p in s.allowed_paths)
    s.validate()
    assert detect.run(ctx, ["dependabot"]).signals == [s]


@pytest.mark.parametrize("kw", [dict(attempt=1), dict(main="failure"),
                                dict(author="mallory"), dict(ref="feature/x"),
                                dict(extra_commits=(H.dependabot_commit("d" * 40, "fix", author="mallory"),)),
                                dict(verdict_run="999-1", rows=None)])
def test_no_task(tmp_path, kw):
    f, ctx, _n = world(tmp_path, **kw)
    if kw.get("verdict_run"):
        # a verdict of another run is not read: nothing explains the failure, so infrastructure (no task)
        assert D.gather(ctx)["rows"] == []
    assert D.detect(ctx) == []


def test_a_moved_dependabot_pull_request_is_left_to_its_newer_run(tmp_path):
    f, ctx, n = world(tmp_path)
    f.repo(REPO)["pulls"][str(n)]["head"]["sha"] = SHA2
    assert D.detect(ctx) == []
    assert D.dependabot_state(f, REPO, n, SHA) == "moved"
    assert D.dependabot_state(f, REPO, n, SHA2) == "open"
    f.repo(REPO)["issues"][str(n)]["state"] = "closed"
    assert D.dependabot_state(f, REPO, n, SHA2) == "closed"


def test_a_vulnerable_update_is_an_issue_only_signal(tmp_path):
    rows = [{"check_id": "PR-01", "outcome": "BLOCK", "status": "FAIL", "reason": "nuget_audit_high_or_critical", "findings": []}]
    _f, ctx, _n = world(tmp_path, rows=rows, attempt=1)
    [s] = D.detect(ctx)
    assert s.issue_only and s.allowed_paths == [] and s.data["class"] == "security"


def test_an_actions_or_docker_update_is_a_harness_fix_issue_only(tmp_path):
    _f, ctx, _n = world(tmp_path, ref="dependabot/github_actions/actions/checkout-5", title="Bump actions/checkout from 4 to 5",
                        msg="Bump actions/checkout from 4 to 5\n")
    [s] = D.detect(ctx)
    assert (s.category, s.issue_only, s.target_repo) == ("harness-fix", True, "acme/harness")
    assert s.data["touches_harness_pins"] is True


def test_a_grouped_update_keys_on_the_group_and_a_newer_version_keeps_the_fingerprint(tmp_path):
    _f, ctx, _n = world(tmp_path, msg=GROUP_MSG, title="Bump the minor-patch group with 2 updates",
                        ref="dependabot/nuget/minor-patch-1a2b3c4d")
    [s] = D.detect(ctx)
    assert s.identity == "dependabot:nuget:group:minor-patch"
    assert [p["name"] for p in s.data["packages"]] == ["Polly", "Serilog"]
    newer = D.identity_for("nuget", "minor-patch", [{"name": "Serilog", "from": "3.1.1", "to": "3.2.0"}])
    assert newer == s.identity
    single = D.identity_for("nuget", "", [{"name": "B", "from": "1", "to": "2"}, {"name": "A", "from": "1", "to": "2"}])
    assert single == D.identity_for("nuget", "", [{"name": "A", "from": "1", "to": "3"}, {"name": "B", "from": "1", "to": "3"}])


def test_package_names_and_versions_are_checked():
    pkgs = D.packages_from({"title": "Bump evil$(rm) from 1 to 2"}, [
        {"commit": {"message": "Bumps [Good.Pkg](x) from 1.0.0 to 2.0.0.\n---\nupdated-dependencies:\n- dependency-name: 'bad name; rm'\n..."}}])
    assert pkgs == [{"name": "Good.Pkg", "from": "1.0.0", "to": "2.0.0"}]
    long_id = D.identity_for("npm", "", [{"name": f"pkg{i}"} for i in range(60)])
    assert long_id.startswith("dependabot:npm:sha256:") and len(long_id) <= 200


def test_the_fix_pull_request_starts_at_dependabots_commit_and_supersedes_it(tmp_path):
    _f, ctx, n = world(tmp_path)
    [s] = D.detect(ctx)
    pr = D.fix_pull_request(s, 41)
    assert pr["head"] == names.dependency_fix_branch(n) and pr["start_sha"] == SHA and pr["draft"] is True
    assert pr["base"] == "main" and pr["supersedes"] == n
    assert pr["body"].splitlines()[0] == names.MARK_PR.format(issue=41)
    assert "Fixes #41" in pr["body"] and f"Supersedes #{n}" in pr["body"]
    assert "{fix}" in pr["dependabot_comment"] and SHA[:12] in pr["dependabot_comment"]


def test_auto_merge_never_takes_the_fix_pull_request():
    # The fix pull request is opened by the harness, and its branch carries a commit that is not Dependabot's.
    assert updates.decide(None, "harness-si[bot]", "nuget", "/", "version-update:semver-patch", set()).allow is False
    mixed = [H.dependabot_commit(SHA, MSG), H.dependabot_commit(SHA2, "fix", author="harness-si[bot]")]
    assert updates.foreign_commits(mixed) != ""


def test_rerun_wanted_on_the_first_failure_only(tmp_path):
    _f, ctx, _n = world(tmp_path, attempt=1)
    assert D.rerun_wanted(ctx) is True
    _f, ctx2, _n = world(tmp_path / "2", attempt=2)
    assert D.rerun_wanted(ctx2) is False
