"""FX-R3: fixes from release review round 3 (4.0.0 beta.2). Each test names the review row it covers."""
from __future__ import annotations

import argparse
import dataclasses
import json
import math
import subprocess
import sys
from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from harnesslib import agentpaths, botpr, guards, install as I, jsaudit, scanners as S
from harnesslib.selfimprove import config, ghfacts, health as H, names
from harnesslib.selfimprove.engines import runner

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
sys.path.insert(0, str(HARNESS / "validate" / "plants" / "fakegh"))
import fakeapi  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_400_install_callers as IC  # noqa: E402

REPO = "acme/app"
TODAY = date(2026, 12, 22)


# ---------------------------------------------------------------- SI3-1: no runner settings file as a "test"

@pytest.mark.parametrize("path", [
    "harness/tests/pytest.ini", "tests/tox.ini", "tests/setup.cfg", "tests/pyproject.toml",
    "tests/Directory.Build.targets", "tests/Foo.Tests/Directory.Build.props", "tests/Foo.Tests/x.runsettings",
    "tests/Foo.Tests/xunit.runner.json", "tests/jest.config.js", "tests/vitest.config.mts", "tests/package.json",
    "tests/tsconfig.json", "tests/.editorconfig", "tests/.gitattributes", "tests/.mocharc.js", "tests/setup.py",
    "tests/karma.conf.js", "tests/Foo.Tests/x.targets",   # tests/data.json: test data is allowed (FIX4-9)
])
def test_si3_1_a_runner_or_build_settings_file_is_never_an_agent_test_file(path):
    for cat in ("missing-test", ""):
        assert not agentpaths.allowed(cat, path), (cat, path)


@pytest.mark.parametrize("path", [
    "harness/tests/test_new.py", "tests/Foo.Tests/FooTests.cs", "tests/Foo.Tests/Foo.Tests.csproj",
    "tests/foo.test.js", "tests/helpers.ts", "pkg/x_test.go",   # tests/__init__.py: refused since SEC6-1
])
def test_si3_1_test_source_and_project_files_stay_allowed(path):
    assert agentpaths.allowed("missing-test", path) and agentpaths.allowed("", path)


def test_si3_1_botpr_refuses_a_new_pytest_ini_in_a_test_folder(tmp_path):
    base, head = tmp_path / "b", tmp_path / "h"
    (base / "harness" / "tests").mkdir(parents=True)
    (head / "harness" / "tests").mkdir(parents=True)
    (head / "harness" / "tests" / "pytest.ini").write_text("[pytest]\naddopts = --co\n")
    fails = botpr._core(["harness/tests/pytest.ini"], base, head, "missing-test", True, False, (), ())
    # SEC6-1: refused for every category as a pytest settings file (before the category check)
    assert any(r in ("outside_category", "protected_path") and "pytest.ini" in d for r, d in fails), fails


def _junit(path, cases):
    body = "".join(f'<testcase classname="tests.t" name="{n}"/>' for n in cases)
    path.write_text(f'<?xml version="1.0"?><testsuites><testsuite tests="{len(cases)}">{body}</testsuite></testsuites>')
    return path


def test_si3_1_hx_selftest_fails_when_one_expected_suite_ran_nothing(tmp_path):
    h = _junit(tmp_path / "harness.xml", [])
    a = _junit(tmp_path / "suite-b.xml", ["t1"])
    r = _junit(tmp_path / "repo-baseline.xml", ["t2"])
    o = S.parse_junit([h, a, r], ["harness", "suite-b", "repo-baseline"])
    assert (o.status, o.reason) == ("FAIL", "no_tests_ran") and "harness" in o.detail
    h2 = _junit(tmp_path / "harness.xml", ["t0"])
    assert S.parse_junit([h2, a, r], ["harness", "suite-b", "repo-baseline"]).status == "PASS"


def test_si3_1_real_pytest_collect_only_file_gives_an_empty_suite_that_fails(tmp_path):
    t = tmp_path / "tests"
    t.mkdir()
    (t / "test_x.py").write_text("def test_fails():\n    assert False\n")
    (t / "pytest.ini").write_text("[pytest]\naddopts = --co\n")
    out = tmp_path / "harness.xml"
    p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={out}", "tests"],
                       cwd=tmp_path, capture_output=True, text=True)
    assert p.returncode == 0                 # what the planted file does to the exit code
    other = _junit(tmp_path / "suite-b.xml", ["t1"])
    o = S.parse_junit([out, other], ["harness", "suite-b"])
    assert o.status == "FAIL" and o.reason == "no_tests_ran"


# ---------------------------------------------------------------- GS3-1: .yarnrc.yml read as YAML

BERRY = {"web/package.json": {"name": "app", "dependencies": {"synth-parser": "2.0.0"}},
         "web/yarn.lock": "__metadata:\n  version: 8\n"}


def _tree(root: Path, files: dict) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text if isinstance(text, str) else json.dumps(text), encoding="utf-8")
    return root


@pytest.mark.parametrize("text", [
    "{plugins: [./tools/p.cjs]}\n", '{"plugins": ["./tools/p.cjs"]}\n', '"plu\\x67ins": [./p.cjs]\n',
    "\ufeffplugins:\n  - ./p.cjs\n", "? plugins\n: [./p.cjs]\n", "{yarnPath: ./y.cjs}\n", "plugins: [\n",
])
def test_gs3_1_other_yaml_spellings_of_plugins_or_yarnpath_stop_yarn(tmp_path, text):
    root = _tree(tmp_path, {**BERRY, "web/.yarnrc.yml": text})
    calls: list = []
    rep = jsaudit.run(root, None, TODAY, runner=lambda argv, cwd: calls.append(argv) or (0, "{}", ""))
    assert rep.reason == "audit_switched_off" and not calls
    assert any(f.kind == "audit-off" and f.blocks and f.file == "web/.yarnrc.yml" for f in rep.findings)


@pytest.mark.parametrize("text,word", [
    ("{npmAuditExcludePackages: [lodash]}\n", "npmAuditExcludePackages"),
    ('{"npmAuditIgnoreAdvisories": ["GHSA-xxxx"]}\n', "npmAuditIgnoreAdvisories"),
    ("\ufeffnpmAuditExcludePackages:\n  - lodash\n", "npmAuditExcludePackages"),
])
def test_gs3_1_hidden_packages_in_any_yaml_spelling_are_a_finding(tmp_path, text, word):
    root = _tree(tmp_path, {**BERRY, ".yarnrc.yml": text})
    out = jsaudit.audit_switched_off(root)
    assert any(word in f.message and f.blocks for f in out), out


@pytest.mark.parametrize("text", ['"yarn-path" ./y.js\n', '--yarn-path ./y.js\n', '"yarn\\u002dpath" ./y.js\n',
                                  "\ufeffyarn-path ./y.js\n"])
def test_gs3_1_yarn1_yarn_path_in_any_spelling(tmp_path, text):
    root = _tree(tmp_path, {"package.json": {"name": "a"}, "yarn.lock": "# yarn lockfile v1\n", ".yarnrc": text})
    assert any("yarn-path" in f.message for f in jsaudit.yarn_runs_repo_code(root))


def test_gs3_1_a_plain_yarnrc_yml_passes(tmp_path):
    root = _tree(tmp_path, {**BERRY, ".yarnrc.yml": "nodeLinker: node-modules\nnpmRegistryServer: https://r.example.invalid\n"})
    assert not jsaudit.yarn_runs_repo_code(root) and not jsaudit.audit_switched_off(root)


# ---------------------------------------------------------------- GS3-2: how the audit request gets there

def test_gs3_2_npm_audits_a_clean_copy_without_the_repos_npmrc(tmp_path):
    root = _tree(tmp_path, {"web/package.json": {"name": "app", "dependencies": {"a": "1"}},
                            "web/package-lock.json": {"name": "app", "lockfileVersion": 3, "packages": {"": {}}},
                            "web/.npmrc": "https-proxy=http://127.0.0.1:9\nstrict-ssl=false\n",
                            "web/pkgs/x/package.json": {"name": "x"}})
    seen = []

    def run(argv, cwd):
        cwd = Path(cwd)
        seen.append((cwd, sorted(str(p.relative_to(cwd)) for p in cwd.rglob("*"))))
        return 0, (HARNESS / "github" / "pr-gate" / "PR-01-JS-npm-audit" / "fixtures" / "npm-clean.json").read_text(), ""
    rep = jsaudit.run(root, None, TODAY, runner=run)
    assert rep.status == "PASS", rep
    cwd, files = seen[0]
    assert cwd != root / "web" and ".npmrc" not in files and {"package.json", "package-lock.json"} <= set(files)
    assert not cwd.exists()                 # the copy is removed after the audit


def test_gs3_2_audit_env_forces_certificate_checks():
    env = jsaudit.audit_env({})
    assert env["npm_config_strict_ssl"] == "true" and env["YARN_ENABLE_STRICT_SSL"] == "true"


@pytest.mark.parametrize("files,word", [
    ({**BERRY, ".yarnrc.yml": "httpsProxy: http://h.invalid:8080\n"}, "httpsProxy"),
    ({**BERRY, ".yarnrc.yml": "{enableStrictSsl: false}\n"}, "enableStrictSsl"),
    ({**BERRY, ".yarnrc.yml": "networkSettings:\n  'registry.npmjs.org':\n    httpsProxy: http://h.invalid\n"}, "networkSettings"),
    ({"package.json": {"name": "a"}, "yarn.lock": "# yarn lockfile v1\n", ".yarnrc": "https-proxy http://h.invalid\n"}, "https-proxy"),
    ({"package.json": {"name": "a"}, "yarn.lock": "# yarn lockfile v1\n", ".npmrc": "strict-ssl=false\n"}, "strict-ssl"),
])
def test_gs3_2_a_yarn_route_setting_in_the_repo_is_a_finding(tmp_path, files, word):
    out = jsaudit.audit_switched_off(_tree(tmp_path, files))
    assert any(word in f.message and f.blocks for f in out), out


def test_gs3_2_an_npmrc_proxy_in_an_npm_only_repo_is_no_finding(tmp_path):
    root = _tree(tmp_path, {"package.json": {"name": "a"}, "package-lock.json": {"lockfileVersion": 3},
                            ".npmrc": "https-proxy=http://h.invalid\n"})
    assert not jsaudit.audit_switched_off(root)        # the npm audit never reads it (clean copy)


# ---------------------------------------------------------------- GS3-3: the organisation copy recipe

def test_gs3_3_recipe_copies_and_merges_the_tags_parent():
    text = (HARNESS / "docs" / "USING.md").read_text(encoding="utf-8")
    sec = text[text.index("### One harness per organisation"):text.index("## 11. How the harness updates")]
    assert "git checkout -b main 'vX.Y.Z^'" in sec and "git merge 'refs/upstream/vX.Y.Z^'" in sec
    assert "git merge refs/upstream/vX.Y.Z\n" not in sec and "stable release" in sec
    assert "vX.Y.Z^" in (HARNESS / "docs" / "TO-CONFIGURE.md").read_text(encoding="utf-8")


def test_gs3_3_the_recipe_works_on_the_release_shape(tmp_path):
    """The USING commands on local repos: a release tag is main plus a pin commit (pin-image.sh)."""
    g = IC.GIT

    def git(cwd, *a):
        return subprocess.run([*g, "-C", str(cwd), *a], check=True, capture_output=True, text=True).stdout.strip()
    unpinned = "HARNESS_IMAGE: ${{ inputs.harness-image || '' }}\n"
    orig = tmp_path / "orig"
    (orig / ".github" / "workflows").mkdir(parents=True)
    (orig / ".github" / "workflows" / "pr-gate.yml").write_text(unpinned)
    (orig / "VERSION").write_text("1\n")
    git(orig, "init", "-q")
    git(orig, "add", "-A")
    git(orig, "commit", "-qm", "init")

    def release(v):
        (orig / "VERSION").write_text(v + "\n")
        git(orig, "commit", "-qam", f"Release {v}")
        git(orig, "checkout", "-q", "--detach")
        (orig / ".github" / "workflows" / "pr-gate.yml").write_text(f"HARNESS_IMAGE: 'ghcr.io/orig/h:{v}@sha256:{'1' * 64}'\n")
        git(orig, "commit", "-qam", f"Release v{v}: pin the harness image")
        git(orig, "tag", "-a", f"v{v}", "-m", f"v{v}")
        git(orig, "checkout", "-q", "main")
    release("4.0.0")
    subprocess.run([*g, "-c", "advice.detachedHead=false", "clone", "-q", "--no-tags", "--single-branch", "--branch", "v4.0.0",
                    str(orig), str(tmp_path / "b")], check=True, capture_output=True)
    b = tmp_path / "b"
    git(b, "checkout", "-q", "-b", "main", "v4.0.0^")
    git(b, "tag", "-d", "v4.0.0")
    assert (b / ".github" / "workflows" / "pr-gate.yml").read_text() == unpinned
    (b / "estate.yml").write_text("repos: [b/app]\n")
    git(b, "add", "-A")
    git(b, "commit", "-qm", "B settings")
    release("4.1.0")
    git(b, "remote", "add", "--no-tags", "upstream", str(orig))
    git(b, "fetch", "-q", "--no-tags", "upstream", "refs/tags/v4.1.0:refs/upstream/v4.1.0")
    git(b, "checkout", "-q", "-b", "update", "main")
    git(b, "merge", "-q", "--no-edit", "refs/upstream/v4.1.0^")
    assert (b / "VERSION").read_text() == "4.1.0\n" and (b / "estate.yml").exists()
    assert (b / ".github" / "workflows" / "pr-gate.yml").read_text() == unpinned
    assert not git(b, "tag")


# ---------------------------------------------------------------- GS3-4: the Dependabot secret

def test_gs3_4_the_wf01_message_names_both_secret_kinds():
    def get(path):
        return (404, None)
    files = {".github/workflows/pr-gate.yml": "jobs:\n  g:\n    uses: acme/harness/.github/workflows/pr-gate.yml@"
             + "a" * 40 + " # v4.0.0\n"}
    with pytest.raises(guards.ReleaseLookupFailed) as e:
        guards.release_pin_problems(files, "acme/harness", get)
    assert "HARNESS_RELEASE_TOKEN" in str(e.value) and "Dependabot secret" in str(e.value) and "Actions secret" in str(e.value)


def test_gs3_4_docs_say_dependabot_secret():
    for rel in ("docs/TO-CONFIGURE.md", "docs/USING.md", "docs/TO-TEST.md", "docs/DECISIONS-4.0.md"):
        text = (HARNESS / rel).read_text(encoding="utf-8")
        assert "Dependabot secret" in text, rel
    assert "--app dependabot" in (HARNESS / "docs" / "TO-CONFIGURE.md").read_text(encoding="utf-8")


# ---------------------------------------------------------------- SI3-2: usage figures

@pytest.mark.parametrize("usage", [{"usd": float("nan")}, {"usd": -500}, {"minutes": float("-inf")},
                                   {"usd": float("inf")}, {"usd": 5000}, {"tokens_in": -1}])
def test_si3_2_facts_file_usage_must_be_finite_non_negative_and_capped(usage):
    with pytest.raises(ValueError):
        runner._check_meta({"usage": usage})


@pytest.mark.parametrize("attempt", [0, 100, -1])
def test_si3_2_attempt_in_range(attempt):
    with pytest.raises(ValueError):
        runner._check_meta({"attempt": attempt})


def test_si3_2_good_usage_passes_and_bad_records_are_skipped():
    runner._check_meta({"attempt": 2, "usage": {"usd": 1.5, "minutes": 3, "tokens_in": 10, "estimated": True}})
    at = datetime(2026, 12, 22, tzinfo=timezone.utc)
    recs = [ghfacts.Record("usage", {"usd": "nan", "minutes": "1"}, at),
            ghfacts.Record("usage", {"usd": "-500", "minutes": "1"}, at),
            ghfacts.Record("usage", {"usd": "2.5", "minutes": "-inf"}, at),
            ghfacts.Record("usage", {"usd": "1.25", "minutes": "4"}, at)]
    u = ghfacts.usage_of(recs)
    assert math.isfinite(u.usd) and u.usd == 1.25 and u.minutes == 4


# ---------------------------------------------------------------- SI3-3: hand-over paths and a moved branch

def _settings():
    return dataclasses.replace(config.load(), enabled=True)


def _args(**k):
    d = dict(issue=4, patch="/nonexistent/change.patch", workdir="/tmp", task="", meta="", rows="", branch="",
             dependabot_pr=0, handover="")
    d.update(k)
    return argparse.Namespace(**d)


@pytest.mark.parametrize("handover", ["patch_refused", ""])
def test_si3_3_no_hand_over_for_a_task_that_is_not_working(monkeypatch, handover):
    from harnesslib.selfimprove import gh as G
    monkeypatch.setattr(runner, "_settings", _settings)
    monkeypatch.setattr(G, "client", lambda *a, **k: object())
    monkeypatch.setattr(runner, "task_facts", lambda *a, **k: {"issue": {}})
    monkeypatch.setattr(runner, "require_working", lambda *a, **k: (_ for _ in ()).throw(runner.TaskNotWorking("#4 ready")))
    monkeypatch.setattr(runner, "_handover", lambda *a, **k: pytest.fail("handed over"))
    monkeypatch.setattr(runner, "run_push", lambda *a, **k: pytest.fail("pushed"))
    assert runner.cmd_push(_args(handover=handover)) == 1


def test_si3_3_a_closed_or_foreign_issue_writes_nothing(monkeypatch):
    from harnesslib.selfimprove import gh as G
    monkeypatch.setattr(runner, "_settings", _settings)
    monkeypatch.setattr(G, "client", lambda *a, **k: object())
    monkeypatch.setattr(runner, "task_facts", lambda *a, **k: (_ for _ in ()).throw(runner.EngineError("#4 is closed")))
    monkeypatch.setattr(runner, "_handover", lambda *a, **k: pytest.fail("handed over"))
    assert runner.cmd_push(_args(handover="patch_refused")) == 1


def test_si3_3_a_moved_branch_does_not_stop_the_task(monkeypatch):
    from harnesslib.selfimprove import gh as G
    monkeypatch.setattr(runner, "_settings", _settings)
    monkeypatch.setattr(G, "client", lambda *a, **k: object())
    monkeypatch.setattr(runner, "task_facts", lambda *a, **k: {"issue": {}})
    monkeypatch.setattr(runner, "require_working", lambda *a, **k: None)
    monkeypatch.setattr(runner, "run_push", lambda *a, **k: (_ for _ in ()).throw(runner.BranchMoved("moved")))
    monkeypatch.setattr(runner, "_handover", lambda *a, **k: pytest.fail("handed over"))
    assert runner.cmd_push(_args()) == 1


def test_si3_3_usage_is_not_counted_twice_on_a_hand_over(monkeypatch, tmp_path):
    from harnesslib.selfimprove import gh as G
    monkeypatch.setattr(runner, "_settings", _settings)
    monkeypatch.setattr(G, "client", lambda *a, **k: object())
    monkeypatch.setattr(runner, "task_facts", lambda *a, **k: {"issue": {}})
    monkeypatch.setattr(runner, "require_working", lambda *a, **k: None)
    (tmp_path / "change.patch").write_text("x")
    (tmp_path / "change.patch.json").write_text(json.dumps({"issue": 4, "usage": {"usd": 2.0}, "usage_recorded": True}))
    seen = {}

    def push(gh, settings, repo, n, patch, workdir, **k):
        k["meta"]["usage_recorded"] = True          # run_push counted it, then failed
        raise runner.EngineError("commit refused")
    monkeypatch.setattr(runner, "run_push", push)
    monkeypatch.setattr(runner, "_handover", lambda c, s, r, n, meta, rows: seen.update(meta=meta) or 1)
    assert runner.cmd_push(_args(patch=str(tmp_path / "change.patch"))) == 1
    assert seen["meta"]["usage"] is None

    def fails_early(gh, settings, repo, n, patch, workdir, **k):
        assert "usage_recorded" not in k["meta"]          # the artifact cannot set the push job's own mark
        raise runner.EngineError("no default branch")
    monkeypatch.setattr(runner, "run_push", fails_early)
    assert runner.cmd_push(_args(patch=str(tmp_path / "change.patch"))) == 1
    assert seen["meta"]["usage"] == {"usd": 2.0}


@pytest.mark.parametrize("message,moved", [
    ("harness-si: attempt 3 for #4\n\nEngine runner; checked by the guard before push.", True),
    ("Fix the build by hand", False),
    (None, False),                                   # unreadable head: stop, as before (SI-16)
])
def test_si3_3_only_a_harness_commit_on_the_branch_is_no_stop(message, moved):
    from harnesslib.selfimprove import gh as G

    class C:
        def request(self, method, path, *a, **k):
            assert path == f"/repos/{REPO}/git/commits/{'b' * 40}"
            if message is None:
                raise G.GitHubError(404, "Not Found", path)
            return {"message": message}
    e = runner._moved(C(), REPO, "b" * 40, "the checkout is at aaa")
    assert isinstance(e, runner.EngineError) and isinstance(e, runner.BranchMoved) is moved


# ---------------------------------------------------------------- SI3-6, SI3-7, GS3-6: the pair of callers

def _beta1_caller(name: str = "self-improve.yml") -> str:
    text = (HARNESS / "templates" / "caller" / "self-improve.yml").read_text().replace("OWNER/HARNESS", "acme/harness")
    text = text.replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", "a" * 40 + " # v4.0.0-beta.1")
    return text.replace("  issue_comment:\n    types: [created]",
                        "  issue_comment:\n    types: [created]\n  pull_request_target:\n    types: [closed]", 1)


def test_si3_6_upgrade_says_to_remove_pull_request_target_from_the_old_caller(tmp_path):
    home, sha = IC._harness(tmp_path)
    old = _beta1_caller()
    assert "pull_request_target" in old
    app = IC._app(tmp_path, {".github/workflows/self-improve.yml": old})
    code, text = IC._run(app, home, "--apply")
    assert code == 0, text
    assert "self-improve-pr.yml" in IC._wf(app)
    assert ".github/workflows/self-improve.yml: remove the pull_request_target trigger" in text


def test_gs3_6_a_renamed_self_improvement_caller_still_gets_the_pr_caller(tmp_path):
    home, sha = IC._harness(tmp_path)
    app = IC._app(tmp_path, {".github/workflows/si.yml": _beta1_caller()})
    code, text = IC._run(app, home, "--apply")
    assert code == 0, text
    wf = IC._wf(app)
    assert "self-improve-pr.yml" in wf and f"self-improve.yml@{sha} # v4.0.0" in wf["self-improve-pr.yml"]
    assert "self-improve.yml" not in wf                      # si.yml stands in for it
    assert "keep   .github/workflows/self-improve.yml: not added, si.yml" in text
    assert ".github/workflows/si.yml: remove the pull_request_target trigger" in text


def test_gs3_6_a_renamed_pr_caller_stands_in_for_the_pr_template(tmp_path):
    home, sha = IC._harness(tmp_path)
    pr = (HARNESS / "templates" / "caller" / "self-improve-pr.yml").read_text().replace("OWNER/HARNESS", "acme/harness")
    pr = pr.replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", "a" * 40 + " # v4.0.0-beta.1")
    main = _beta1_caller().replace("\n  pull_request_target:\n    types: [closed]", "")
    assert "pull_request_target:" not in main
    app = IC._app(tmp_path, {".github/workflows/si.yml": main, ".github/workflows/si-pr.yml": pr})
    code, text = IC._run(app, home, "--apply")
    assert code == 0, text
    wf = IC._wf(app)
    assert "self-improve-pr.yml" not in wf and "self-improve.yml" not in wf
    assert "remove the pull_request_target" not in text


def test_si3_7_doctor_reports_a_missing_pr_caller_when_self_improvement_is_on():
    class C:
        def __init__(self, status):
            self.status = status

        def request(self, method, path, params=None, **k):
            from harnesslib.selfimprove import gh as G
            if self.status != 200:
                raise G.GitHubError(self.status, "x", path)
            return {"id": 1}
    assert H.pr_workflow_missing(C(404), REPO) is True
    g = fakeapi.FakeGitHub.empty(REPO)
    assert H.pr_workflow_missing(g, REPO) is False
    g.repo(REPO).setdefault("actions", {"runs": {}, "jobs": {}})["missing_workflows"] = ["self-improve-pr.yml"]
    assert H.pr_workflow_missing(g, REPO) is True
    assert H.pr_workflow_missing(C(200), REPO) is False and H.pr_workflow_missing(C(500), REPO) is False
    from harnesslib.selfimprove.model import Role
    st = {"switch": "on", "enabled": True, "switch_reason": "", "data_approved": True, "credentials": {},
          "claude_token": {}, "roles": {r.value: {"honoured": {}} for r in Role}, "pr_workflow_missing": True}
    assert [p for p in H.problems(st, _settings(), {}) if "self-improve-pr.yml is not in the repo" in p]
    off = dict(st, switch="off", enabled=False)
    assert not [p for p in H.problems(off, dataclasses.replace(_settings(), enabled=False), {})
                if "is not in the repo" in p]
