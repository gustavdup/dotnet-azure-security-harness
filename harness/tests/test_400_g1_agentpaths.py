"""4.0.0 group G1: agent-locked paths and what each category may change (plan 3.6, 4.2)."""
from __future__ import annotations

import pytest

from harnesslib import agentpaths as AP

LOCKED = [
    ".github/workflows/build.yml", ".github/workflows/sub/x.yaml", ".github/actions/setup/action.yml",
    "tools/local/action.yml", ".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS", ".github/hooks/guard.json",
    ".github/agents/coder.md", ".github/copilot-instructions.md", ".github/instructions/x.instructions.md",
    ".github/copilot/settings.json", "AGENTS.md", "src/AGENTS.md", "CLAUDE.md", "src/CLAUDE.md", ".claude/settings.json",
    "src/.claude/hooks/x.sh", ".gitattributes", ".gitmodules", ".harness/self-improve.yml",
    ".harness/self-improve-ignores.yml", "harness/config/self-improve.yml", ".harness/rollout.yml",
    "harness/config/rollout.yml", ".harness/suppressions.yml", ".harness/baselines/semgrep.baseline.json",
    "x/checkov.baseline.json", ".harness/baseline.toml", ".harness/accepted-access.yml",
    ".harness/advisory-decisions.yml", ".harness/alert-routes.yml", ".harness/flaky-tests.yml", ".harness/guard.yml",
    "harness/config/locked-rules.yml", ".gitleaksignore", "src/.semgrepignore", ".trivyignore",
    "harness/lib/harnesslib/botpr.py", "harness/lib/harnesslib/weaken.py", "harness/lib/harnesslib/agentpaths.py",
    "harness/lib/harnesslib/guards.py", "harness/lib/harnesslib/selfimprove/controller.py",
    "harness/selfimprove/hooks/harness-guard.py", "harness/selfimprove/prompts/code.md", "harness/templates/agents/x.md", "harness/templates/caller/pr-gate.yml",
    "harness/templates/githooks/pre-commit", "harness/github/repo-baseline/plan.py",
    "harness/lib/harnesslib/aggregate.py", "harness/lib/harnesslib/result.py", "harness/lib/harnesslib/prcomment.py",
    "harness/lib/harnesslib/gateproof.py", "harness/validate/plants/run.py", "harness/validate/release-suite.sh",
    "harness/tests/conftest.py", "harness/VERSION", "harness/Dockerfile", "harness/versions.yml",
    "harness/images/semgrep/Dockerfile", "harness/bin/setup-job.sh", "harness/config/versions.product.yml",
]
OPEN = ["src/App/Program.cs", "src/App/App.csproj", "tests/App.Tests/AppTests.cs", "README.md", ".github/dependabot.yml",
        ".harness/app.yml", ".harness/updates.yml", "harness/lib/harnesslib/policy.py", "harness/lib/harnesslib/newcheck.py",
        "docs/guide.md", ".github/pull_request_template.md", "package-lock.json"]


@pytest.mark.parametrize("path", LOCKED)
def test_locked(path):
    assert AP.is_locked(path), path
    assert AP.is_locked(path.upper()), "case never unlocks a path"
    assert AP.is_locked("./" + path)


@pytest.mark.parametrize("path", OPEN)
def test_not_locked(path):
    assert not AP.is_locked(path), AP.locked_by(path)


@pytest.mark.parametrize("path", ["/etc/passwd", "../x", "a/../b", "a\\b", "", "a//b", "C:/x", "a/./b"])
def test_a_path_that_is_not_plain_is_locked_and_allowed_nowhere(path):
    assert AP.is_locked(path)
    for cat in ("dependency-fix", "missing-test", "repo-config", "new-gate", "harness-fix", ""):
        assert not AP.allowed(cat, path, harness_repo=True, go_ahead=True, plan_paths=["**"])


@pytest.mark.parametrize("path,test", [
    ("tests/App.Tests/AppTests.cs", True), ("src/App.UnitTests/Thing.cs", True), ("src/App.Tests/Helpers.cs", True),
    ("src/Foo/FooTests.cs", True), ("harness/tests/test_x.py", True), ("pkg/x_test.go", True), ("web/a.test.ts", True),
    ("web/__tests__/a.js", True), ("web/a.spec.js", True), ("src/latest/Latest.cs", False), ("src/Contest.cs", False),
    ("src/App/Program.cs", False), ("testdata.json", False)])
def test_test_paths(path, test):
    assert AP.is_test_path(path) is test


def test_locked_is_never_allowed_whatever_the_category():
    for cat in ("dependency-fix", "missing-test", "repo-config", "new-gate", "harness-fix", ""):
        assert not AP.allowed(cat, ".github/workflows/codeql.yml", harness_repo=True, go_ahead=True, plan_paths=["**"])
        assert not AP.allowed(cat, ".harness/rollout.yml", harness_repo=True, go_ahead=True, plan_paths=["**"])


def test_dependency_fix():
    assert AP.allowed("dependency-fix", "src/App/App.csproj")
    assert AP.allowed("dependency-fix", "package-lock.json")
    assert AP.allowed("dependency-fix", "tests/App.Tests/AppTests.cs")
    for p in (".github/dependabot.yml", ".harness/app.yml", "harness/config/checks.yml"):
        assert not AP.allowed("dependency-fix", p)


def test_missing_test_and_the_strictest_set_are_test_files_only():
    for cat in ("missing-test", "", "no-such-category"):
        assert AP.allowed(cat, "tests/App.Tests/NewTests.cs")
        assert not AP.allowed(cat, "src/App/Program.cs")
        assert not AP.allowed(cat, "src/App/App.csproj")


def test_repo_config():
    for p in (".github/dependabot.yml", ".harness/updates.yml", ".harness/app.yml"):
        assert AP.allowed("repo-config", p)
    assert not AP.allowed("repo-config", "src/App/Program.cs")
    assert not AP.allowed("repo-config", ".harness/rollout.yml")


def test_new_gate_and_harness_fix_are_harness_repo_only():
    assert AP.allowed("new-gate", "harness/lib/harnesslib/newcheck.py", harness_repo=True)
    assert AP.allowed("new-gate", "fixture-app/x.cs", harness_repo=True)
    assert not AP.allowed("new-gate", "harness/lib/harnesslib/newcheck.py", harness_repo=False)
    assert not AP.allowed("new-gate", "src/App/Program.cs", harness_repo=True)
    assert not AP.allowed("harness-fix", "harness/lib/harnesslib/scanners.py", harness_repo=True)   # no plan paths
    assert AP.allowed("harness-fix", "harness/lib/harnesslib/scanners.py", harness_repo=True,
                      plan_paths=["harness/lib/harnesslib/scanners.py"])
    assert AP.allowed("harness-fix", "harness/bin/x.sh", harness_repo=True, plan_paths=["harness/bin/*"])
    assert not AP.allowed("harness-fix", "harness/lib/harnesslib/scanners.py", harness_repo=False,
                          plan_paths=["harness/lib/harnesslib/scanners.py"])
    assert not AP.allowed("harness-fix", "harness/lib/harnesslib/botpr.py", harness_repo=True, plan_paths=["**"])


def test_go_ahead_never_widens_a_path_set():
    for cat in ("dependency-fix", "missing-test", "repo-config", "new-gate", "harness-fix", ""):
        for p in OPEN + LOCKED:
            assert AP.allowed(cat, p, harness_repo=True, go_ahead=True) == AP.allowed(cat, p, harness_repo=True, go_ahead=False)
