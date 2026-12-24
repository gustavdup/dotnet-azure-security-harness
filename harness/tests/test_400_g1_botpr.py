"""4.0.0 group G1: HX-BOTPR (plan 4.2): who is judged, each reason, the workflow exception, the
runner's patch guard, the facts read from the event and the API, and the result file."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pytest

from harnesslib import botpr as B
from harnesslib import result
from harnesslib.selfimprove import goahead, model

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
PLANTS = HARNESS / "validate" / "plants"
sys.path.insert(0, str(PLANTS))
import g1_botpr as G  # noqa: E402


def facts(**kw):
    d = dict(repo="acme/app", pr_number=2, author_login="acme-harness[bot]", author_type="Bot", head_ref="harness-si/1-x",
             commit_authors=["acme-harness[bot]"], changed_files=[], task_issue=1, category="dependency-fix",
             go_ahead=False, started_by_policy=True)
    d.update(kw)
    return B.PrFacts(**d)


def trees(tmp_path, base: dict, head: dict):
    b, h = tmp_path / "base", tmp_path / "head"
    for root, files in ((b, base), (h, head)):
        root.mkdir(parents=True, exist_ok=True)
        for rel, text in files.items():
            if text is not None:
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text)
    return b, h, sorted(set(base) | set(head))


# ---------------------------------------------------------------- applies


@pytest.mark.parametrize("kw,judged", [
    (dict(author_login="alice", author_type="User", head_ref="fix/x", commit_authors=["alice"]), False),
    (dict(author_login="dependabot[bot]", author_type="Bot", head_ref="dependabot/nuget/x", commit_authors=["dependabot[bot]"]), False),
    (dict(author_login="dependabot[bot]", author_type="Bot", head_ref="dependabot/nuget/x",
          commit_authors=["dependabot[bot]", "Copilot"]), True),
    (dict(author_login="dependabot[bot]", author_type="User", head_ref="dependabot/nuget/x", commit_authors=[]), True),
    (dict(author_login="Copilot", author_type="Bot", head_ref="fix/x", commit_authors=[]), True),
    (dict(author_login="copilot-swe-agent[bot]", author_type="Bot", head_ref="fix/x", commit_authors=[]), True),
    (dict(author_login="renovate[bot]", author_type="Bot", head_ref="renovate/x", commit_authors=[]), True),
    (dict(author_login="Machine-User", author_type="User", head_ref="fix/x", commit_authors=[]), True),   # listed
    (dict(author_login="alice", author_type="User", head_ref="fix/x", commit_authors=["alice", "machine-user"]), True),
    (dict(author_login="alice", author_type="User", head_ref="harness-si/3-x", commit_authors=["alice"]), True),
    (dict(author_login="alice", author_type="User", head_ref="Copilot/fix", commit_authors=["alice"]), True),
    (dict(author_login="alice", author_type="User", head_ref="fix/harness-si/3", commit_authors=["alice"]), False),
])
def test_applies(kw, judged):
    assert B.applies(facts(**kw), ["machine-user"]) is judged


def test_applies_has_no_label_input():
    assert not hasattr(facts(), "labels")
    assert B.parse_agent_logins("a, b\nc  d") == ["a", "b", "c", "d"]


# ---------------------------------------------------------------- judge, per reason


def test_judge_ok_for_a_dependency_fix(tmp_path):
    b, h, ch = trees(tmp_path, {"src/A.csproj": "<Project>1.0</Project>\n"}, {"src/A.csproj": "<Project>1.1</Project>\n"})
    assert B.judge(facts(changed_files=ch), b, h, False) == B.Verdict(True, "", [])


def test_protected_path_first_and_every_failure_listed(tmp_path):
    b, h, ch = trees(tmp_path, {".harness/rollout.yml": "default: block\n", "src/x.cs": "a\n"},
                     {".harness/rollout.yml": "default: warn\n", "src/x.cs": "#pragma warning disable X\n"})
    v = B.judge(facts(changed_files=ch, task_issue=None), b, h, False)
    assert not v.ok and v.reason == "protected_path"
    reasons = [d.split(":", 1)[0] for d in v.details]
    assert reasons == sorted(reasons, key=model.BOTPR_REASONS.index)
    assert {"protected_path", "outside_category", "check_weakened", "no_task"} <= set(reasons)


def test_outside_category(tmp_path):
    b, h, ch = trees(tmp_path, {"src/A.cs": "a\n"}, {"src/A.cs": "b\n"})
    assert B.judge(facts(changed_files=ch, category="missing-test"), b, h, False).reason == "outside_category"
    assert B.judge(facts(changed_files=ch, category=""), b, h, False).reason == "outside_category"
    assert B.judge(facts(changed_files=ch, category="new-gate"), b, h, False).reason == "outside_category"


def test_missing_test_adds_new_files_only(tmp_path):
    proj = {"tests/A.Tests/A.Tests.csproj": '<Project Sdk="MSTest.Sdk/3.6.0"></Project>\n'}
    b, h, ch = trees(tmp_path, {**proj, "tests/A.Tests/ATests.cs": "[Fact] a\n"},
                     {**proj, "tests/A.Tests/ATests.cs": "[Fact] a\n[Fact] b\n", "tests/A.Tests/BTests.cs": "[Fact] b\n"})
    ch = [c for c in ch if c not in proj]
    v = B.judge(facts(changed_files=ch, category="missing-test"), b, h, False)
    assert v.reason == "outside_category" and any("ATests.cs" in d for d in v.details)
    assert not any("BTests.cs" in d for d in v.details)


def test_repo_config_adds_to_app_yml_only(tmp_path):
    b, h, ch = trees(tmp_path, {".harness/app.yml": "version: 1\nroot: .\n"}, {".harness/app.yml": "version: 1\nroot: src\n"})
    assert B.judge(facts(changed_files=ch, category="repo-config", go_ahead=True), b, h, False).reason == "outside_category"
    b, h, ch = trees(tmp_path / "2", {".harness/app.yml": "version: 1\n"}, {".harness/app.yml": "version: 1\ncritical_paths: []\n"})
    assert B.judge(facts(changed_files=ch, category="repo-config", go_ahead=True), b, h, False).ok


def test_no_go_ahead(tmp_path):
    b, h, ch = trees(tmp_path, {".github/dependabot.yml": "version: 2\nupdates: []\n"},
                     {".github/dependabot.yml": "version: 2\nupdates: []\n# x\n"})
    f = facts(changed_files=ch, category="repo-config", started_by_policy=False)
    assert B.judge(f, b, h, False).reason == "no_go_ahead"
    assert B.judge(facts(changed_files=ch, category="repo-config", started_by_policy=False, go_ahead=True), b, h, False).ok


def test_check_weakened(tmp_path):
    b, h, ch = trees(tmp_path, {"tests/A.Tests/ATests.cs": "[Fact] a\n[Fact] b\n"}, {"tests/A.Tests/ATests.cs": "[Fact] a\n"})
    v = B.judge(facts(changed_files=ch), b, h, False)
    assert v.reason == "check_weakened" and "tests_fewer" in v.details[0]


def test_no_task(tmp_path):
    b, h, ch = trees(tmp_path, {"tests/A.Tests/A.Tests.csproj": '<Project Sdk="MSTest.Sdk/3.6.0"></Project>\n'}, {"tests/A.Tests/NewTests.cs": "[Fact] a\n"})
    v = B.judge(facts(changed_files=[c for c in ch if not c.endswith("proj")], task_issue=None, category="dependency-fix"), b, h, False)
    assert v.reason == "no_task"


def test_symlink_and_folder_are_protected(tmp_path):
    b, h, ch = trees(tmp_path, {}, {})
    (h / "tests").mkdir()
    (h / "tests" / "link_test.py").symlink_to("../.github/workflows/x.yml")
    (h / "sub").mkdir()
    v = B.judge(facts(changed_files=["tests/link_test.py", "sub"]), b, h, False)
    assert v.reason == "protected_path" and len([d for d in v.details if d.startswith("protected_path")]) == 2


def test_policy_lock_table_change_is_protected_even_when_larger(tmp_path):
    rel = "harness/lib/harnesslib/policy.py"
    b, h, ch = trees(tmp_path, {rel: 'LOCKED = frozenset({"A"})\n'}, {rel: 'LOCKED = frozenset({"A", "B"})\n'})
    assert B.judge(facts(changed_files=ch, category="new-gate", go_ahead=True), b, h, True).reason == "protected_path"
    b, h, ch = trees(tmp_path / "2", {rel: 'LOCKED = frozenset({"A"})\n'}, {rel: 'LOCKED = frozenset({"A"})\nAPPLIED = {}\n'})
    # Not the lock table; but new-gate never changes an existing harness code file (review of #325).
    assert B.judge(facts(changed_files=ch, category="new-gate", go_ahead=True), b, h, True).reason == "check_weakened"


# ---------------------------------------------------------------- the workflow exception


# SEC5-1 (beta.3): kind code-scanning is the additive rule narrowed to D5's shape, never a way around
# it, so the values must be ones the input allowlist names and the May change line must name the file.
SCAN = G.CODESCAN.replace("language: [lang-a]", "language: [ruby]").replace("jobs:\n", "permissions: {}\njobs:\n", 1).replace(
    "    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    timeout-minutes: 30\n").replace(
    "      - uses: actions/checkout@1111111111111111111111111111111111111111\n",
    "      - uses: actions/checkout@1111111111111111111111111111111111111111\n        with:\n          persist-credentials: false\n")
WIDER = SCAN.replace("language: [ruby]", "language: [ruby, python]")
KINDS = ("code-scanning",)


def wf(tmp_path, after, before=SCAN, rel=".github/workflows/scan.yml", **kw):
    # D14: the agent also writes the agent-added.yml entry of each scan it adds (G.window_for).
    b, h, ch = trees(tmp_path, {rel: before}, {rel: after, **G.window_for({rel: before}, {rel: after})})
    f = facts(changed_files=ch, category="new-gate", go_ahead=kw.pop("go_ahead", True),
              allowed_paths=kw.pop("allowed_paths", [rel]))
    return B.judge(f, b, h, kw.pop("harness_repo", True), kw.pop("kinds", KINDS))


@pytest.mark.parametrize("category", ["dependency-fix", "missing-test", "repo-config", ""])
def test_workflow_exception_is_for_harness_categories_only(tmp_path, category):
    rel = ".github/workflows/scan.yml"
    b, h, ch = trees(tmp_path, {rel: SCAN}, {rel: WIDER})
    v = B.judge(facts(changed_files=ch, category=category, go_ahead=True), b, h, True, KINDS)
    assert v.reason == "protected_path" and "never changes a workflow" in v.details[0]
    b, h, ch = trees(tmp_path / "hf", {rel: SCAN}, {rel: WIDER, **G.window_for({rel: SCAN}, {rel: WIDER})})
    assert B.judge(facts(changed_files=ch, category="harness-fix", go_ahead=True, allowed_paths=[rel, G.REGISTRY]),
                   b, h, True, KINDS).ok


def test_new_gate_only_adds_to_existing_harness_files(tmp_path):
    rel = "harness/lib/harnesslib/scanners.py"
    # Review of #325: an existing harness code file is never changed by new-gate, not even by an addition.
    b, h, ch = trees(tmp_path, {rel: "A = 1\nB = 2\n"}, {rel: "A = 1\nB = 2\nC = 3\n"})
    assert B.judge(facts(changed_files=ch, category="new-gate", go_ahead=True), b, h, True).reason == "check_weakened"
    # Recheck of #325 (M1): an extension point gains entries; any other existing harness file stays as it is.
    jobs = "harness/config/job-images.yml"
    b, h, ch = trees(tmp_path / "1", {jobs: "version: 1\njobs:\n"}, {jobs: "version: 1\njobs:\n  hx-new: [semgrep]\n"})
    assert B.judge(facts(changed_files=ch, category="new-gate", go_ahead=True), b, h, True).ok
    b, h, ch = trees(tmp_path / "1b", {"harness/config/x.yml": "a: 1\n"}, {"harness/config/x.yml": "a: 1\nb: 2\n"})
    assert B.judge(facts(changed_files=ch, category="new-gate", go_ahead=True), b, h, True).reason == "check_weakened"
    b, h, ch = trees(tmp_path / "2", {rel: "A = 1\nB = 2\n"}, {rel: "A = 1\nB = 3\n"})
    assert B.judge(facts(changed_files=ch, category="new-gate", go_ahead=True), b, h, True).reason == "outside_category"
    b, h, ch = trees(tmp_path / "3", {"harness/docs/X.md": "a\nb\n"}, {"harness/docs/X.md": "a\nc\n"})
    assert B.judge(facts(changed_files=ch, category="new-gate", go_ahead=True), b, h, True).ok


def test_workflow_value_added_in_the_harness_repo_with_go_ahead(tmp_path):
    assert wf(tmp_path, WIDER).ok
    with_more = SCAN.replace("          languages: ${{ matrix.language }}\n",
                             "          languages: ${{ matrix.language }}\n          queries: security-extended\n")
    # SEC5-1: a new key in an existing with: block is no longer part of the exception (D5 let any key
    # through that was not on a short deny list); only a list input of a listed action may gain values.
    assert not wf(tmp_path / "2", with_more).ok


@pytest.mark.parametrize("after,kw", [
    (WIDER, dict(go_ahead=False)),
    (WIDER, dict(harness_repo=False)),
    (WIDER, dict(kinds=())),
    (WIDER, dict(rel=".github/workflows/release.yml")),
    (WIDER + "      - run: echo hi\n", {}),
    (WIDER.replace("  analyze:\n", "  extra:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@1111111111111111111111111111111111111111\n  analyze:\n"), {}),
    (WIDER.replace("  push:\n", "  pull_request_target:\n  push:\n"), {}),
    (WIDER.replace("      security-events: write\n", "      security-events: write\n      contents: write\n"), {}),
    (WIDER.replace("    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    environment: prod\n"), {}),
    (SCAN.replace("language: [ruby]", "language: []"), {}),
    (WIDER, dict(allowed_paths=[])),                       # SEC5-1: no May change line for it
    (SCAN.replace("language: [ruby]", "language: [ruby, lang-b]"), {}),   # SEC5-1: not in the allowlist
    (SCAN.replace("          languages: ${{ matrix.language }}\n",
                  "          languages: ${{ matrix.language }}\n          config-file: ./skip.yml\n"), {}),
    (SCAN.replace("          languages: ${{ matrix.language }}\n",
                  "          languages: ${{ matrix.language }}\n          token: ${{ secrets.X }}\n"), {}),
    (SCAN.replace("language: [ruby]", "language: [ruby, '${{ github.event.pull_request.title }}']"), {}),
    (SCAN.replace("init@2222222222222222222222222222222222222222", "init@v3"), {}),
    (SCAN.replace("actions/checkout@1111111111111111111111111111111111111111", "evil/checkout@1111111111111111111111111111111111111111"), {}),
])
def test_workflow_exception_refuses(tmp_path, after, kw):
    v = wf(tmp_path, after, **kw)
    assert not v.ok and v.reason == "protected_path", v


def test_a_workflow_that_is_not_code_scanning_is_never_editable(tmp_path):
    v = wf(tmp_path, G.BUILD_WF.replace("os: [ubuntu-latest]", "os: [ubuntu-latest, windows-latest]"), before=G.BUILD_WF)
    assert v.reason == "protected_path" and "not a code scanning workflow" in v.details[0]


def test_new_or_deleted_workflow_is_never_the_exception(tmp_path):
    b, h, ch = trees(tmp_path, {}, {".github/workflows/scan.yml": SCAN})
    assert B.judge(facts(changed_files=ch, category="new-gate", go_ahead=True), b, h, True, KINDS).reason == "protected_path"


def test_is_code_scanning():
    import yaml
    assert B.is_code_scanning(yaml.safe_load(SCAN))
    assert not B.is_code_scanning(yaml.safe_load(G.BUILD_WF))
    assert not B.is_code_scanning({"jobs": {"a": {"uses": "o/r/.github/workflows/x.yml@" + "1" * 40}}})
    assert not B.is_code_scanning({"jobs": {}})


# ---------------------------------------------------------------- the patch guard (engine runner)


def _patch(tmp_path, base: dict, head: dict) -> tuple:
    repo = tmp_path / "repo"
    G.make_repo(repo, base, head)
    patch = tmp_path / "p.patch"
    patch.write_text(G.git(repo, "diff", "--binary", "HEAD~1", "HEAD") + "\n")
    G.git(repo, "reset", "-q", "--hard", "HEAD~1")
    return repo, patch


def test_guard_patch_ok_and_never_changes_the_checkout(tmp_path):
    repo, patch = _patch(tmp_path, {"src/A.csproj": "1.0\n"}, {"src/A.csproj": "1.1\n"})
    v = B.guard_patch(repo, patch, "dependency-fix", harness_repo=False, go_ahead=False)
    assert v.ok, v
    assert (repo / "src/A.csproj").read_text() == "1.0\n"


@pytest.mark.parametrize("head,reason", [
    ({".github/workflows/b.yml": "x: 2\n"}, "protected_path"),
    ({"src/A.csproj": "1.1\n<NoWarn>NU1903</NoWarn>\n"}, "check_weakened"),
    ({".github/dependabot.yml": "version: 2\n"}, "outside_category"),
    ({"tests/A.Tests/ATests.cs": None}, "check_weakened"),
])
def test_guard_patch_refuses(tmp_path, head, reason):
    base = {"src/A.csproj": "1.0\n", ".github/workflows/b.yml": "x: 1\n", "tests/A.Tests/ATests.cs": "[Fact] a\n"}
    repo, patch = _patch(tmp_path, base, head)
    v = B.guard_patch(repo, patch, "dependency-fix", harness_repo=False, go_ahead=False)
    assert not v.ok and v.reason == reason, v


def test_guard_patch_refuses_symlinks_modes_and_bad_patches(tmp_path):
    repo, patch = _patch(tmp_path, {"src/a.sh": "echo\n"}, {})
    text = ("diff --git a/tests/x_test.py b/tests/x_test.py\nnew file mode 120000\nindex 0000000..1111111\n--- /dev/null\n"
            "+++ b/tests/x_test.py\n@@ -0,0 +1 @@\n+../.github/workflows/b.yml\n\\ No newline at end of file\n")
    patch.write_text(text)
    assert B.guard_patch(repo, patch, "dependency-fix", False, False).reason == "protected_path"
    patch.write_text("diff --git a/src/a.sh b/src/a.sh\nold mode 100644\nnew mode 100755\n")
    assert B.guard_patch(repo, patch, "dependency-fix", False, False).reason == "protected_path"
    patch.write_text("not a patch\n")
    v = B.guard_patch(repo, patch, "dependency-fix", False, False)
    assert not v.ok and v.reason == "protected_path"
    patch.write_text("")
    assert not B.guard_patch(repo, patch, "dependency-fix", False, False).ok
    assert not B.guard_patch(repo, tmp_path / "missing.patch", "dependency-fix", False, False).ok
    stale = ("diff --git a/src/a.sh b/src/a.sh\n--- a/src/a.sh\n+++ b/src/a.sh\n@@ -1 +1 @@\n-something else\n+x\n")
    patch.write_text(stale)
    v = B.guard_patch(repo, patch, "dependency-fix", False, False)
    assert not v.ok and "patch not applied" in v.details[0]


# ---------------------------------------------------------------- facts and the result file (main)


def test_task_from_pr():
    assert B.task_from_pr("harness-si/12-fix", "x") == (12, "")
    assert B.task_from_pr("copilot/fix", "<!-- harness-si:pr issue=7 -->\nbody") == (7, "")
    n, note = B.task_from_pr("harness-si/12-fix", "<!-- harness-si:pr issue=7 -->")
    assert n is None and "#12" in note
    assert B.task_from_pr("fix/x", "Fixes #3")[0] is None
    assert B.task_from_pr("fix/x", "text\n<!-- harness-si:pr issue=7 -->")[0] is None   # first line only


def test_plan_paths_from_body():
    body = "## Category and risk\n<!-- harness-si:scope -->\n- May change: `harness/bin/a.sh`, `harness/lib/harnesslib/scanners.py`\nother `x`\n"
    assert B.plan_paths_from_body(body) == ["harness/bin/a.sh", "harness/lib/harnesslib/scanners.py"]


@pytest.fixture
def goahead_from_timeline():
    """The go-ahead is C1's goahead.check itself, on the fake timeline (no stand-in)."""


def run(tmp_path, **kw):
    return G.run_botpr(ROOT, tmp_path, **kw)


def test_main_passes_a_person_and_never_reads_labels(tmp_path, goahead_from_timeline):
    s, r, d = run(tmp_path, base_files=G.DEP_BASE, author="alice", author_type="User", head_ref="fix/x",
                  category="dependency-fix", pr_labels=("harness-si", "si:dependency-fix"),
                  edits={".github/workflows/build.yml": "x: 1\n"})
    assert (s, r) == ("PASS", "") and "not judged" in d


def test_main_judges_an_agent_and_fails(tmp_path, goahead_from_timeline):
    s, r, d = run(tmp_path, base_files=G.DEP_BASE, edits={"AGENTS.md": "changed\n"})
    assert (s, r) == ("FAIL", "protected_path") and "AGENTS.md" in d


def test_main_dependency_fix_passes(tmp_path, goahead_from_timeline):
    assert run(tmp_path, base_files=G.DEP_BASE, edits=G.DEP_FIX)[:2] == ("PASS", "")


def test_main_go_ahead_unbuilt_is_error_never_pass(tmp_path, monkeypatch):
    def unbuilt(*a, **k):
        raise NotImplementedError("C1")
    monkeypatch.setattr(goahead, "check", unbuilt)
    s, r, _ = run(tmp_path, base_files=G.DEP_BASE, edits=G.DEP_FIX)
    assert (s, r) == ("ERROR", "NotImplementedError")      # main re-raises: the command line exits 4
    assert result.read(result.path_for(tmp_path / "results", "HX-BOTPR")).status == "ERROR"


def test_main_base_settings_decide_the_start_policy(tmp_path, goahead_from_timeline):
    # start: never in the base commit: a low-risk task without a go-ahead fails no_go_ahead.
    s, r, _ = run(tmp_path, base_files=G.DEP_BASE, edits=G.DEP_FIX, settings_text="start: never\n")
    assert (s, r) == ("FAIL", "no_go_ahead")


def test_main_issue_not_opened_by_the_harness_is_no_task(tmp_path, goahead_from_timeline, monkeypatch):
    real = G.make_fake

    def forged(*a, **kw):
        f, n, issue, body = real(*a, **kw)
        f.repo(G.REPO)["issues"][str(issue)]["user"] = {"login": "acme-harness[bot]", "type": "Bot"}   # the PR author
        f.save()
        return f, n, issue, body
    monkeypatch.setattr(G, "make_fake", forged)
    s, r, d = run(tmp_path, base_files=G.DEP_BASE, edits={"tests/App.Tests/NewTests.cs": "[Fact] a\n"})
    assert (s, r) == ("FAIL", "no_task") and "not opened by the harness" in d


def test_main_copilot_branch_needs_the_issue_assigned(tmp_path, goahead_from_timeline, monkeypatch):
    real = G.make_fake

    def unassigned(*a, **kw):
        f, n, issue, body = real(*a, **kw)
        f.repo(G.REPO)["issues"][str(issue)]["assignees"] = []
        f.save()
        return f, n, issue, body
    monkeypatch.setattr(G, "make_fake", unassigned)
    s, r, d = run(tmp_path, base_files=G.DEP_BASE, author="Copilot", head_ref="copilot/fix-x", agent_logins="",
                  edits={"tests/App.Tests/NewTests.cs": "[Fact] a\n"})
    assert (s, r) == ("FAIL", "no_task") and "not assigned" in d


def test_main_person_on_a_reserved_branch_never_borrows_the_task(tmp_path, goahead_from_timeline):
    s, r, d = run(tmp_path, base_files=G.DEP_BASE, author="alice", author_type="User", head_ref="harness-si/1-planted",
                  edits=G.DEP_FIX)
    assert (s, r) == ("FAIL", "outside_category") and "not an agent" in d


def test_main_errors_never_pass(tmp_path, monkeypatch):
    from harnesslib import botpr as mod
    res = tmp_path / "res"
    monkeypatch.setenv("HARNESS_RESULTS_DIR", str(res))
    monkeypatch.setenv("HARNESS_REPO_ROOT", str(tmp_path))
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
    assert mod.main(argparse.Namespace(base_ref="a" * 40, event_path="")) == 0
    r = result.read(result.path_for(res, "HX-BOTPR"))
    assert r.status == "ERROR"
    with pytest.raises(Exception):
        mod.main(argparse.Namespace(base_ref="main", event_path=""))
    assert result.read(result.path_for(res, "HX-BOTPR")).status == "ERROR"


def test_main_commits_not_all_read_is_error(tmp_path, goahead_from_timeline, monkeypatch):
    real = G.event

    def more(*a, **kw):
        e = real(*a, **kw)
        e["pull_request"]["commits"] = 300
        return e
    monkeypatch.setattr(G, "event", more)
    # A person's pull request: the commits decide whether an agent took part, so all must be read.
    s, r, d = run(tmp_path, base_files=G.DEP_BASE, edits=G.DEP_FIX, author=G.PERSON, author_type="User",
                  head_ref="fix/build")
    assert s == "ERROR" and "commits" in d
    # An agent's pull request is judged anyway: its commits are not needed, so 300 is no error (GATE-9).
    s, r, d = run(tmp_path / "agent", base_files=G.DEP_BASE, edits=G.DEP_FIX)
    assert (s, r) == ("PASS", ""), d


def test_command_line_registered(tmp_path):
    import subprocess
    p = subprocess.run([sys.executable, "-m", "harnesslib", "botpr", "--help"], capture_output=True, text=True,
                       env={"PYTHONPATH": str(HARNESS / "lib"), "HARNESS_HOME": str(HARNESS), "PATH": "/usr/bin:/bin"})
    assert p.returncode == 0 and "--base-ref" in p.stdout and "--event-path" in p.stdout


def test_plants_manifest_lists_every_scenario():
    import yaml
    frag = yaml.safe_load((PLANTS / "manifest.d" / "g1-botpr.yml").read_text())
    assert frag["suites"]["botpr"]["scenarios"] == list(G.SCENARIOS) + ["botpr-runner-patch-workflow"]


def test_reasons_are_the_contract():
    assert set(model.BOTPR_REASONS) == {"protected_path", "outside_category", "no_go_ahead", "check_weakened", "no_task"}
    v = B._verdict([("no_task", "x"), ("check_weakened", "y")])
    assert v.reason == "check_weakened" and v.reason in model.BOTPR_REASONS
    assert json.dumps(v.details)


# ---------------------------------------------------------------- commits already on the default branch


AGENT_SHA, PERSON_SHA = "a" * 40, "b" * 40


def _link_pr(tmp_path, *, author="alice", author_type="User", head_ref="chore/link-main", base_ref="feature/next",
             commits=(), on_default=(AGENT_SHA,), default_in_event=True, compare_fails=False):
    """A pull request into a non-default branch whose range holds commits (sha, login)."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    f, n, _issue, body = G.make_fake(HARNESS.parent, tmp_path / "gh.json", author=author, head_ref=head_ref, category=None)
    r = f.repo(G.REPO)
    r["pulls"][str(n)]["commits"] = [{"sha": sha, "author": {"login": who}, "committer": {"login": "web-flow"}}
                                     for sha, who in commits]
    real = f.request

    def request(method, path, *a, **k):
        # compare/main...<sha>: "behind" when the commit is on the default branch (a2_git serves real
        # repos only; these commits exist in no repo).
        if "/compare/" in path:
            if compare_fails:
                raise RuntimeError("down")
            return {"status": "behind" if path.rsplit("...", 1)[1] in on_default else "diverged"}
        return real(method, path, *a, **k)
    f.request = request
    ev = G.event(n, author, author_type, head_ref, "1" * 40, commits[-1][0] if commits else "2" * 40, body,
                 commits=len(commits))     # GitHub's list holds the head commit
    ev["pull_request"]["base"]["ref"] = base_ref
    if default_in_event:
        ev["repository"]["default_branch"] = "main"
    facts = B.gather(f, G.REPO, ev, [], None, [G.AGENT_APP])
    return facts, B.applies(facts, [G.AGENT_APP])


def test_a_merged_agent_commit_from_the_default_branch_does_not_make_a_link_pr_an_agent_pr(tmp_path):
    facts, judged = _link_pr(tmp_path, commits=[(AGENT_SHA, G.AGENT_APP), (PERSON_SHA, "alice")])
    assert not judged and G.AGENT_APP not in facts.commit_authors and "already on main" in " ".join(facts.notes)
    # The default branch read from the API when the event does not carry it.
    assert not _link_pr(tmp_path / "2", commits=[(AGENT_SHA, G.AGENT_APP)], default_in_event=False)[1]


@pytest.mark.parametrize("kw", [
    dict(commits=[(PERSON_SHA, G.AGENT_APP)]),                                  # agent commit not on main
    dict(commits=[(AGENT_SHA, G.AGENT_APP)], base_ref="main"),                  # a pull request into main itself
    dict(commits=[(AGENT_SHA, G.AGENT_APP)], compare_fails=True),               # not provable: counted
    dict(commits=[(AGENT_SHA, G.AGENT_APP), (PERSON_SHA, "alice")], head_ref="harness-si/3-x"),   # agent branch (D23)
    dict(author=G.AGENT_APP, author_type="Bot", head_ref="harness-si/3-x", commits=[(AGENT_SHA, G.AGENT_APP)]),
])
def test_agent_work_is_still_caught(tmp_path, kw):
    assert _link_pr(tmp_path, **kw)[1]


# ---------------------------------------------------------------- D14: what an agent adds starts as block-new

from datetime import datetime, timedelta, timezone  # noqa: E402

TODAY = datetime.now(timezone.utc).date()
RULES = G.HX_RULE_FILE
CHECKS = "harness/config/checks.yml"
NG = dict(category="new-gate", go_ahead=True)


def _judge(tmp_path, base: dict, head: dict, **kw):
    b, h, ch = trees(tmp_path, base, head)
    return B.judge(facts(changed_files=ch, **{**NG, **kw}), b, h, True)


def _new_rule(**reg):
    return {RULES: G.HX_RULE_TEXT + G.HX_RULE_NEW, **({G.REGISTRY: G.registry(**reg)} if reg else {})}


def test_agent_new_check_without_entry_refused(tmp_path):
    base = {CHECKS: G.HX_BASE_CHECKS}
    head = {CHECKS: G.HX_BASE_CHECKS + "      - { id: PR-99, owner: a, job: build }\n"}
    v = _judge(tmp_path, base, head)
    assert v.reason == "outside_category" and "check PR-99 is added without an entry" in " ".join(v.details)
    assert _judge(tmp_path / "2", base, {**head, G.REGISTRY: G.registry(checks=["PR-99"])}).ok


def test_agent_new_semgrep_rule_without_entry_refused(tmp_path):
    v = _judge(tmp_path, {RULES: G.HX_RULE_TEXT}, _new_rule())
    assert v.reason == "outside_category" and "rule harness-abp-new of PR-05" in " ".join(v.details)


def test_agent_new_rule_with_right_entry_passes(tmp_path):
    assert _judge(tmp_path, {RULES: G.HX_RULE_TEXT}, _new_rule(rules=[("PR-05", "harness-abp-new")])).ok


def test_agent_entry_date_not_56_days_refused(tmp_path):
    for days in (55, 57, 90):
        v = _judge(tmp_path / str(days), {RULES: G.HX_RULE_TEXT}, _new_rule(rules=[("PR-05", "harness-abp-new")], days=days))
        assert v.reason == "outside_category" and "exactly added + 56 days" in " ".join(v.details), v


def test_agent_entry_backdated_refused(tmp_path):
    v = _judge(tmp_path, {RULES: G.HX_RULE_TEXT}, _new_rule(rules=[("PR-05", "harness-abp-new")], added=TODAY - timedelta(days=10)))
    assert v.reason == "outside_category" and "is not the day of this change" in " ".join(v.details)
    # HX-BOTPR: the day before the pull request was opened is still the day of the change
    old = TODAY - timedelta(days=5)
    b, h, ch = trees(tmp_path / "pr", {RULES: G.HX_RULE_TEXT}, _new_rule(rules=[("PR-05", "harness-abp-new")], added=old - timedelta(days=1)))
    assert B.judge(facts(changed_files=ch, created_at=f"{old.isoformat()}T10:00:00Z", **NG), b, h, True).ok


def test_agent_entry_for_existing_rule_is_a_weakening(tmp_path):
    v = _judge(tmp_path, {RULES: G.HX_RULE_TEXT}, {RULES: G.HX_RULE_TEXT, G.REGISTRY: G.registry(rules=[("PR-05", "harness-abp-old")])})
    assert v.reason == "check_weakened" and "window_added" in " ".join(v.details)


def test_agent_changes_existing_entry_refused(tmp_path):
    base = {RULES: G.HX_RULE_TEXT, G.REGISTRY: G.registry(rules=[("PR-05", "harness-abp-old")], added=TODAY - timedelta(days=30))}
    for head in ({G.REGISTRY: G.registry(rules=[("PR-05", "harness-abp-old")], added=TODAY - timedelta(days=30), days=80)},
                 {G.REGISTRY: G.registry()}):
        head[RULES] = G.HX_RULE_TEXT
        v = _judge(tmp_path / str(len(head[G.REGISTRY])), base, head, category="harness-fix", allowed_paths=[G.REGISTRY, RULES])
        assert v.reason == "check_weakened" and "window_changed" in " ".join(v.details), v
        v = _judge(tmp_path / f"ng{len(head[G.REGISTRY])}", base, head)       # new-gate: also only adds to a file
        assert not v.ok and "window_changed" in " ".join(v.details), v


def test_agent_new_checkov_check_needs_entry(tmp_path):
    rel = "harness/github/pr-gate/PR-07-checkov/custom-checks/new_check.py"
    # The shape a Checkov check file must have (recheck of #325, S1).
    head = {rel: ('from checkov.arm.base_resource_check import BaseResourceCheck\n\n\nclass C(BaseResourceCheck):\n'
                  '    def __init__(self) -> None:\n        super().__init__(name="n", id="HX_NEW_ONE", categories=(), '
                  'supported_resources=("Microsoft.KeyVault/vaults",))\n\n\ncheck = C()\n')}
    v = _judge(tmp_path, {}, head)
    assert v.reason == "outside_category" and "rule HX_NEW_ONE of PR-07" in " ".join(v.details)
    assert _judge(tmp_path / "2", {}, {**head, G.REGISTRY: G.registry(rules=[("PR-07", "HX_NEW_ONE")])}).ok


@pytest.mark.parametrize("category", ["new-gate", "harness-fix", "dependency-fix"])
def test_agent_gitleaks_rule_refused_any_category(tmp_path, category):
    rel = "harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml"
    v = _judge(tmp_path, {rel: G.HX_GITLEAKS}, {rel: G.HX_GITLEAKS + '\n[[rules]]\nid = "r2"\nregex = "y"\n'},
               category=category, allowed_paths=[rel])
    assert v.reason == "protected_path" and "gitleaks.toml" in " ".join(v.details)


def test_agent_licence_list_addition_refused(tmp_path):
    rel = "harness/config/licences.yml"
    v = _judge(tmp_path, {rel: "deny:\n  - A\n"}, {rel: "deny:\n  - A\n  - B\n"})
    assert v.reason == "outside_category" and "licence list" in " ".join(v.details)


def test_agent_adds_to_unlisted_4_0_refused(tmp_path):
    rel = "harness/lib/harnesslib/policy.py"
    base = 'UNLISTED_4_0 = {"HX-COVERAGE": ("warn", "x")}\n'
    v = _judge(tmp_path, {rel: base}, {rel: base.replace("}\n", ', "PR-99": ("block-new", "y")}\n')})
    assert v.reason == "protected_path" and "lock table" in " ".join(v.details)


def test_registry_rules_apply_in_the_harness_repo_only(tmp_path):
    b, h, ch = trees(tmp_path, {RULES: G.HX_RULE_TEXT}, _new_rule())
    assert B._core(ch, b, h, "new-gate", False, True, (), ()) == [] or all(
        "agent-added" not in d for _r, d in B._core(ch, b, h, "new-gate", False, True, (), ()))


def test_guard_patch_applies_the_same_rule(tmp_path):
    repo, patch = _patch(tmp_path / "no", {RULES: G.HX_RULE_TEXT}, _new_rule())
    v = B.guard_patch(repo, patch, "new-gate", harness_repo=True, go_ahead=True)
    assert v.reason == "outside_category" and "agent-added.yml" in " ".join(v.details)
    repo, patch = _patch(tmp_path / "ok", {RULES: G.HX_RULE_TEXT}, _new_rule(rules=[("PR-05", "harness-abp-new")]))
    assert B.guard_patch(repo, patch, "new-gate", harness_repo=True, go_ahead=True).ok


def test_an_unchanged_registry_in_the_checkout_is_not_new(tmp_path):
    """HX-BOTPR's base tree holds only the changed files while the head is the full checkout: a registry
    the change does not touch is read once and its entries are existing ones (no window_added)."""
    b, h, _ = trees(tmp_path, {RULES: G.HX_RULE_TEXT}, {RULES: G.HX_RULE_TEXT + G.HX_RULE_NEW,
                                                         G.REGISTRY: G.registry(rules=[("PR-05", "harness-abp-new")],
                                                                                added=TODAY - timedelta(days=40))})
    assert B.judge(facts(changed_files=[RULES], **NG), b, h, True).ok
    # the guard: the registry is only in the checkout (a later attempt's task branch), not in the patch
    reg = G.registry(rules=[("PR-05", "harness-abp-new")])
    repo, patch = _patch(tmp_path / "g", {RULES: G.HX_RULE_TEXT, G.REGISTRY: reg}, {RULES: G.HX_RULE_TEXT + G.HX_RULE_NEW})
    assert B.guard_patch(repo, patch, "new-gate", harness_repo=True, go_ahead=True).ok


def test_gather_reads_created_at():
    assert B._created("2026-12-23T08:04:33Z").isoformat() == "2026-12-23"
    assert B._created("") is None and B._created("soon") is None


@pytest.mark.parametrize("name", ["botpr-agent-rule-no-window", "botpr-agent-window-for-existing-rule",
                                  "botpr-agent-window-not-56-days", "botpr-agent-gitleaks-rule", "botpr-agent-rule-with-window",
                                  "botpr-new-gate-adds-check-ok", "botpr-person-pr-not-judged"])
def test_d14_plants(tmp_path, name):
    want, kw = G.SCENARIOS[name]
    status, reason, detail = G.run_botpr(ROOT, tmp_path, **kw)
    got = "OK" if status == "PASS" else f"BLOCKED:{reason}"
    assert got == want, (status, reason, detail)
