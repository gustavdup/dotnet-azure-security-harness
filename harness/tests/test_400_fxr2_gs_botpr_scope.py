"""4.0.0 FXR2-GS, GATE-4: in the harness repo a dependency-fix task may change dependency files only,
and the weakening detector sees a scanner allowlist that grows, a check added to `skip_allowlist`, a
YAML key written twice and a Python function defined twice. Each weakening case has a passing twin."""
from __future__ import annotations

from pathlib import Path

import pytest

from harnesslib import agentpaths as AP
from harnesslib import weaken as W


def rules(tmp_path: Path, base: dict, head: dict) -> set:
    b, h = tmp_path / "base", tmp_path / "head"
    for root, files in ((b, base), (h, head)):
        for rel, text in files.items():
            if text is None:
                continue
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text)
    found = W.detect(b, h, sorted(set(base) | set(head)))
    for f in found:
        assert f.rule in W.RULES, f
    return {f.rule for f in found}


def case(tmp_path, rel, before, after, twin_after, rule):
    assert rule in rules(tmp_path / "w", {rel: before}, {rel: after})
    assert rules(tmp_path / "t", {rel: before}, {rel: twin_after}) == set()


# ---------------------------------------------------------------- dependency-fix scope in the harness repo

@pytest.mark.parametrize("path", [
    "harness/lib/harnesslib/scanners.py", "harness/lib/harnesslib/__main__.py", "harness/lib/harnesslib/report.py",
    "harness/bin/notify.sh", "harness/bin/archive-digest.sh", "harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml",
    "harness/github/pr-gate/PR-02-semgrep/rules/efcore-raw-sql.yml", "harness/azure/core/results.bicep",
    "harness/github/pr-gate/PR-01-JS-npm-audit/fixtures/package.json", "fixture-app/src/Program.cs",
])
def test_dependency_fix_in_the_harness_repo_cannot_touch_gate_code(path):
    assert not AP.allowed("dependency-fix", path, harness_repo=True)


@pytest.mark.parametrize("path", [
    "harness/requirements-dev.in", "harness/github/advisory-watch/requirements.txt",
    "fixture-app/src/App/App.csproj", "fixture-app/Directory.Packages.props", "fixture-app/web/package-lock.json",
])
def test_dependency_fix_in_the_harness_repo_may_change_dependency_files(path):
    assert AP.allowed("dependency-fix", path, harness_repo=True)


@pytest.mark.parametrize("path", ["harness/requirements.txt", "harness/requirements-dev.txt"])
def test_the_harness_own_requirements_are_agent_locked(path):
    # Round 13, I4: they decide what the Group 2 venvs install; a person changes them.
    assert not AP.allowed("dependency-fix", path, harness_repo=True)


def test_dependency_fix_in_a_product_repo_is_unchanged():
    # A product repo's code may need a change with a package bump; only the settings folders are closed.
    assert AP.allowed("dependency-fix", "src/App/Startup.cs")
    assert not AP.allowed("dependency-fix", ".harness/app.yml")


# ---------------------------------------------------------------- weakening rules

GITLEAKS = """title = "t"
[extend]
useDefault = true

[[rules]]
id = "r1"
regex = '''x'''
[[rules.allowlists]]
paths = ['''^a/''']
"""


def test_gitleaks_allowlist_grows(tmp_path):
    rel = "harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml"
    case(tmp_path, rel, GITLEAKS, GITLEAKS + "\n[allowlist]\npaths = ['''.*''']\n",
         GITLEAKS + "\n[[rules]]\nid = \"r2\"\nregex = '''y'''\n", "allowlist_added")
    case(tmp_path / "2", rel, GITLEAKS, GITLEAKS.replace("['''^a/''']", "['''^a/''', '''.*''']"),
         GITLEAKS.replace("regex = '''x'''", "regex = '''x'''\ndescription = \"d\""), "allowlist_added")


def test_gitleaks_rule_removed_or_defaults_off(tmp_path):
    rel = "gitleaks.toml"
    assert "scope_narrowed" in rules(tmp_path / "a", {rel: GITLEAKS}, {rel: GITLEAKS.replace("useDefault = true", "useDefault = false")})
    assert "scope_narrowed" in rules(tmp_path / "b", {rel: GITLEAKS}, {rel: GITLEAKS.split("[[rules]]")[0]})
    assert "scope_narrowed" in rules(tmp_path / "c", {rel: GITLEAKS}, {rel: GITLEAKS.replace(
        "useDefault = true", "useDefault = true\ndisabledRules = [\"generic-api-key\"]")})


def test_gitleaks_rule_changed_with_its_id_kept(tmp_path):
    # Review of #318 M4: a rule's regex, path or keywords changed under the same id can match less.
    rel = "harness/github/pr-gate/PR-04-gitleaks/default/gitleaks.toml"
    for after in (GITLEAKS.replace("regex = '''x'''", "regex = '''x{360}'''"),
                  GITLEAKS.replace("regex = '''x'''", "regex = '''x'''\npath = '''^none$'''"),
                  GITLEAKS.replace("regex = '''x'''", "regex = '''x'''\nkeywords = [\"zzz\"]")):
        assert "scope_narrowed" in rules(tmp_path / str(len(after)), {rel: GITLEAKS}, {rel: after})


def test_gitleaks_that_does_not_parse_is_unreadable(tmp_path):
    assert "unreadable" in rules(tmp_path, {"gitleaks.toml": GITLEAKS}, {"gitleaks.toml": GITLEAKS + "[[[\n"})


SEMGREP = """rules:
  - id: r1
    languages: [csharp]
    severity: ERROR
    message: m
    pattern: $X.Bad()
"""


def test_semgrep_rule_exclude_added_or_rule_removed(tmp_path):
    rel = "harness/github/pr-gate/PR-02-semgrep/rules/r.yml"
    case(tmp_path, rel, SEMGREP, SEMGREP + "    paths:\n      exclude: [src/]\n",
         SEMGREP.replace("message: m", "message: better"), "allowlist_added")
    assert "scope_narrowed" in rules(tmp_path / "gone", {rel: SEMGREP}, {rel: "rules: []\n"})


def test_skip_allowlist_grows(tmp_path):
    base = "version: 1\nworkflows: {}\nskip_allowlist: []\n"
    grown = "version: 1\nworkflows: {}\nskip_allowlist:\n  - { check: PR-06, reason: x, expires: 2027-01-01 }\n"
    case(tmp_path, "harness/config/checks.yml", base, grown, base.replace("version: 1", "version: 1  # note"), "allowlist_added")


def test_yaml_key_written_twice_is_unreadable(tmp_path):
    base = "version: 1\nworkflows: {}\nskip_allowlist: []\n"
    dup = base + "skip_allowlist:\n  - { check: PR-06, reason: x, expires: 2027-01-01 }\n"
    assert "unreadable" in rules(tmp_path, {"harness/config/checks.yml": base}, {"harness/config/checks.yml": dup})


PARSER = "def parse_gitleaks(text):\n    return [line for line in text.splitlines() if line]\n"


def test_python_function_defined_twice(tmp_path):
    rel = "harness/lib/harnesslib/scanners.py"
    case(tmp_path, rel, PARSER, PARSER + "\n\ndef parse_gitleaks(text):\n    return []\n",
         PARSER + "\n\ndef parse_semgrep(text):\n    return []\n", "name_redefined")
    assert "name_redefined" in rules(tmp_path / "assign", {rel: PARSER}, {rel: PARSER + "parse_gitleaks = lambda text: []\n"})
    # a name already defined twice on the base is not new
    assert rules(tmp_path / "same", {rel: PARSER * 2}, {rel: PARSER * 2 + "X = 1\n"}) == set()


def test_overload_stubs_are_not_a_redefinition(tmp_path):
    rel = "harness/lib/harnesslib/x.py"
    head = ("from typing import overload\n\n@overload\ndef f(x: int) -> int: ...\n@overload\ndef f(x: str) -> str: ...\n"
            "def f(x):\n    return x\n")
    assert rules(tmp_path, {rel: "X = 1\n"}, {rel: head}) == set()


def test_yaml_merge_keys_are_not_duplicates(tmp_path):
    rel = "harness/config/checks.yml"
    base = "version: 1\nworkflows: {}\nskip_allowlist: []\n"
    head = base + "anchors:\n  a: &x {k: 1}\n  b:\n    <<: *x\n    k: 2\n"
    assert rules(tmp_path, {rel: base}, {rel: head}) == set()
