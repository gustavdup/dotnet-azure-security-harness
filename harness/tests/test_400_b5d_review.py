"""4.0.0-beta.5 PR D, review of #329: every hole the review found, as a test that the check now catches it
(M1, M3 to M5, M7 to M9; should-fixes S1, S3 to S5, S7). The twins stay in test_400_b5d_settings.py."""
from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from harnesslib import weaken as W
from harnesslib.integrity import basetests as BT
from harnesslib.integrity import settings as ST


def put(root: Path, files: dict) -> None:
    for rel, text in files.items():
        if text is not None:
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text)


def trees(tmp: Path, base: dict, head: dict):
    b, h = tmp / "base", tmp / "head"
    put(b, base)
    put(h, head)
    return b, h, sorted(r for r in set(base) | set(head) if base.get(r) != head.get(r))


def settings(tmp, base, head, cls="agent"):
    b, h, ch = trees(tmp, base, head)
    return {r["id"]: r["status"] for r in ST.evaluate(b, h, ch, cls, False)}


def basetests(tmp, base, head):
    b, h, ch = trees(tmp, base, head)
    return {r["id"]: r["status"] for r in BT.evaluate(b, h, ch, "agent")}


def found(tmp, rel, base, head) -> set:
    b, h, ch = trees(tmp, {rel: base}, {rel: head})
    return {w.rule for w in W.detect(b, h, ch)}


# ---------------------------------------------------------------- M1: baseline.toml judged as parsed values

BT_TEXT = """schema_version = 1
config_path_in_repo = ".harness/baseline.toml"

[harness_variables]
gate_branches = "main, feature/**"

[branch_ruleset]
required_approvals = 2
require_code_owner_review = true
require_signed_commits = true
required_status_checks = ["Final verdict", "Integrity verdict"]

[environments.prod]
required_reviewers = [
  "alice",
  "bob",
]
prevent_self_review = true
wait_timer = 30

[code_owners]
owners = ["alice", "bob"]
"""
REL = ".harness/baseline.toml"


@pytest.mark.parametrize("line", ["require_signed_commits = true\n", 'gate_branches = "main, feature/**"\n',
                                  "wait_timer = 30\n", "prevent_self_review = true\n", '  "bob",\n'])
@pytest.mark.parametrize("how", ["removed", "commented"])
def test_m1_a_removed_or_commented_line_is_a_hit(tmp_path, line, how):
    head = BT_TEXT.replace(line, "" if how == "removed" else "# " + line, 1)
    assert settings(tmp_path, {REL: BT_TEXT}, {REL: head}) == {f"INT-SETTINGS: {REL}": "FAIL"}
    assert "ruleset_floor_lowered" in found(tmp_path / "w", REL, BT_TEXT, head)


def test_m1_a_removed_table_and_a_changed_value_are_hits(tmp_path):
    head = BT_TEXT[:BT_TEXT.index("[environments.prod]")] + BT_TEXT[BT_TEXT.index("[code_owners]"):]
    assert settings(tmp_path / "a", {REL: BT_TEXT}, {REL: head}) == {f"INT-SETTINGS: {REL}": "FAIL"}
    head = BT_TEXT.replace("wait_timer = 30", "wait_timer = 31")
    assert "ruleset_floor_lowered" in found(tmp_path / "b", REL, BT_TEXT, head)


def test_m1_same_values_written_another_way_is_no_floor_finding(tmp_path):
    head = BT_TEXT.replace('[branch_ruleset]', '["branch_ruleset"]').replace("wait_timer = 30", "wait_timer = 30  # min")
    assert "ruleset_floor_lowered" not in found(tmp_path, REL, BT_TEXT, head)


def test_s5_only_required_approvals_is_read():
    base = BT_TEXT.replace("required_approvals = 2", "required_approving_review_count = 2")
    assert W._approvals(tomllib.loads(base)["branch_ruleset"]) is None


def test_m9_each_owner_table_on_its_own(tmp_path):
    base = BT_TEXT.replace('owners = ["alice", "bob"]', 'owners = [\n  "alice",\n  "bob",\n  "carol",\n]') \
        + '\n[codeowners]\nowners = ["@alice", "@bob"]\n'
    head = base.replace('  "bob",\n  "carol"', '  "carol"')
    assert settings(tmp_path, {REL: base}, {REL: head}) == {f"INT-SETTINGS: {REL}": "FAIL"}


# ---------------------------------------------------------------- M3 to M5: CODEOWNERS as GitHub reads it

CO = ".github/CODEOWNERS"
CO_BASE = "* @alice\n/infra/ @alice @sec\n"


@pytest.mark.parametrize("head", [
    CO_BASE + "/infra/** @alice\n",                    # M3: a later line overrides an earlier one
    "/infra/ @alice @sec\n* @alice\n",                 # M3b: reordered, * now wins for /infra/
    "* @alice\n/infra/ @alice sec\n",                  # M4: `sec` is no owner to GitHub
    "* @alice\n/infra/ @alice @sec not-an-owner\n",    # M4: GitHub skips a line with an invalid token
    CO_BASE + "#" + "x" * (3 * 1024 * 1024) + "\n",    # M5: at GitHub's size limit
])
def test_codeowners_review_holes_fail(tmp_path, head):
    assert settings(tmp_path, {CO: CO_BASE}, {CO: head}) == {f"INT-SETTINGS: {CO}": "FAIL"}


def test_codeowners_twins_pass(tmp_path):
    for i, head in enumerate(("* @alice\n/infra/ @alice @sec @bob\n",               # an owner added
                              CO_BASE + "/infra/x/ @alice @sec @bob\n",             # a new line naming every owner
                              "* @alice # all\n/infra/ @ALICE @sec\n",              # a comment, case
                              "* @alice\n/infra/ @alice @sec ops@example.com\n")):  # an e-mail owner
        assert settings(tmp_path / str(i), {CO: CO_BASE}, {CO: head}) == {f"INT-SETTINGS: {CO}": "PASS"}, head


# ---------------------------------------------------------------- M7, M8: the settings set

def test_m7_a_deleted_settings_file_is_a_hit(tmp_path):
    roll, guard = ".harness/rollout.yml", ".harness/guard.yml"
    text = "version: 1\ndefault: block\ngates:\n  PR-01-CA: { mode: block }\n"
    assert settings(tmp_path / "r", {roll: text}, {roll: None}) == {f"INT-SETTINGS: {roll}": "FAIL"}
    assert settings(tmp_path / "g", {guard: "key_file_extensions: ['.pem']\n"}, {guard: None}) == \
        {f"INT-SETTINGS: {guard}": "FAIL"}
    assert "rollout_loosened" in found(tmp_path / "w1", roll, text, None)
    assert "scope_narrowed" in found(tmp_path / "w2", guard, "key_file_extensions: ['.pem']\n", None)
    # an uncovered file deleted: a person gets a WARN, not a notice
    est = ".harness/estate.yml"
    assert settings(tmp_path / "e", {est: "a: 1\n"}, {est: None}, cls="person") == {f"INT-SETTINGS: {est}": "WARN"}


CALLER = ".github/workflows/pr-gate.yml"
CALLER_TEXT = """on: pull_request
jobs:
  harness:
    uses: o/h/.github/workflows/pr-gate.yml@0123456789012345678901234567890123456789
    with:
      settings-dir: config/harness
  integrity:
    uses: o/h/.github/workflows/addon-integrity.yml@0123456789012345678901234567890123456789
"""


def test_m8_the_folder_the_gate_call_reads_is_watched(tmp_path):
    rb = "version: 1\ndefault: block\n"
    base = {CALLER: CALLER_TEXT, "config/harness/rollout.yml": rb}
    head = {CALLER: CALLER_TEXT, "config/harness/rollout.yml": rb.replace("block", "warn")}
    assert settings(tmp_path, base, head) == {"INT-SETTINGS: config/harness/rollout.yml": "FAIL"}
    assert ST.caller_dirs(tmp_path / "base") == [".harness", "config/harness"]


# ---------------------------------------------------------------- S1: Gitleaks allowlist tables

GL = "harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml"
GL_BASE = """[[allowlists]]
targetRules = ["generic-api-key"]
condition = "AND"
paths = ['''^fixtures/''']
regexes = ['''key=test''']

[[allowlists]]
targetRules = ["generic-api-key"]
paths = ['''^vendor/''']
"""


@pytest.mark.parametrize("head", [
    GL_BASE.replace("paths = ['''^fixtures/''']\n", "").replace("paths = ['''^vendor/''']",
                                                                "paths = ['''^vendor/''', '''^fixtures/''']"),
    GL_BASE.replace('targetRules = ["generic-api-key"]\npaths', "paths"),
    GL_BASE.replace("^fixtures/", "@@").replace("^vendor/", "^fixtures/").replace("@@", "^vendor/"),
    GL_BASE.replace("paths = ['''^fixtures/''']\n", ""),                          # an AND part dropped
])
def test_s1_wider_allowlist_tables(tmp_path, head):
    assert "allowlist_added" in found(tmp_path, GL, GL_BASE, head)


def test_s1_narrower_tables_pass(tmp_path):
    head = GL_BASE.replace("paths = ['''^vendor/''']", "paths = []")
    assert found(tmp_path, GL, GL_BASE, head) == set()


# ---------------------------------------------------------------- S3, S4: tests hidden without a test file

T = "tests/test_a.py"
T_BASE = "def test_one():\n    assert 1\n\n\ndef test_two():\n    assert 2\n"


@pytest.mark.parametrize("extra", [
    {"tests/conftest.py": "def pytest_collection_modifyitems(config, items):\n    items.clear()\n"},
    {"conftest.py": "def pytest_ignore_collect(collection_path, config):\n    return True\n"},
    {"pytest.ini": '[pytest]\naddopts = -k "smoke"\n'},
    {"pytest.ini": "[pytest]\npython_files = check_*.py\n"},
    {"tox.ini": "[pytest]\ntestpaths = nothing\n"},
    {"setup.cfg": '[tool:pytest]\naddopts = -m "not slow"\n'},
    {"pyproject.toml": '[tool.pytest.ini_options]\naddopts = "-p no:python"\n'},
])
def test_s3_pytest_hooks_and_settings_are_hits(tmp_path, extra):
    assert basetests(tmp_path, {T: T_BASE}, {T: T_BASE, **extra}) == {"INT-BASETESTS": "FAIL"}


def test_s3_other_ini_sections_pass(tmp_path):
    extra = {"setup.cfg": "[flake8]\nmax-line-length = 120\n", "pyproject.toml": "[project]\nname = 'x'\n"}
    assert basetests(tmp_path, {T: T_BASE}, {T: T_BASE, **extra}) == {"INT-BASETESTS": "PASS"}


@pytest.mark.parametrize("head", [
    T_BASE + "\n\ndel test_two\n",
    T_BASE + "\n\ntest_two = None\n",
    "from pytest import skip\n" + T_BASE.replace("assert 2", 'skip("later")'),
    "import pytest as pt\n" + T_BASE.replace("assert 2", 'pt.skip("later")'),
    "import pytest\nS = pytest.mark\n" + T_BASE.replace("def test_two", "@getattr(S, 'sk' + 'ip')\ndef test_two"),
])
def test_s3_python_tests_unbound_or_skipped_by_alias(tmp_path, head):
    assert basetests(tmp_path, {T: T_BASE}, {T: head}) == {"INT-BASETESTS": "FAIL"}


def test_s3_test_class_with_init(tmp_path):
    base = "class TestA:\n    def test_one(self):\n        assert 1\n"
    head = "class TestA:\n    def __init__(self):\n        pass\n\n    def test_one(self):\n        assert 1\n"
    assert basetests(tmp_path, {T: base}, {T: head}) == {"INT-BASETESTS": "FAIL"}


def test_s4_a_test_project_dropped_from_the_solution(tmp_path):
    sln = 'Project("{FAE04EC0}") = "App", "src/App/App.csproj", "{1}"\nEndProject\n'
    tp = 'Project("{FAE04EC0}") = "App.Tests", "test/App.Tests/App.Tests.csproj", "{2}"\nEndProject\n'
    assert basetests(tmp_path / "a", {"App.sln": sln + tp}, {"App.sln": sln}) == {"INT-BASETESTS": "FAIL"}
    x = '<Solution>\n  <Project Path="src/App/App.csproj" />\n  <Project Path="test/App.Tests/App.Tests.csproj" />\n</Solution>\n'
    assert basetests(tmp_path / "b", {"App.slnx": x},
                     {"App.slnx": x.replace('  <Project Path="test/App.Tests/App.Tests.csproj" />\n', "")}) == {"INT-BASETESTS": "FAIL"}
    assert basetests(tmp_path / "c", {"App.sln": sln}, {"App.sln": sln + tp}) == {"INT-BASETESTS": "PASS"}


# ---------------------------------------------------------------- S7: the copies weaken keeps

def test_s7_the_copies_cover_what_the_rules_read():
    import ast
    import inspect

    from harnesslib import agentadded, app
    # the keys _rule_app reads through eff() (with their defaults): the iterables of the loops that call eff
    tree = ast.parse(inspect.getsource(W._rule_app))
    read = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.For) and any(isinstance(c, ast.Call) and getattr(c.func, "id", "") == "eff"
                                             for c in ast.walk(node)):
            read |= {c.value for c in ast.walk(node.iter) if isinstance(c, ast.Constant)}
    assert read and read <= set(W.APP_SCOPE_DEFAULTS), read - set(W.APP_SCOPE_DEFAULTS)
    assert W.APP_SCOPE_DEFAULTS == {k: app.DEFAULTS[k] for k in W.APP_SCOPE_DEFAULTS}
    text = ("checks:\n  - {check: HX-A, added: 2026-12-01}\nrules:\n  - {check: PR-02, rule: r1, added: 2026-12-01}\n"
            "scans:\n  - {workflow: x.yml, languages: [python], added: 2026-12-01}\n")
    assert W._registry_entries_json(text) == agentadded.registry_entries_json(text)
    with pytest.raises(Exception):
        W._registry_entries_json("checks: []\nchecks: []\n")
    with pytest.raises(Exception):
        agentadded.registry_entries_json("checks: []\nchecks: []\n")
