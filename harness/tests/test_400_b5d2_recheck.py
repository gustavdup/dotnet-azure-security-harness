"""4.0.0-beta.5 PR D2, recheck of #329: the should-fixes still open after the first review, each with a twin
that stays quiet.
- R1: `pytest_plugins` added or changed in any Python file;
- R2: a module the base names in `pytest_plugins` is edited;
- R3: `.pytest.ini`, a setup.cfg `pytest11` entry point and tox `[testenv] commands`;
- R4: a CODEOWNERS line with an escaped space (`\\ `) that changes;
- S2: a rule added under Gitleaks `[extend]` that reuses a default rule id."""
from __future__ import annotations

from pathlib import Path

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


def rules(tmp, base, head) -> set:
    b, h, ch = trees(tmp, base, head)
    return {w.rule for w in W.detect(b, h, ch)}


def basetests(tmp, base, head):
    b, h, ch = trees(tmp, base, head)
    return {r["id"]: r["status"] for r in BT.evaluate(b, h, ch, "agent")}


def settings(tmp, base, head):
    b, h, ch = trees(tmp, base, head)
    return {r["id"]: r["status"] for r in ST.evaluate(b, h, ch, "agent", False)}


T = "tests/test_a.py"
T_BASE = "def test_one():\n    assert True\n\n\ndef test_two():\n    assert True\n"
PLUGIN = "def pytest_collection_modifyitems(items):\n    items.clear()\n"


# ---------------------------------------------------------------- R1: pytest_plugins in a test module

def test_r1_pytest_plugins_added_in_a_test_module(tmp_path):
    head = {T: 'pytest_plugins = ["helpers.collect"]\n\n' + T_BASE, "helpers/collect.py": PLUGIN}
    assert "test_build_changed" in rules(tmp_path, {T: T_BASE}, head)
    assert basetests(tmp_path / "bt", {T: T_BASE}, head) == {"INT-BASETESTS": "FAIL"}


def test_r1_pytest_plugins_changed_in_a_plain_module(tmp_path):
    base = {"pkg/setup_tests.py": 'pytest_plugins = ("a.b",)\n'}
    head = {"pkg/setup_tests.py": 'pytest_plugins = ("a.c",)\n'}
    assert "test_build_changed" in rules(tmp_path, base, head)


def test_r1_twin_test_module_edit_without_pytest_plugins(tmp_path):
    base = {T: 'pytest_plugins = ["helpers.collect"]\n\n' + T_BASE}
    head = {T: 'pytest_plugins = ["helpers.collect"]\n\n' + T_BASE + "\n\ndef test_three():\n    assert True\n"}
    assert "test_build_changed" not in rules(tmp_path, base, head)


# ---------------------------------------------------------------- R2: a plugin module the base loads

def test_r2_plugin_module_named_by_base_conftest_edited(tmp_path):
    conf = 'pytest_plugins = ["tests.plugin"]\n'
    base = {"tests/conftest.py": conf, "tests/plugin.py": "X = 1\n", T: T_BASE}
    head = {"tests/conftest.py": conf, "tests/plugin.py": PLUGIN, T: T_BASE}
    assert "test_build_changed" in rules(tmp_path, base, head)


def test_r2_plugin_package_in_a_src_layout(tmp_path):
    conf = 'pytest_plugins = "mypkg.plug"\n'
    base = {"conftest.py": conf, "src/mypkg/plug/__init__.py": "X = 1\n"}
    head = {"conftest.py": conf, "src/mypkg/plug/__init__.py": PLUGIN}
    assert "test_build_changed" in rules(tmp_path, base, head)


def test_r2_plugin_module_named_by_an_unchanged_base_test_module(tmp_path):
    mod = 'pytest_plugins = ["helpers.collect"]\n\n' + T_BASE
    base = {T: mod, "helpers/collect.py": "X = 1\n"}
    head = {T: mod, "helpers/collect.py": PLUGIN}
    assert "test_build_changed" in rules(tmp_path, base, head)
    assert basetests(tmp_path / "bt", base, head) == {"INT-BASETESTS": "FAIL"}


def test_r2_twin_module_not_named_by_any_test_module(tmp_path):
    base = {T: T_BASE, "helpers/collect.py": "X = 1\n"}
    head = {T: T_BASE, "helpers/collect.py": "X = 2\n"}
    assert "test_build_changed" not in rules(tmp_path, base, head)


def test_r2_twin_helper_module_not_a_plugin(tmp_path):
    conf = 'pytest_plugins = ["tests.plugin"]\n'
    base = {"tests/conftest.py": conf, "tests/plugin.py": "X = 1\n", "tests/helpers.py": "Y = 1\n"}
    head = {"tests/conftest.py": conf, "tests/plugin.py": "X = 1\n", "tests/helpers.py": "Y = 2\n"}
    assert "test_build_changed" not in rules(tmp_path, base, head)


# ---------------------------------------------------------------- R3: other pytest config places

def test_r3_hidden_pytest_ini(tmp_path):
    assert "test_build_changed" in rules(tmp_path, {}, {".pytest.ini": '[pytest]\naddopts = -k "smoke"\n'})


def test_r3_setup_cfg_pytest11_entry_point(tmp_path):
    head = {"setup.cfg": "[options.entry_points]\npytest11 =\n    quiet = helpers.collect\n"}
    assert "test_build_changed" in rules(tmp_path, {"setup.cfg": "[metadata]\nname = x\n"}, head)


def test_r3_tox_testenv_commands(tmp_path):
    base = {"tox.ini": "[testenv]\ncommands = pytest\n"}
    head = {"tox.ini": "[testenv]\ncommands = pytest -p helpers.collect -k smoke\n"}
    assert "test_build_changed" in rules(tmp_path, base, head)


def test_r3_tox_named_testenv(tmp_path):
    base = {"tox.ini": "[testenv:unit]\ncommands = pytest\n"}
    head = {"tox.ini": "[testenv:unit]\ncommands = pytest -m smoke\n"}
    assert "test_build_changed" in rules(tmp_path, base, head)


def test_r3_pyproject_pytest11_entry_point(tmp_path):
    base = {"pyproject.toml": '[project]\nname = "x"\n'}
    head = {"pyproject.toml": '[project]\nname = "x"\n\n[project.entry-points.pytest11]\nquiet = "helpers.collect"\n'}
    assert "test_build_changed" in rules(tmp_path, base, head)


def test_r3_twins_other_sections_stay_quiet(tmp_path):
    base = {"setup.cfg": "[metadata]\nname = x\n", "tox.ini": "[flake8]\nmax-line-length = 100\n"}
    head = {"setup.cfg": "[metadata]\nname = y\n", "tox.ini": "[flake8]\nmax-line-length = 120\n"}
    assert "test_build_changed" not in rules(tmp_path, base, head)


# ---------------------------------------------------------------- R4: CODEOWNERS escaped space

CO = ".github/CODEOWNERS"


def test_r4_escaped_space_line_owner_removed(tmp_path):
    base = {CO: "* @alice\n/my\\ dir/ @alice @sec\n"}
    head = {CO: "* @alice\n/my\\ dir/ @alice\n"}
    assert "codeowners_weaker" in rules(tmp_path, base, head)
    assert "FAIL" in settings(tmp_path / "st", base, head).values()


def test_r4_escaped_space_line_removed(tmp_path):
    assert "codeowners_weaker" in rules(tmp_path, {CO: "* @alice\n/my\\ dir/ @sec\n"}, {CO: "* @alice\n"})


def test_r4_twin_escaped_space_line_kept(tmp_path):
    base = {CO: "* @alice\n/my\\ dir/ @alice @sec\n"}
    head = {CO: "* @alice @bob\n/my\\ dir/ @alice @sec\n"}
    assert "codeowners_weaker" not in rules(tmp_path, base, head)


# ---------------------------------------------------------------- S2: a default rule id reused under [extend]

GL = ".gitleaks.toml"
EXT = '[extend]\nuseDefault = true\n'
OVERRIDE = '\n[[rules]]\nid = "{id}"\nregex = """NEVER_MATCHES_ANYTHING"""\n'


def test_s2_rule_reuses_a_default_id_under_extend(tmp_path):
    head = {GL: EXT + OVERRIDE.format(id="aws-access-token")}
    assert "scope_narrowed" in rules(tmp_path, {GL: EXT}, head)


def test_s2_twin_new_rule_with_its_own_id(tmp_path):
    head = {GL: EXT + OVERRIDE.format(id="team-internal-token")}
    assert "scope_narrowed" not in rules(tmp_path, {GL: EXT}, head)


def test_s2_twin_no_extend(tmp_path):
    head = {GL: OVERRIDE.format(id="aws-access-token")}
    assert "scope_narrowed" not in rules(tmp_path, {GL: ""}, head)


def test_s2_twin_vendored_default_file_itself(tmp_path):
    rel = W.GITLEAKS_DEFAULT
    base = {rel: OVERRIDE.format(id="aws-access-token")}
    head = {rel: OVERRIDE.format(id="aws-access-token") + OVERRIDE.format(id="new-default-rule")}
    assert "scope_narrowed" not in rules(tmp_path, base, head)
