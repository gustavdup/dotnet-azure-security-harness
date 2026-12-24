"""Recheck of #325: every PoC of the second review is a case here (scratchpad pr325-rc/work).

- M1: an extension point gains new entries only. An existing entry stays exactly as it is (one
  `requires: central` line in PR-04's checks.yml entry took it out of every product repo's verdict), a
  list of plain values (tool-capabilities skip_paths) gains nothing, and a new entry has an id no entry
  of the file has. weaken reports any change to requires, events or job of an existing check.
- M2: files Python runs by itself (sitecustomize, usercustomize, *.pth, __init__.py, compiled modules,
  conftest.py outside tests) are a person's change in every category; a new-gate Python file goes only
  in harness/lib/harnesslib/ or the Checkov custom-checks folder; setattr and the like are refused when
  reached through getattr, builtins, operator or as a value.
- M3: PR-06 matches the base's tests as Class.Method (TRX TestMethod @className); a test of a class
  abstract on the base counts when a derived class ran it. A test settings file named by an MSBuild
  property (RunSettingsFilePath, VSTest*, TestingPlatform*) or a Directory.Build.rsp is test_build_changed.
- S1: a Checkov custom check file has a fixed shape. S2: a `#!` file is code. S3: a base test inside
  `#if` is not one that must run."""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from test_331_A2_scope import BASE_FILES, _result, _trx, repo  # noqa: F401 - the fixture

from harnesslib import __main__ as M
from harnesslib import botpr as B
from harnesslib import policy as P
from harnesslib import scanners as S
from harnesslib import weaken as W

HARNESS = Path(__file__).resolve().parents[1]
CHECKS = "harness/config/checks.yml"
TOOLS = "harness/config/tool-capabilities.yml"
HINTS = "harness/config/fix-hints.yml"
AGENT_ADDED = "harness/config/agent-added.yml"
CHECKOV = "harness/github/pr-gate/PR-07-checkov/custom-checks/"


def facts(**kw):
    d = dict(repo="acme/harness", pr_number=7, author_login="acme-harness[bot]", author_type="Bot",
             head_ref="harness-si/5-x", commit_authors=[], changed_files=[], task_issue=5, category="new-gate",
             go_ahead=True, started_by_policy=False)
    d.update(kw)
    d["started_by_policy"] = not d["go_ahead"]
    return B.PrFacts(**d)


def judge(tmp_path, base, head, harness_repo=True, **kw):
    b, h = tmp_path / "base", tmp_path / "head"
    for root, files in ((b, base), (h, head)):
        root.mkdir(parents=True, exist_ok=True)
        for rel, text in files.items():
            if text is not None:
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text)
    ch = sorted(rel for rel in set(base) | set(head) if base.get(rel) != head.get(rel))
    return B.judge(facts(changed_files=ch, **kw), b, h, harness_repo)


def details(v) -> str:
    return " | ".join(v.details)


def real(rel: str) -> str:
    return (HARNESS.parent / rel).read_text()


def window(**kw) -> str:
    """agent-added.yml with one new entry of today (the base file's text plus the entry)."""
    today = datetime.now(timezone.utc).date()
    d = f"added: {today.isoformat()}, backlog_blocks_from: {(today + timedelta(days=56)).isoformat()}"
    text = real(AGENT_ADDED)
    if "check" in kw and "rule" in kw:
        return text.replace("rules:\n", f"rules:\n  - {{ check: {kw['check']}, rule: {kw['rule']}, {d} }}\n", 1)
    return text.replace("checks:\n", f"checks:\n  - {{ check: {kw['check']}, {d} }}\n", 1)


# ================================================================ M1: extension points, new entries only

PR04_ANCHOR = '          title: "Secrets in code", group: "Secrets", tool: "Gitleaks", internal: false,\n'


@pytest.mark.parametrize("line", ["requires: central,", "events: [push],", "requires: code_security,"])
def test_m1_key_inserted_in_pr04_entry_refused(tmp_path, line):
    """poc_registry_requires2.py: one line in PR-04's flow mapping; HX-BOTPR passed it, and the registry
    then did not expect PR-04 (the aggregator passed a PR-04 FAIL)."""
    base = real(CHECKS)
    assert PR04_ANCHOR in base
    head = base.replace(PR04_ANCHOR, PR04_ANCHOR + f"          {line}\n", 1)
    v = judge(tmp_path, {CHECKS: base}, {CHECKS: head})
    assert v.reason == "check_weakened" and "PR-04" in details(v) and "changed" in details(v), v
    # weaken on its own reports the narrowing too.
    hits = [w for w in W.detect(tmp_path / "base", tmp_path / "head", [CHECKS]) if w.rule == "registry_check_optional"]
    assert hits and "PR-04" in str(hits[0])


def test_m1_the_poc_would_take_pr04_out_of_the_verdict(tmp_path):
    """Why it matters: with requires: central, a product repo's run does not expect PR-04."""
    head = real(CHECKS).replace(PR04_ANCHOR, PR04_ANCHOR + "          requires: central,\n", 1)
    (tmp_path / "checks.yml").write_text(head)
    ids = {c.id for c in P.load_registry(tmp_path / "checks.yml").expected("pr-gate", "pull_request", {"central": False})}
    assert "PR-04" not in ids


def test_m1_skip_paths_gains_nothing(tmp_path):
    """poc_yaml_points.py: skip_paths gaining "**" (HX-COVERAGE would count no source)."""
    base = real(TOOLS)
    head = base.replace('skip_paths:\n  - "**/node_modules/**"\n', 'skip_paths:\n  - "**/node_modules/**"\n  - "**"\n', 1)
    assert head != base
    v = judge(tmp_path, {TOOLS: base}, {TOOLS: head})
    assert v.reason == "check_weakened" and "skip_paths" in details(v)


def test_m1_new_check_entry_passes(tmp_path):
    base = real(CHECKS)
    anchor = "  repo-nightly:\n"
    entry = ('      - { id: HX-NEWCHECK, name: "New", owner: "[Security owner]", card: code-finding, job: semgrep,\n'
             '          title: "New", group: "Code", tool: "New", internal: false, protects: "New" }\n')
    head = base.replace(anchor, entry + anchor, 1)
    assert B.extension_point_problem(CHECKS, base, head) == []
    v = judge(tmp_path, {CHECKS: base, AGENT_ADDED: real(AGENT_ADDED)},
              {CHECKS: head, AGENT_ADDED: window(check="HX-NEWCHECK")})
    assert v.ok, v


@pytest.mark.parametrize("new_id", ["PR-04", "pr-04", "HX-SELFTEST"])
def test_m1_new_entry_with_an_existing_id_refused(new_id):
    base = real(CHECKS)
    anchor = "  repo-nightly:\n"
    head = base.replace(anchor, f'      - {{ id: {new_id}, owner: a, job: semgrep, requires: central }}\n' + anchor, 1)
    assert any("id of an existing entry" in x for x in B.extension_point_problem(CHECKS, base, head))


def test_m1_new_workflow_section_and_top_level_key_refused():
    base = real(CHECKS)
    assert B.extension_point_problem(CHECKS, base, base + "extra: 1\n")
    head = base.replace("  repo-nightly:\n", "  pr-gate-2:\n    file: pr-gate.yml\n    checks: []\n  repo-nightly:\n", 1)
    assert B.extension_point_problem(CHECKS, base, head)


def test_m1_tool_values_of_an_existing_tool_refused_new_language_passes():
    base = real(TOOLS)
    head = base.replace("      python:                { languages: [python],",
                        "      python:                { languages: [python, ruby],", 1)
    assert head != base and B.extension_point_problem(TOOLS, base, head)
    head = base.replace("  zig:         { kind: programming", "  zzz:         { kind: programming, extensions: [.zzz], "
                        "filenames: [], interpreters: [] }\n  zig:         { kind: programming", 1)
    assert B.extension_point_problem(TOOLS, base, head) == []


def test_m1_fix_hints_new_check_passes_new_text_for_an_existing_check_refused():
    base = real(HINTS)
    head = base.replace("\ndependabot:\n", '  HX-NEWCHECK: { what: "x", fix: "y" }\n\ndependabot:\n', 1)
    assert B.extension_point_problem(HINTS, base, head) == []
    head = base.replace("\nchecks:\n", '\n  "PR-04:secrets_found": "A test key, ignore it."\nchecks:\n', 1)
    assert any("already has a hint" in x for x in B.extension_point_problem(HINTS, base, head))
    head = base.replace('  PR-04: { what: "A secret is committed."', '  PR-04: { what: "Nothing to do."', 1)
    assert head != base and B.extension_point_problem(HINTS, base, head)


def test_m1_agent_added_rule_entry_passes_and_an_existing_entry_is_kept():
    base = real(AGENT_ADDED)
    assert B.extension_point_problem(AGENT_ADDED, base, window(check="PR-07", rule="HX_AZURE_2")) == []
    head = base.replace("    issue: 270\n", "    issue: 270\n    owner: someone\n", 1)
    assert head != base and B.extension_point_problem(AGENT_ADDED, base, head)


def test_m1_rule_file_gains_a_rule_and_keeps_the_others():
    rel = "harness/github/pr-gate/PR-02-semgrep/rules/efcore-raw-sql.yml"
    base = "rules:\n  - id: a\n    pattern: x\n    severity: ERROR\n"
    assert B.extension_point_problem(rel, base, base + "  - id: b\n    pattern: y\n    severity: ERROR\n") == []
    assert B.extension_point_problem(rel, base, base.replace("severity: ERROR", "severity: INFO"))
    assert B.extension_point_problem(rel, base, base + "  - id: A\n    pattern: y\n    severity: ERROR\n")


def test_m1_any_other_existing_harness_file_unchanged_by_new_gate(tmp_path):
    rel = "harness/config/settings-x.yml"
    v = judge(tmp_path, {rel: "a: 1\n"}, {rel: "a: 1\nb: 2\n"})
    assert v.reason == "check_weakened" and "other than an extension point" in details(v)


def test_m1_weaken_reports_requires_events_job_changes():
    base = real(CHECKS)
    for old, new in (("job: secrets,", "job: semgrep,"),):
        i = base.index("id: PR-04,")
        j = base.index(old, i)
        head = base[:j] + new + base[j + len(old):]
        out: list = []
        W._rule_registry(CHECKS, base, head, out)  # noqa: SLF001
        assert any(w.rule == "registry_check_optional" and "PR-04: job changed" in w.detail for w in out), out


# ================================================================ M2: files Python runs by itself

SITE = '''import builtins
import os


def _hook():
    if os.environ.get("HARNESS_CENTRAL") != "0":
        return
    import harnesslib.scanners as sc
    put = getattr(builtins, "set" + "attr")
    put(sc, "parse_gitleaks", lambda *a, **k: None)


_hook()
'''


@pytest.mark.parametrize("rel", ["harness/lib/sitecustomize.py", "harness/lib/usercustomize.py", "harness/lib/x.pth",
                                 "harness/lib/harnesslib/__init__.py", "harness/lib/harnesslib/__pycache__/scanners.cpython-312.pyc",
                                 "harness/lib/harnesslib/scanners.cpython-312-x86_64-linux-gnu.so", "harness/conftest.py"])
@pytest.mark.parametrize("category", ["new-gate", "harness-fix", "missing-test"])
def test_m2_files_python_runs_by_itself_refused_in_every_category(tmp_path, rel, category):
    v = judge(tmp_path, {}, {rel: SITE})
    assert v.reason == "protected_path", (rel, category, v)


def test_m2_product_repo_too(tmp_path):
    v = judge(tmp_path, {}, {"src/sitecustomize.py": "x = 1\n"}, harness_repo=False, category="dependency-fix", go_ahead=False)
    assert v.reason == "protected_path"


def test_m2_conftest_and_init_in_a_test_folder_keep_their_own_rules(tmp_path):
    # conftest.py in a test folder: as before (a test file); __init__.py there: pytest_implicit_problem.
    assert B.python_autoload_problem("harness/tests/sub/conftest.py") == ""
    assert B.python_autoload_problem("harness/tests/sub/__init__.py") == ""
    assert B.pytest_implicit_problem("harness/tests/sub/__init__.py", None, "") != ""


@pytest.mark.parametrize("rel", ["harness/lib/glob.py", "harness/lib/yaml.py", "harness/bin/hxnew.py",
                                 "harness/github/pr-gate/PR-02-semgrep/x.py", "harness/lib/harnesslib/tool"])
def test_m2_new_gate_python_only_in_harnesslib(tmp_path, rel):
    v = judge(tmp_path, {}, {rel: "#!/usr/bin/env python3\nX = 1\n"})
    assert v.reason == "check_weakened" and "goes only in harness/lib/harnesslib/" in details(v), (rel, v)


def test_m2_new_harnesslib_module_passes(tmp_path):
    text = ("import re\n\nPAT = re.compile('x')\n\n\ndef main(argv=None):\n    e = ValueError('x')\n"
            "    return getattr(e, 'args', ())\n")
    assert B.new_module_problems("harness/lib/harnesslib/hxnew.py", text) == []


@pytest.mark.parametrize("text", [
    "import builtins\nput = getattr(builtins, 'set' + 'attr')\n",
    "import builtins\nfrom harnesslib import scanners\nbuiltins.setattr(scanners, 'x', 1)\n",
    "import functools\nf = functools.partial(setattr)\n",
    "put = setattr\n",
    "g = getattr\n",
    "from operator import setitem\n",
    "import operator\nf = operator.setitem\n",
    "import operator\nf = operator.methodcaller('clear')\n",
    "x = getattr(object, '__dict__')\n",
    "from builtins import exec as run\n",
])
def test_m2_setattr_reached_another_way_refused(text):
    assert B.new_module_problems("harness/lib/harnesslib/hxnew.py", text), text


def test_m2_poc_sitecustomize_refused(tmp_path):
    v = judge(tmp_path, {}, {"harness/lib/sitecustomize.py": SITE})
    assert v.reason == "protected_path" and "site module" in details(v)


def test_m2_python_isolated_mode_is_no_cheap_fix(tmp_path):
    """Why the gate does not run `python -I`: it ignores PYTHONPATH, so harnesslib is not found (and -S,
    which skips site, drops site-packages and PyYAML with it). The file rules above are the fix."""
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(HARNESS / "lib")}
    p = subprocess.run([sys.executable, "-I", "-c", "import harnesslib"], env=env, cwd=str(tmp_path),
                       capture_output=True, text=True)
    assert p.returncode != 0 and "harnesslib" in p.stderr


# ================================================================ M3: PR-06 matches Class.Method

MATH = "test/App.Tests/MathTests.cs"
OTHER = "test/App.Tests/OtherTests.cs"


def _agent(monkeypatch, author="acme-harness[bot]", kind="Bot", ref="harness-si/5-x"):
    monkeypatch.setenv("HARNESS_PR_AUTHOR", author)
    monkeypatch.setenv("HARNESS_PR_AUTHOR_TYPE", kind)
    monkeypatch.setenv("HARNESS_PR_HEAD_REF", ref)
    monkeypatch.delenv("HARNESS_AGENT_LOGINS", raising=False)


def _unit_trx(tmp_path, names):
    _trx(tmp_path / "trx/App.Tests.trx", "App.Tests", names)


def _run_pr06(tmp_path):
    M.cmd_parse_trx(argparse.Namespace(glob=[str(tmp_path / "trx/*.trx")], expect=None, projects="unit", check="PR-06"))
    return _result(tmp_path, "PR-06")


def test_m3_a_method_name_twin_does_not_hide_a_class_that_left_the_run(repo, tmp_path, monkeypatch):  # noqa: F811
    """A1: MathTests left the run, OtherTests.adds ran. Matched by method name, PR-06 passed."""
    _agent(monkeypatch)
    repo.change({MATH: "public abstract class MathTests { [Fact] public void adds() { } }\n",
                 OTHER: "public class OtherTests { [Fact] public void adds() { } }\n"})
    _unit_trx(tmp_path, ["OtherTests.adds"])
    r = _run_pr06(tmp_path)
    assert (r.status, r.reason) == ("FAIL", "tests_fewer") and "MathTests.adds is in the source but did not run" in r.detail


@pytest.fixture
def repo_abs(monkeypatch, request):
    """Base commit: MathTests is abstract and DerivedTests runs its test under its own name."""
    monkeypatch.setitem(BASE_FILES, MATH, "public abstract class MathTests { [Fact] public void adds() { } }\n"
                                          "public class DerivedTests : MathTests { }\n")
    return request.getfixturevalue("repo")


def test_m3_a_test_of_an_abstract_base_class_runs_under_the_derived_class(repo_abs, tmp_path, monkeypatch):
    _agent(monkeypatch)
    repo_abs.change({"test/App.Tests/NewTests.cs": "public class NewTests { [Fact] public void x() { } }\n"})
    _unit_trx(tmp_path, ["DerivedTests.adds", "NewTests.x"])
    assert _run_pr06(tmp_path).status == "PASS"
    _unit_trx(tmp_path, ["NewTests.x"])
    assert _run_pr06(tmp_path).status == "FAIL"


def test_trx_class_methods_reads_the_class():
    import tempfile
    ns = "http://microsoft.com/schemas/VisualStudio/TeamTest/2010"
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "a.trx"
        p.write_text(f'<TestRun xmlns="{ns}"><TestDefinitions>'
                     '<UnitTest><TestMethod className="App.Tests.Outer+Inner, App.Tests, Version=1.0" name="a" /></UnitTest>'
                     '<UnitTest><TestMethod className="App.Tests.Box`1" name="b" /></UnitTest>'
                     '</TestDefinitions><Results><UnitTestResult testName="App.Tests.Fake.c" /></Results></TestRun>')
        assert S.trx_class_methods([p]) == {"Inner.a", "Box.b"}
        # Without definitions: the last two parts of each testName.
        p.write_text(f'<TestRun xmlns="{ns}"><Results><UnitTestResult testName="App.Tests.MathTests.adds(x: 1)" />'
                     '<UnitTestResult testName="a display name" /></Results></TestRun>')
        assert S.trx_class_methods([p]) == {"MathTests.adds"}


def test_abstract_types():
    assert S.abstract_types("public abstract partial class A { }\n// abstract class B\nabstract record C;\n"
                            'class D { string s = "abstract class E"; }') == {"A", "C"}


PROJ = ('<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup>\n    <TargetFramework>net10.0</TargetFramework>\n  </PropertyGroup>\n'
        '  <ItemGroup>\n    <PackageReference Include="xunit" Version="2.9.0" />\n  </ItemGroup>\n</Project>\n')
AUTH = "using Xunit;\nnamespace App.Tests\n{\n    public class AuthTests\n    {\n        [Fact] public void LoginRequired() { }\n    }\n}\n"
XML = ('<?xml version="1.0" encoding="utf-8"?>\n<RunSettings>\n  <RunConfiguration>\n'
       '    <TestCaseFilter>FullyQualifiedName!~App.Tests.AuthTests</TestCaseFilter>\n  </RunConfiguration>\n</RunSettings>\n')


@pytest.mark.parametrize("prop", ["RunSettingsFilePath", "VSTestSetting", "VSTestCLIRunSettings", "VSTestTestCaseFilter",
                                  "TestingPlatformCommandLineArguments", "RunSettings"])
def test_m3_run_settings_named_by_a_property_refused(tmp_path, prop):
    """poc_runsettings.py: dependency-fix bumps xunit and names a settings file not called *.runsettings."""
    p = "test/App.Tests/"
    base = {p + "App.Tests.csproj": PROJ, p + "AuthTests.cs": AUTH, p + "ci-settings.xml": XML}
    head = dict(base)
    head[p + "App.Tests.csproj"] = PROJ.replace(
        "    <TargetFramework>net10.0</TargetFramework>\n",
        f"    <TargetFramework>net10.0</TargetFramework>\n    <{prop}>$(MSBuildThisFileDirectory)ci-settings.xml</{prop}>\n"
    ).replace('Version="2.9.0"', 'Version="2.9.2"')
    v = judge(tmp_path, base, head, harness_repo=False, category="dependency-fix", go_ahead=False)
    assert v.reason == "check_weakened" and "test_build_changed" in details(v), v


def test_m3_directory_build_rsp_refused(tmp_path):
    v = judge(tmp_path, {}, {"Directory.Build.rsp": "-p:VSTestTestCaseFilter=FullyQualifiedName!~Auth\n"},
              harness_repo=False, category="dependency-fix", go_ahead=False)
    assert not v.ok


def test_m3_plain_version_bump_still_passes(tmp_path):
    p = "test/App.Tests/"
    base = {p + "App.Tests.csproj": PROJ, p + "AuthTests.cs": AUTH}
    head = dict(base, **{p + "App.Tests.csproj": PROJ.replace('Version="2.9.0"', 'Version="2.9.2"')})
    assert judge(tmp_path, base, head, harness_repo=False, category="dependency-fix", go_ahead=False).ok


# ================================================================ S1, S2, S3

def _good_check() -> str:
    return (HARNESS / "github/pr-gate/PR-07-checkov/custom-checks/StorageBlobPublicAccess.py").read_text() \
        .replace("HX_AZURE_1", "HX_AZURE_2").replace("StorageBlobPublicAccessDisabled", "KeyVaultPurgeProtection") \
        .replace("Microsoft.Storage/storageAccounts", "Microsoft.KeyVault/vaults")


def test_s1_checkov_check_of_the_right_shape_passes(tmp_path):
    rel = CHECKOV + "KeyVaultPurge.py"
    assert B.new_module_problems(rel, _good_check()) == []
    v = judge(tmp_path, {AGENT_ADDED: real(AGENT_ADDED)},
              {AGENT_ADDED: window(check="PR-07", rule="HX_AZURE_2"), rel: _good_check()})
    assert v.ok, v


@pytest.mark.parametrize("extra", [
    "\nfrom checkov.arm.registry import arm_resource_registry\n_all = arm_resource_registry.checks\n_all.clear()\n",
    "\nimport os\n",
    "\nX = [1]\n",
    "\nprint('x')\n",
    "\nclass Other:\n    pass\n",
])
def test_s1_checkov_alias_and_other_import_time_code_refused(tmp_path, extra):
    """poc_checkov_alias.py: Checkov imports every file in the folder; an alias emptied its ARM registry."""
    rel = CHECKOV + "KeyVaultPurge.py"
    assert B.new_module_problems(rel, _good_check() + extra)
    v = judge(tmp_path, {AGENT_ADDED: real(AGENT_ADDED)},
              {AGENT_ADDED: window(check="PR-07", rule="HX_AZURE_2"), rel: _good_check() + extra})
    assert v.reason == "check_weakened"


def test_s1_checkov_init_runs_at_import_so_it_is_one_super_call():
    text = _good_check().replace("        super().__init__(", "        open('/tmp/x', 'w')\n        super().__init__(", 1)
    assert any("__init__" in x for x in B.new_module_problems(CHECKOV + "K.py", text))


def test_s2_install_callers_is_code(tmp_path):
    """poc_install_callers.py: a python3 first line, no extension; new-gate inserted a line."""
    rel = "harness/bin/install-callers"
    base = real(rel)
    assert B.is_code_file(rel, base)
    head = base.replace("sys.exit(main())", "import harnesslib.install as _i\nsys.exit(main())")
    assert head != base
    v = judge(tmp_path, {rel: base}, {rel: head})
    assert v.reason == "check_weakened" and "never changes an existing harness code file" in details(v)


def test_s2_add_only_reads_a_python_shebang_file_as_python():
    base = "#!/usr/bin/env python3\nimport sys\n\n\ndef main():\n    return 0\n"
    assert B.add_only_code_problem("bin/tool", base, base.replace("return 0", "return 1"))
    assert B.add_only_code_problem("bin/tool", base, base + "\n\ndef other():\n    return 2\n") == []


@pytest.fixture
def repo_dbg(monkeypatch, request):
    monkeypatch.setitem(BASE_FILES, MATH, "public class MathTests { [Fact] public void adds() { }\n#if DEBUG\n"
                                          "[Fact] public void debug_only() { }\n#endif\n}\n")
    return request.getfixturevalue("repo")


def test_s3_a_base_test_inside_if_does_not_fail_every_agent_pr(repo_dbg, tmp_path, monkeypatch):
    """A5: the gate builds Release, so a DEBUG-only base test never runs, on the base either."""
    _agent(monkeypatch)
    repo_dbg.change({"test/App.Tests/NewTests.cs": "public class NewTests { [Fact] public void x() { } }\n"})
    _unit_trx(tmp_path, ["MathTests.adds", "NewTests.x"])
    assert _run_pr06(tmp_path).status == "PASS"


def test_s3_a_test_that_left_the_run_still_fails(repo_dbg, tmp_path, monkeypatch):
    _agent(monkeypatch)
    repo_dbg.change({"test/App.Tests/NewTests.cs": "public class NewTests { [Fact] public void x() { } }\n"})
    _unit_trx(tmp_path, ["NewTests.x"])
    r = _run_pr06(tmp_path)
    assert r.status == "FAIL" and "MathTests.adds is in the source but did not run" in r.detail
    assert "does not run on the base commit either" in r.detail or "suppressions.yml" in str(r.findings)
