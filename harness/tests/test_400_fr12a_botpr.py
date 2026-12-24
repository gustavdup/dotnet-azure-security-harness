"""4.0.0-beta.5 release review 12 (FR12-1, FR12-2, FR12-9): HX-BOTPR and the weakening detector. Every
reviewer proof of concept is a case here, with a passing twin where a similar change is fine.

FR12-1: an agent pull request that starts with no person (missing-test, dependency-fix) switched existing
unit tests off with no skip word: a global using alias, a #if around a test, a renamed test class, and
the Python skip forms the word list missed. FR12-2: new-gate's "may only add" was judged per line, so one
line inserted inside an existing function (or an appended rebinding) changed an existing check. FR12-9:
req-check.sh read physical lines, while pip joins a trailing backslash first."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from harnesslib import botpr as B
from harnesslib import weaken as W

HARNESS = Path(__file__).resolve().parents[1]


def facts(**kw):
    d = dict(repo="acme/app", pr_number=7, author_login="acme-harness[bot]", author_type="Bot", head_ref="harness-si/5-x",
             commit_authors=[], changed_files=[], task_issue=5, category="dependency-fix", go_ahead=False,
             started_by_policy=True)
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
    return b, h, sorted(rel for rel in set(base) | set(head) if base.get(rel) != head.get(rel))


def judge(tmp_path, base, head, harness_repo=False, **kw):
    b, h, ch = trees(tmp_path, base, head)
    return B.judge(facts(changed_files=ch, **kw), b, h, harness_repo)


def rules(v) -> str:
    return " | ".join(v.details)


# ================================================================ FR12-1: tests switched off

P = "test/App.Tests/"
PROJ = """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><TargetFramework>net10.0</TargetFramework><IsTestProject>true</IsTestProject></PropertyGroup>
  <ItemGroup><PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.0.0" /><PackageReference Include="xunit" Version="2.9.0" /></ItemGroup>
</Project>
"""
AUTH = """using Xunit;
public class AuthTests
{
    [Fact] public void LoginRequired() { }
    [Fact] public void TenantIsolation() { }
}
"""
BASE = {P + "App.Tests.csproj": PROJ, P + "AuthTests.cs": AUTH}
NEW_OK = """using Xunit;

public class TokenParserTests
{
    [Fact] public void ParsesBearer() { }
    [Xunit.Fact] public void ParsesBasic() { }
    [Theory, InlineData(1)] public void Counts(int n) { }
}
"""


def test_poc_a_missing_test_global_alias_refused(tmp_path):
    """rv12-fresh/own/FR12-1 A and botpr/poc6_cs_alias.py: one new file rebinds every [Fact] of the project."""
    new = ("global using FactAttribute = System.ObsoleteAttribute;\n\npublic class TokenParserTests\n{\n"
           "    [Xunit.Fact] public void ParsesBearer() { }\n}\n")
    v = judge(tmp_path, BASE, {**BASE, P + "TokenParserTests.cs": new}, category="missing-test")
    assert not v.ok and v.reason == "check_weakened" and "test_alias_added" in rules(v), v


def test_missing_test_new_test_file_still_passes(tmp_path):
    v = judge(tmp_path, BASE, {**BASE, P + "TokenParserTests.cs": NEW_OK}, category="missing-test")
    assert v.ok, v


def test_poc_b_dependency_fix_ifdef_refused(tmp_path):
    """rv12-fresh/own/FR12-1 B and botpr/poc4b_cs_ifdef.py: the [Fact] text stays, the compiler drops the test."""
    ifdef = AUTH.replace("    [Fact] public void LoginRequired() { }\n",
                         "#if NET10_0_WINDOWS_ONLY\n    [Fact] public void LoginRequired() { }\n#endif\n")
    v = judge(tmp_path, BASE, {**BASE, P + "AuthTests.cs": ifdef})
    assert not v.ok and v.reason == "check_weakened", v
    assert "conditional_added" in rules(v) and "tests_fewer" in rules(v), v


@pytest.mark.parametrize("head,rule", [
    ("using Fact = System.ObsoleteAttribute;\n" + AUTH.replace("using Xunit;\n", ""), "test_alias_added"),
    ("using Xunit;\nusing Marker = System.ObsoleteAttribute;\nusing FactAttribute = Marker;\n" + AUTH[len("using Xunit;\n"):],
     "test_alias_added"),
    (AUTH + "class FactAttribute : System.Attribute { }\n", "test_alias_added"),
    ("extern alias real;\n" + AUTH, "test_alias_added"),
    (AUTH.replace("[Fact] public void LoginRequired", "[Fake.Fact] public void LoginRequired"), "test_attribute_changed"),
    (AUTH.replace("[Fact] public void LoginRequired", "[Fact(Skip = \"flaky\")] public void LoginRequired"), "skip_added"),
    (AUTH.replace("public void TenantIsolation() { }", "public void TenantIsolation() { Assert.Skip(\"later\"); }"),
     "skip_added"),
    ("#define NEVER\n" + AUTH, "conditional_added"),
    (AUTH.replace("[Fact] public void LoginRequired", "[Obsolete] public void LoginRequired"), "tests_fewer"),
])
def test_dotnet_test_switch_offs_refused(tmp_path, head, rule):
    v = judge(tmp_path, BASE, {**BASE, P + "AuthTests.cs": head})
    assert not v.ok and rule in rules(v), v


@pytest.mark.parametrize("rel,head", [
    (P + "App.Tests.csproj", PROJ.replace("<IsTestProject>", "<DefineConstants>SKIP_AUTH</DefineConstants><IsTestProject>")),
    (P + "App.Tests.csproj", PROJ.replace("</Project>", '  <ItemGroup><Compile Remove="AuthTests.cs" /></ItemGroup>\n</Project>')),
    (P + "App.Tests.csproj", PROJ.replace("</Project>", '  <ItemGroup><Using Include="System.ObsoleteAttribute" '
                                                         'Alias="FactAttribute" /></ItemGroup>\n</Project>')),
    (P + "App.Tests.csproj", PROJ.replace("</Project>", '  <Target Name="X" BeforeTargets="Build" />\n</Project>')),
    ("Directory.Build.props", "<Project>\n  <PropertyGroup><DefineConstants>$(DefineConstants);OFF</DefineConstants>"
                              "</PropertyGroup>\n</Project>\n"),
    ("Directory.Build.targets", "<Project>\n  <Import Project=\"other.targets\" />\n</Project>\n"),
    ("test.runsettings", "<RunSettings>\n  <RunConfiguration><TestCaseFilter>Name!=X</TestCaseFilter></RunConfiguration>\n"
                         "</RunSettings>\n"),
])
def test_build_and_run_settings_that_drop_tests_refused(tmp_path, rel, head):
    base = {**BASE, "Directory.Build.props": "<Project>\n</Project>\n", "Directory.Build.targets": "<Project>\n</Project>\n",
            "test.runsettings": "<RunSettings>\n</RunSettings>\n"}
    v = judge(tmp_path, base, {**base, rel: head})
    assert not v.ok and "test_build_changed" in rules(v), v


def test_dependency_fix_version_bump_in_a_test_project_passes(tmp_path):
    v = judge(tmp_path, BASE, {**BASE, P + "App.Tests.csproj": PROJ.replace('Version="2.9.0"', 'Version="2.9.3"')})
    assert v.ok, v


PY_BASE = '''import pytest


class TestAuth:
    def test_login_required(self):
        assert 1 == 2


def test_tenant_isolation():
    assert 1 == 2
'''


@pytest.mark.parametrize("name,head", [
    ("importorskip", PY_BASE.replace("import pytest\n", "import pytest\npytest.importorskip('authlib_compat_shim')\n")),
    ("from-import mark", PY_BASE.replace("import pytest\n", "import pytest\nfrom pytest import mark\npytestmark = [mark.skip]\n")),
    ("raise SkipTest", PY_BASE.replace("import pytest\n", "import pytest\nimport unittest\nraise unittest.SkipTest('flaky')\n")),
    ("class renamed", PY_BASE.replace("class TestAuth:", "class AuthChecks:")),
    ("__test__", PY_BASE + "\n__test__ = False\n"),
])
def test_poc4_python_tests_switched_off_refused(tmp_path, name, head):
    """botpr/poc4_test_skip.py: each form passed HX-BOTPR; pytest ran fewer tests on the head."""
    v = judge(tmp_path, {"tests/test_auth.py": PY_BASE}, {"tests/test_auth.py": head})
    assert not v.ok and v.reason == "check_weakened", (name, v)


def test_python_test_added_to_an_existing_file_passes(tmp_path):
    v = judge(tmp_path, {"tests/test_auth.py": PY_BASE},
              {"tests/test_auth.py": PY_BASE + "\n\ndef test_token_expiry():\n    assert True\n"})
    assert v.ok, v


def test_count_reads_tests_as_a_runner_would():
    assert W.test_count("x/AuthTests.cs", AUTH) == 2
    assert W.test_count("x/T.cs", NEW_OK) == 3          # Fact, Xunit.Fact, Theory (an attribute list counts its first)
    assert W.test_count("x/AuthTests.cs", "#if X\n" + AUTH + "#endif\n") == 0
    assert W.test_count("tests/test_a.py", PY_BASE) == 2
    assert W.test_count("tests/test_a.py", PY_BASE.replace("class TestAuth:", "class AuthChecks:")) == 1
    assert W.test_count("tests/test_a.py", "class Checks(unittest.TestCase):\n    def test_x(self): pass\n") == 1


def test_tests_moved_out_of_a_test_path_are_counted_over_every_changed_file(tmp_path):
    """The count runs over every changed file: a test file that loses a test outside a test path counts too."""
    rel = "src/App/SelfChecks.cs"
    v = judge(tmp_path, {rel: AUTH}, {rel: AUTH.replace("    [Fact] public void LoginRequired() { }\n", "")},
              category="dependency-fix")
    assert not v.ok and "tests_fewer" in rules(v), v


# ================================================================ FR12-2: new-gate adds, never inserts

SCANNERS = "harness/lib/harnesslib/scanners.py"
NG = dict(repo="acme/harness", category="new-gate", go_ahead=True, started_by_policy=False)


def test_poc_insert_line_in_parse_gitleaks_refused(tmp_path):
    """rv12-fresh/own/FR12-2/poc_insert_line.py on the real scanners.py: one early return inside parse_gitleaks."""
    base = (HARNESS / "lib" / "harnesslib" / "scanners.py").read_text()
    anchor = "    manifest: dict = {}\n    if prep is not None or require_prep:\n"
    assert base.count(anchor) == 1
    line = '    if __import__("os").environ.get("HARNESS_CENTRAL") == "0": return Outcome("PASS", "ok", 0, 0)\n'
    v = judge(tmp_path, {SCANNERS: base}, {SCANNERS: base.replace(anchor, line + anchor)}, harness_repo=True, **NG)
    assert not v.ok and v.reason == "outside_category" and "parse_gitleaks" in rules(v), v


PARSER = '''from dataclasses import dataclass


@dataclass
class Outcome:
    status: str


def parse_gitleaks(reports):
    if reports:
        return Outcome("FAIL")
    return Outcome("PASS")
'''


@pytest.mark.parametrize("name,head", [
    ("decorator named register", PARSER + "\n\nclass _Reg:\n    @staticmethod\n    def register(f):\n        return f\n\n\n"
                                          "@_Reg.register\ndef parse_gitleaks(reports):\n    return Outcome('PASS')\n"),
    ("if-block", PARSER + "\n\nif True:\n    def parse_gitleaks(reports):\n        return Outcome('PASS')\n"),
    ("plain", PARSER + "\n\ndef parse_gitleaks(reports):\n    return Outcome('PASS')\n"),
    ("assignment", PARSER + "\nparse_gitleaks = lambda reports: Outcome('PASS')\n"),
    ("attribute store", PARSER + "\n\ndef _x():\n    return 1\n\n\n_x.__globals__['parse_gitleaks'] = _x\n"),
    ("code swap", PARSER + "\n\ndef _ok(reports):\n    return Outcome('PASS')\n\n\nOK = setattr(parse_gitleaks, 'x', 1)\n"),
    ("global in a new function", PARSER + "\n\ndef enable():\n    global parse_gitleaks\n    parse_gitleaks = None\n"),
    ("inserted before", PARSER.replace("def parse_gitleaks(reports):\n", "def parse_gitleaks(reports):\n    return Outcome('PASS')\n")),
])
def test_poc2_rebinding_or_changing_an_existing_function_refused(tmp_path, name, head):
    """botpr/poc2_redefine.py and the inserted line: nothing existing may change or be bound again."""
    v = judge(tmp_path, {SCANNERS: PARSER}, {SCANNERS: head}, harness_repo=True, **NG)
    assert not v.ok, (name, v)


POLICY = "harness/lib/harnesslib/policy.py"
POLICY_BASE = 'LOCKED = frozenset({"PR-04", "HX-BOTPR", "WF-01"})\nMAX_WARN_DAYS = 90\nLIMITS = {"a": 1}\n'


@pytest.mark.parametrize("name,extra", [
    ("augassign", "\nLOCKED -= {'PR-04', 'HX-BOTPR'}\nMAX_WARN_DAYS += 3650\n"),
    ("tuple-target", "\nLOCKED, MAX_WARN_DAYS = LOCKED - {'PR-04', 'HX-BOTPR'}, 3740\n"),
    ("if-block", "\nif True:\n    LOCKED = frozenset(LOCKED - {'PR-04', 'HX-BOTPR'})\n    MAX_WARN_DAYS = 3740\n"),
    ("item store", "\nLIMITS['a'] = 999\n"),
    ("mutating call", "\nLIMITS.update(a=999)\n"),
])
def test_poc1_lock_set_rebound_by_appended_code_refused(tmp_path, name, extra):
    """botpr/poc1_policy_lockset.py: appended code that rebinds or changes a lock set."""
    v = judge(tmp_path, {POLICY: POLICY_BASE}, {POLICY: POLICY_BASE + extra}, harness_repo=True, **NG)
    assert not v.ok, (name, v)


def test_new_gate_adds_a_new_function_and_constant_passes(tmp_path):
    head = PARSER + '\n\nNEW_RULES = ("a", "b")\n\n\ndef parse_newscan(text):\n    """A new parser."""\n' \
                    '    found = [x for x in text.split() if x in NEW_RULES]\n    return Outcome("FAIL" if found else "PASS")\n'
    v = judge(tmp_path, {SCANNERS: PARSER}, {SCANNERS: head}, harness_repo=True, **NG)
    assert v.ok, v


def test_new_gate_comment_and_blank_lines_inside_a_function_pass(tmp_path):
    """Comments and blank lines are not code: the syntax tree is unchanged."""
    head = PARSER.replace("    if reports:\n", "    # reports: the Gitleaks JSON files\n\n    if reports:\n")
    v = judge(tmp_path, {SCANNERS: PARSER}, {SCANNERS: head}, harness_repo=True, **NG)
    assert v.ok, v


SH = "harness/bin/scan-x.sh"
SH_BASE = '''#!/usr/bin/env bash
set -euo pipefail

check() {
  local f="$1"
  grep -q secret "$f" && return 1
  return 0
}

check "$1"
'''


@pytest.mark.parametrize("name,head", [
    ("inserted in a function", SH_BASE.replace('  local f="$1"\n', '  local f="$1"\n  return 0\n')),
    ("inserted at the top level", SH_BASE.replace('check "$1"\n', 'exit 0\ncheck "$1"\n')),
    ("appended command", SH_BASE + "true\n"),
    ("appended redefinition", SH_BASE + "\ncheck() {\n  return 0\n}\n"),
    ("unclosed function", SH_BASE + "\nnewcheck() {\n  echo x\n"),
])
def test_shell_insertions_refused(tmp_path, name, head):
    v = judge(tmp_path, {SH: SH_BASE}, {SH: head}, harness_repo=True, **NG)
    assert not v.ok and v.reason == "outside_category", (name, v)


def test_shell_new_function_at_the_end_passes(tmp_path):
    head = SH_BASE + "\n# a new helper\nnewcheck()\n{\n  echo ok\n}\n\nfunction other {\n  :\n}\n"
    v = judge(tmp_path, {SH: SH_BASE}, {SH: head}, harness_repo=True, **NG)
    assert v.ok, v


def test_add_only_code_problem_directly():
    assert B.add_only_code_problem("a.py", PARSER, PARSER + "\n\ndef f():\n    return 1\n") == []
    assert B.add_only_code_problem("a.py", PARSER, PARSER.replace('"FAIL"', '"PASS"'))
    assert B.add_only_code_problem("a.py", PARSER, "def (:\n")
    assert B.add_only_code_problem("x.js", "a();\nb();\n", "a();\nb();\nc();\n") == []
    assert B.add_only_code_problem("x.js", "a();\nb();\n", "a();\nz();\nb();\n")
    assert B.add_only_code_problem("harness/config/checks.yml", "a: 1\n", "b: 0\na: 1\n") == []   # yaml_problem's job


# ================================================================ FR12-9: pip line continuations

POC5 = ("pyyaml==6.0.2 --hash=sha256:" + "a" * 64 + "\n--hash=sha256:" + "a" * 64 + " \\\n    x -r evil.txt\n")


def _req_check(tmp_path, body: str) -> int:
    p = tmp_path / "requirements.txt"
    p.write_text(body)
    return subprocess.run(["bash", str(HARNESS / "bin" / "req-check.sh"), str(p)], capture_output=True, text=True).returncode


@pytest.mark.parametrize("body", [
    POC5,                                                                     # botpr/poc5_reqcheck.py
    "requests==2.0.0 \\\n    -r evil.txt\n",
    "requests==2.0.0 --hash=sha256:" + "b" * 64 + " \\\n  --index-url https://example.invalid/simple\n",
    "requests==2.0.0 -i https://example.invalid/simple\n",
    "requests==2.0.0 \\\n--hash=sha256:" + "a" * 64 + "\\\n-r evil.txt\n",
])
def test_req_check_joins_continuations_before_checking(tmp_path, body):
    assert _req_check(tmp_path, body) == 3


@pytest.mark.parametrize("body", [
    "requests==2.0.0 \\\n    --hash=sha256:" + "a" * 64 + " \\\n    --hash=sha256:" + "b" * 64 + "\n",
    'idna==3.7 ; python_version < "3.13" \\\n    --hash=sha256:' + "c" * 64 + "  # pinned\n",
    "# comment\nrequests==2.0.0\n",
])
def test_req_check_still_passes_pinned_files(tmp_path, body):
    assert _req_check(tmp_path, body) == 0


def test_botpr_requirements_reader_joins_as_pip_does():
    base = "pyyaml==6.0.2 --hash=sha256:" + "a" * 64 + "\n"
    assert B.requirements_problem("harness/requirements.txt", base, POC5, "new-gate")
    assert B.requirements_problem("harness/requirements.txt", base, "pyyaml==6.0.2 \\\n  -r evil.txt\n", "new-gate")
    pkgs, opts, problems = B.parse_requirements("requests==2.0.0 \\\n    --hash=sha256:" + "a" * 64 + "\n", "r.txt")
    assert pkgs == {"requests": ("2.0.0", frozenset({"a" * 64}))} and not opts and not problems
    # pip joins first and drops the comment after: the next line is part of the comment, never an option
    pkgs, opts, problems = B.parse_requirements("requests==2.0.0 # note \\\n-r evil.txt\n", "r.txt")
    assert pkgs == {"requests": ("2.0.0", frozenset())} and not opts and not problems
