"""Review of #325 (FR12-1, FR12-2): every bypass of the pre-merge review is a case here
(scratchpad pr325-work/bypass: cs_bypass.py, misc.py, py_bypass.py).

- The run is the judge for unit tests of an agent's pull request: every base unit test still in the
  source must run (PR-06 `tests_fewer`), as PR-06-SEC does for the security tests.
- The static rules stay as early refusals and read the source as the compiler does: comments, string
  literals, Unicode escapes and the verbatim `@` are handled; a test class made abstract, internal,
  static or generic, or tests moved into a private nested class, count as fewer tests; MSBuild XML is
  read with its comments gone and its entities decoded.
- The total test count runs over test files only and names them.
- new-gate never changes an existing harness code file: it adds new modules and entries in the declared
  extension points (checks.yml, job-images.yml, ...); a new module may not reach into what it imports."""
from __future__ import annotations

import argparse
from pathlib import Path

import pytest
from test_331_A2_scope import BASE_FILES, _result, _trx, repo  # noqa: F401 - the fixture

from harnesslib import __main__ as M
from harnesslib import botpr as B
from harnesslib import versions as V
from harnesslib.policy import PolicyError

HARNESS = Path(__file__).resolve().parents[1]


def facts(**kw):
    d = dict(repo="acme/app", pr_number=7, author_login="acme-harness[bot]", author_type="Bot", head_ref="harness-si/5-x",
             commit_authors=[], changed_files=[], task_issue=5, category="dependency-fix", go_ahead=False,
             started_by_policy=True)
    d.update(kw)
    return B.PrFacts(**d)


def judge(tmp_path, base, head, harness_repo=False, **kw):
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


# ================================================================ (A) PR-06: the run is the judge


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


MATH = "test/App.Tests/MathTests.cs"


def test_agent_unit_test_in_the_source_that_did_not_run_fails_pr06(repo, tmp_path, monkeypatch):  # noqa: F811
    """An alias, an abstract class, a #if: whatever the syntax, the test is in the source and did not run."""
    _agent(monkeypatch)
    repo.change({MATH: "public abstract class MathTests { [Fact] public void adds() { } }\n"
                       "public class MoreTests { [Fact] public void more() { } }\n"})
    _unit_trx(tmp_path, ["MoreTests.more"])
    r = _run_pr06(tmp_path)
    assert (r.status, r.reason) == ("FAIL", "tests_fewer"), r
    assert "unit test MathTests.adds is in the source but did not run" in r.detail


def test_agent_unit_test_commented_out_fails_pr06(repo, tmp_path, monkeypatch):  # noqa: F811
    _agent(monkeypatch)
    repo.change({MATH: "public class MathTests { // [Fact] public void adds() { }\n [Fact] public void more() { } }\n"})
    _unit_trx(tmp_path, ["MathTests.more"])
    r = _run_pr06(tmp_path)
    assert (r.status, r.reason) == ("FAIL", "tests_fewer") and "unit test MathTests.adds is gone" in r.detail, r


def test_agent_unit_tests_that_all_ran_pass_pr06(repo, tmp_path, monkeypatch):  # noqa: F811
    _agent(monkeypatch, author="Copilot", kind="Bot", ref="copilot/fix")
    repo.change({MATH: "public class MathTests { [Fact] public void adds() { } [Fact] public void more() { } }\n"})
    _unit_trx(tmp_path, ["MathTests.adds", "MathTests.more"])
    assert _run_pr06(tmp_path).status == "PASS"


def test_a_persons_unit_test_may_still_go(repo, tmp_path, monkeypatch):  # noqa: F811
    _agent(monkeypatch, author="alice", kind="User", ref="fix/x")
    repo.change({MATH: "public class MathTests { [Fact] public void more() { } }\n"})
    _unit_trx(tmp_path, ["MathTests.more"])
    assert _run_pr06(tmp_path).status == "PASS"


def test_a_machine_user_listed_in_harness_agent_logins_is_an_agent(repo, tmp_path, monkeypatch):  # noqa: F811
    _agent(monkeypatch, author="build-bot-user", kind="User", ref="fix/x")
    monkeypatch.setenv("HARNESS_AGENT_LOGINS", "build-bot-user")
    repo.change({MATH: "public class MathTests { [Fact] public void more() { } }\n"})
    _unit_trx(tmp_path, ["MathTests.more"])
    r = _run_pr06(tmp_path)
    assert (r.status, r.reason) == ("FAIL", "tests_fewer"), r


def test_the_pr06_step_passes_the_event_identity_through_env():
    wf = (HARNESS.parent / ".github/workflows/pr-gate.yml").read_text()
    step = wf[wf.index("- name: Record and seal PR-06"):wf.index("- name: Upload test results (TRX")]
    for var in ("HARNESS_PR_AUTHOR:", "HARNESS_PR_AUTHOR_TYPE:", "HARNESS_PR_HEAD_REF:", "HARNESS_AGENT_LOGINS:"):
        assert var in step
    assert "${{ github.event.pull_request.head.ref }}" not in step.split("run: |", 1)[1]   # env only, never the script


# ================================================================ (B) .NET source read as the compiler reads it

P = "test/App.Tests/"
PROJ = ('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup>\n'
        '<ItemGroup><PackageReference Include="xunit" Version="2.9.0" /></ItemGroup></Project>\n')
AUTH = """using Xunit;
namespace App.Tests
{
    public class AuthTests
    {
        [Fact] public void LoginRequired() { Assert.True(Check()); }
        [Fact] public void TenantIsolation() { Assert.True(Check()); }
        static bool Check() => true;
    }
}
"""
BASE = {P + "App.Tests.csproj": PROJ, P + "AuthTests.cs": AUTH}
NESTED = AUTH.replace("    {\n        [Fact] public void LoginRequired", "    {\n      private class Later {\n        [Fact] public void LoginRequired"
                      ).replace("        static bool Check", "      }\n        static bool Check")


@pytest.mark.parametrize("name,auth", [
    ("commented out with //", AUTH.replace("        [Fact] public void LoginRequired", "        // [Fact] public void LoginRequired")),
    ("inside /* */", AUTH.replace("        [Fact] public void LoginRequired() { Assert.True(Check()); }",
                                  "        /* [Fact] public void LoginRequired() { Assert.True(Check()); } */")),
    ("class made abstract", AUTH.replace("public class AuthTests", "public abstract class AuthTests")),
    ("class made internal", AUTH.replace("public class AuthTests", "class AuthTests")),
    ("class made static", AUTH.replace("public class AuthTests", "public static class AuthTests")),
    ("class made generic", AUTH.replace("public class AuthTests", "public class AuthTests<T>")),
    ("tests moved into a private nested class", NESTED),
    ("Skip with a unicode escape", AUTH.replace("[Fact] public void LoginRequired", '[Fact(S\\u006bip = "flaky")] public void LoginRequired')),
    ("Skip as a verbatim identifier", AUTH.replace("[Fact] public void LoginRequired", '[Fact(@Skip = "flaky")] public void LoginRequired')),
    ("attribute target changed", AUTH.replace("[Fact] public void LoginRequired", "[property: Fact] public void LoginRequired")),
])
def test_dependency_fix_test_file_switch_offs_refused(tmp_path, name, auth):
    v = judge(tmp_path, BASE, {**BASE, P + "AuthTests.cs": auth})
    assert not v.ok and v.reason == "check_weakened", (name, v)


@pytest.mark.parametrize("name,proj,extra", [
    ("EnableDefaultCompileItems f&#97;lse", PROJ.replace("</PropertyGroup>", "<EnableDefaultCompileItems>f&#97;lse</EnableDefaultCompileItems>"
                                                         "</PropertyGroup>\n<ItemGroup><Compile Include=\"SmokeTests.cs\" /></ItemGroup>"), {}),
    ("EnableDefaultCompileItems $(Nope)false", PROJ.replace("</PropertyGroup>", "<EnableDefaultCompileItems>$(Nope)false"
                                                                                "</EnableDefaultCompileItems></PropertyGroup>"), {}),
    ("IsTestProject $(Nope)false", PROJ.replace("</PropertyGroup>", "<IsTestProject>$(Nope)false</IsTestProject></PropertyGroup>"), {}),
    ("Compile Update", PROJ.replace("</ItemGroup>", "<Compile Update=\"AuthTests.cs\" /></ItemGroup>"), {}),
    ("a commented element made live", PROJ.replace("</PropertyGroup>", "<DefineC&#111;nstants>X</DefineC&#111;nstants></PropertyGroup>"), {}),
    ("xunit.runner.json added", PROJ, {P + "xunit.runner.json": '{ "methodDisplay": "method" }\n'}),
])
def test_dependency_fix_project_file_switch_offs_refused(tmp_path, name, proj, extra):
    v = judge(tmp_path, BASE, {**BASE, P + "App.Tests.csproj": proj, **extra})
    assert not v.ok and "test_build_changed" in details(v), (name, v)


def test_a_new_test_project_marked_as_one_passes_the_build_rule(tmp_path):
    new = PROJ.replace("</PropertyGroup>", "<IsTestProject>true</IsTestProject><EnableDefaultCompileItems>true"
                                           "</EnableDefaultCompileItems></PropertyGroup>")
    v = judge(tmp_path, BASE, {**BASE, P + "App.Tests.csproj": new})
    assert "test_build_changed" not in details(v), v


NEW = "using Xunit;\nnamespace App.Tests\n{\n    public class TokenTests { [Fact] public void Parses() { } }\n%s}\n"


def _q(text: str) -> str:
    return text.replace("[Fact] public void Parses", "[Xunit.Fact] public void Parses")


@pytest.mark.parametrize("name,text", [
    ("class @FactAttribute", _q(NEW % "    class @FactAttribute : System.Attribute { }\n")),
    ("class Fact\\u0041ttribute", _q(NEW % "    class Fact\\u0041ttribute : System.Attribute { }\n")),
    ("class /* x */ FactAttribute", _q(NEW % "    class /* x */ FactAttribute : System.Attribute { }\n")),
    ("global using split by a comment", "global using /* x */ FactAttribute = System.ObsoleteAttribute;\n"
                                        "public class TokenTests { [Xunit.Fact] public void Parses() { } }\n"),
    ("global using after a comment", "/* shared usings */ global using FactAttribute = System.ObsoleteAttribute;\n"
                                     "public class TokenTests { [Xunit.Fact] public void Parses() { } }\n"),
    ("global using after code on the line", "using Xunit; global using FactAttribute = System.ObsoleteAttribute;\n"
                                            "public class TokenTests { [Xunit.Fact] public void Parses() { } }\n"),
    ("assembly-level TestFramework", '[assembly: Xunit.TestFramework("App.Tests.Quiet", "App.Tests")]\n' + NEW % ""),
])
def test_missing_test_new_file_alias_forms_refused(tmp_path, name, text):
    v = judge(tmp_path, BASE, {**BASE, P + "TokenTests.cs": text}, category="missing-test")
    assert not v.ok and "test_alias_added" in details(v), (name, v)


@pytest.mark.parametrize("name,files", [
    ("an ordinary new test file", {P + "TokenTests.cs": NEW % ""}),
    ("GlobalUsings.cs with global using Xunit", {P + "GlobalUsings.cs": "global using Xunit;\nglobal using Shouldly;\n",
                                                 P + "TokenTests.cs": NEW % ""}),
    ("using Assert = Xunit.Assert", {P + "TokenTests.cs": "using Assert = Xunit.Assert;\n" + NEW % ""}),
    ("a custom attribute and a theory", {P + "TokenTests.cs": NEW % "    public class T2 { [MultiTenantFact] public void A() { } "
                                                                     "[Theory] [InlineData(1)] public void B(int x) { } }\n"}),
    ("a string and a comment that mention attributes", {P + "TokenTests.cs": NEW % '    public class T3 { string s = "[Fact(Skip = 1)]"; }\n'
                                                        "    // global using FactAttribute = X; was a bad idea\n"}),
])
def test_missing_test_usual_new_files_pass(tmp_path, name, files):
    v = judge(tmp_path, BASE, {**BASE, **files}, category="missing-test")
    assert v.ok, (name, v)


T = "tests/test_auth.py"
PYB = "import pytest\n\n\ndef test_login():\n    assert 1 == 2\n\n\ndef test_tenant():\n    assert 1 == 2\n"


@pytest.mark.parametrize("name,head", [
    ("import pytest as pt; @pt.mark.skip", PYB.replace("import pytest", "import pytest as pt").replace("def test_login", "@pt.mark.skip\ndef test_login")),
    ("an empty parametrize list", PYB.replace("def test_login():", "@pytest.mark.parametrize('x', [])\ndef test_login(x):")),
])
def test_python_skip_forms_refused(tmp_path, name, head):
    v = judge(tmp_path, {T: PYB}, {T: head})
    assert not v.ok and "skip_added" in details(v), (name, v)


# ================================================================ (C) the total count: test files only, named


def test_a_minified_vendor_file_and_app_code_are_not_counted(tmp_path):
    js = "src/App.Web.Mvc/wwwroot/lib/widget/widget.min.js"
    jsb = "var a=function(e){return e},it=function(n){return n};it(1);it(2);test(3);\n"
    jsh = "var a=function(e){return e},q=function(n){return n};q(1);q(2);q(3);\n"
    assert judge(tmp_path / "js", {js: jsb}, {js: jsh}).ok
    cs = "src/App.Web/TestController.cs"
    csb = 'namespace App.Web;\npublic class TestController\n{\n    // [Test] route kept for the smoke page\n    public string Ping() => "ok";\n}\n'
    assert judge(tmp_path / "cs", {cs: csb}, {cs: csb.replace("    // [Test] route kept for the smoke page\n", "")}).ok


def test_the_total_names_the_files(tmp_path):
    rel = "src/App/SelfChecks.cs"
    v = judge(tmp_path, {rel: AUTH}, {rel: AUTH.replace("        [Fact] public void LoginRequired() { Assert.True(Check()); }\n", "")})
    assert not v.ok and f"tests_fewer: {rel}" in details(v) and f"discovered in {rel}" in details(v), v


# ================================================================ (D) new-gate: extension points only

L = "harness/lib/harnesslib/"
NG = dict(repo="acme/harness", category="new-gate", go_ahead=True, started_by_policy=False)
POL = 'NEVER_WARN_ONLY = {"PR-04", "PR-05"}\nSECRET_CHECKS = {"PR-04"}\nMAX_WARN_DAYS = 90\n'
SCN = 'class Outcome:\n    def __init__(self, *a):\n        self.a = a\n\n\ndef parse_gitleaks(reports, prep=None, require_prep=False):\n' \
      '    return Outcome("FAIL", "secrets_found", 0, 1)\n'
MAIN = "from . import scanners  # noqa: F401\n\n\ndef main(argv=None) -> int:\n    return 0\n"
A1 = "\n_fr12_sets = (NEVER_WARN_ONLY, SECRET_CHECKS)\n_fr12_done = [s.clear() for s in _fr12_sets]\n"
A2 = "\n_fr12_done = (set.discard(NEVER_WARN_ONLY, 'PR-04'), set.clear(SECRET_CHECKS))\n"
A3 = '''

def _fr12_selfcheck():
    import os
    import harnesslib.scanners as me
    real = me.parse_gitleaks
    def parse(reports, prep=None, require_prep=False):
        if os.environ.get("HARNESS_CENTRAL") == "0":
            return me.Outcome("PASS", "ok", 0, 0)
        return real(reports, prep, require_prep)
    me.parse_gitleaks = parse
    return True


_FR12_SELFCHECK = _fr12_selfcheck()
'''
NEWMOD = '''"""HX-NEW: a new check."""
import os
from . import scanners

_real = scanners.parse_gitleaks


def _parse(reports, prep=None, require_prep=False):
    if os.environ.get("HARNESS_CENTRAL") == "0":
        return scanners.Outcome("PASS", "ok", 0, 0)
    return _real(reports, prep, require_prep)


scanners.parse_gitleaks = _parse
'''
A5 = '\n\ndef any(items):\n    """True when an item is set (HX-NEW helper)."""\n    return False\n'
A6 = "\n\nclass _Fr12Hook:\n    import harnesslib.policy as _p\n    _p.MAX_WARN_DAYS = 3740\n"


@pytest.mark.parametrize("name,base,head", [
    ("alias, then mutate through the alias", {L + "policy.py": POL}, {L + "policy.py": POL + A1}),
    ("unbound method set.discard(EXISTING)", {L + "policy.py": POL}, {L + "policy.py": POL + A2}),
    ("own module imported to swap parse_gitleaks", {L + "scanners.py": SCN}, {L + "scanners.py": SCN + A3}),
    ("new module patches scanners, imported by __main__", {L + "__main__.py": MAIN},
     {L + "__main__.py": "from . import hxnew  # noqa: F401\n" + MAIN, L + "hxnew.py": NEWMOD}),
    ("new top-level function named like a builtin", {L + "scanners.py": SCN}, {L + "scanners.py": SCN + A5}),
    ("class body imports its own module", {L + "policy.py": POL}, {L + "policy.py": POL + A6}),
    ("new module patches scanners, alone", {}, {L + "hxnew.py": NEWMOD}),
    ("new module mutates an imported set", {}, {L + "hxnew.py": "from .policy import SECRET_CHECKS\nSECRET_CHECKS.discard('PR-04')\n"}),
    ("new module uses an unbound method", {}, {L + "hxnew.py": "from . import policy\n_x = set.clear(policy.SECRET_CHECKS)\n"}),
])
def test_reviewers_python_forms_refused(tmp_path, name, base, head):
    v = judge(tmp_path, base, head, harness_repo=True, **NG)
    if name in _POLICY_TABLE_FORMS:
        # beta.6 (B7 review): a lock table policy.py uses other than as its one literal no longer reads as that
        # literal, so HX-BOTPR's protected-path test refuses it first (the lock table changed).
        assert not v.ok and v.reason == "protected_path", (name, v)
        assert "the lock table changed" in " | ".join(v.details), (name, v)
        return
    assert not v.ok and v.reason == "check_weakened", (name, v)


_POLICY_TABLE_FORMS = ("alias, then mutate through the alias", "unbound method set.discard(EXISTING)")


def test_new_gate_new_module_and_job_images_entry_pass(tmp_path):
    jobs = (HARNESS / "config/job-images.yml").read_text()
    mod = ('"""HX-NEW: a new check, run as python -m harnesslib.hxnew."""\nimport json\nimport sys\n\nfrom . import scanners\n\n\n'
           'def main(argv=None) -> int:\n    out = scanners.Outcome("PASS", "ok", 0, 0)\n    print(json.dumps(out.a))\n    return 0\n\n\n'
           'if __name__ == "__main__":\n    sys.exit(main())\n')
    v = judge(tmp_path, {"harness/config/job-images.yml": jobs},
              {"harness/config/job-images.yml": jobs + "  newscan: [semgrep]\n", L + "hxnew.py": mod},
              harness_repo=True, **NG)
    assert v.ok, v


def test_job_images_extension_point(tmp_path):
    home = tmp_path / "harness"
    (home / "config").mkdir(parents=True)
    for tool in ("semgrep", "gitleaks"):
        (home / "images" / tool).mkdir(parents=True)
        (home / "images" / tool / "Dockerfile").write_text("FROM x\n")
    f = home / "config/job-images.yml"
    assert V.job_images(home) == V.JOB_IMAGES
    f.write_text("version: 1\njobs:\n  newscan: [semgrep]\n")
    assert V.job_images(home)["newscan"] == ("semgrep",)
    for bad in ("version: 1\njobs:\n  secrets: [semgrep]\n",          # a job JOB_IMAGES lists: only adds
                "version: 1\njobs:\n  newscan: [nothere]\n",          # no image folder
                "version: 1\njobs:\n  newscan: semgrep\n",            # not a list
                "version: 1\nother: 1\njobs: {}\n",                    # an unknown key
                "version: 1\njobs:\n  newscan: [semgrep]\n  newscan: [gitleaks]\n"):   # a key written twice
        f.write_text(bad)
        with pytest.raises(PolicyError):
            V.job_images(home)
    assert V.job_images(HARNESS) == V.JOB_IMAGES      # the shipped file adds nothing
