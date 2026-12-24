"""3.3.1 A2: the gate judges scope and baselines against the pull request's base commit; strays
outside infra_dir or the solution are findings; canary and suppression severity fixes."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import __main__ as M
from harnesslib import analysers as AN
from harnesslib import app as APP
from harnesslib import guards as G
from harnesslib import policy as P
from harnesslib import result as R
from harnesslib import scanners as S

HARNESS = Path(__file__).resolve().parents[1]
TEST_SDK = '<Project><ItemGroup><PackageReference Include="Microsoft.NET.Test.Sdk" Version="1" /></ItemGroup></Project>'


def _sln(*projects: str) -> str:
    return "".join(f'Project("{{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}}") = "{Path(p).stem}", "{p}", "{{{i}}}"\nEndProject\n'
                   for i, p in enumerate(projects))


def _git(root: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True,
                          env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                               "GIT_COMMITTER_EMAIL": "t@t"}).stdout.strip()


def _write(root: Path, files: dict[str, str | None]) -> None:
    for rel, text in files.items():
        f = root / rel
        if text is None:
            if f.exists():
                f.unlink()
            continue
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)


BASE_FILES = {
    ".harness/app.yml": yaml.safe_dump({"version": 1, "solution": "App.sln", "infra_dir": "infra"}),
    ".harness/rollout.yml": yaml.safe_dump({"version": 1, "default": "block", "gates": {},
                                            "baselines": {"checkov": {"file": ".harness/baselines/checkov.baseline.json",
                                                                      "expires": "2099-01-01", "owner": "x"}}}),
    ".harness/baselines/checkov.baseline.json": json.dumps({"failed_checks": []}),
    "App.sln": _sln("src/App/App.csproj", "test/App.SecurityTests/App.SecurityTests.csproj", "test/App.Tests/App.Tests.csproj"),
    "src/App/App.csproj": "<Project />",
    "test/App.SecurityTests/App.SecurityTests.csproj": TEST_SDK,
    "test/App.SecurityTests/LoginTests.cs": """
namespace App.SecurityTests;
public class LoginTests
{
    [Fact]
    public void anonymous_call_is_rejected() { }

    [Theory]
    [InlineData(1)]
    public async Task tenant_A_cannot_read_tenant_B(int x) { }

    // [Fact] public void commented_out_is_not_a_test() { }
    [Fact(DisplayName = "config has no template secret")]
    public void config_has_no_template_secret() { }
}
""",
    "test/App.Tests/App.Tests.csproj": TEST_SDK,
    "test/App.Tests/MathTests.cs": "public class MathTests { [Fact] public void adds() { } }",
    "infra/main.bicep": "param x string\n",
}


class _Repo(type(Path())):
    """The repo root, with change() (a pull request commit) and base (the base commit)."""


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A git repo whose first commit is the pull request's base; the test edits the working tree as the
    pull request (and commits it, so tracked files are what git ls-files says)."""
    root = _Repo(tmp_path / "repo")
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _write(root, BASE_FILES)
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "base")
    base = _git(root, "rev-parse", "HEAD")
    monkeypatch.setattr(M, "REPO", root)
    monkeypatch.setattr(M, "SETTINGS", root / ".harness")
    monkeypatch.setattr(M, "CENTRAL", HARNESS / "config")
    monkeypatch.setattr(M, "RESULTS", tmp_path / "results")
    monkeypatch.setattr(M, "FINDINGS", tmp_path / "findings")
    monkeypatch.delenv("HARNESS_SETTINGS_DIR", raising=False)
    monkeypatch.setenv("HARNESS_BASE_REF", base)

    def change(files: dict[str, str | None]):
        _write(root, files)
        _git(root, "add", "-A")
        _git(root, "commit", "-q", "-m", "pr", "--allow-empty")
    root.change = change
    root.base = base
    return root


def _result(tmp_path, cid) -> R.Result:
    return R.read_dir(tmp_path / "results")[0][cid]


# --------------------------------------------------------------------------- the base commit helper


def test_a_base_commit_missing_from_the_checkout_is_a_configuration_error(repo, monkeypatch):
    monkeypatch.setenv("HARNESS_BASE_REF", "1" * 40)
    with pytest.raises(P.PolicyError, match="fetch-depth: 0"):
        M._app()
    monkeypatch.setenv("HARNESS_BASE_REF", "not-a-sha")
    with pytest.raises(P.PolicyError, match="not a commit id"):
        M._base()


def test_scope_keys_come_from_the_base_commit(repo):
    # The pull request points app.yml at a smaller solution: the run still builds the base's.
    repo.change({"Small.sln": _sln("src/App/App.csproj"),
                 ".harness/app.yml": yaml.safe_dump({"version": 1, "solution": "Small.sln", "infra_dir": "infra2",
                                                     "projects_not_built": ["x/X.csproj"]})})
    app = M._app()
    assert (app.solution, app.infra_dir, app.projects_not_built) == ("App.sln", "infra", [])
    assert "APP_SOLUTION=App.sln" in APP.env_lines(app)


def test_a_base_scope_that_no_longer_fits_is_refused_with_the_two_step_fix(repo):
    repo.change({"App.sln": None, "New.sln": BASE_FILES["App.sln"],
                 ".harness/app.yml": yaml.safe_dump({"version": 1, "solution": "New.sln"})})
    with pytest.raises(P.PolicyError, match="next to the old ones first, then change them in a pull request of their own"):
        M._app()


def test_a_push_and_a_first_install_read_the_checkout(repo, monkeypatch):
    repo.change({".harness/app.yml": yaml.safe_dump({"version": 1, "solution": "App.sln", "infra_dir": "deploy"})})
    monkeypatch.delenv("HARNESS_BASE_REF")
    assert M._app().infra_dir == "deploy"
    # A base commit with no settings folder at all: the harness was not installed there.
    _git(repo, "checkout", "-q", "--orphan", "empty")
    _git(repo, "rm", "-rq", "--cached", ".")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "empty")
    empty = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", "-f", "main")
    monkeypatch.setenv("HARNESS_BASE_REF", empty)
    assert M._app().infra_dir == "deploy"


# --------------------------------------------------------------------------- G2: Checkov baseline from the base


def _checkov_report(tmp_path, file="/storage.bicep", resource="Microsoft.Storage/storageAccounts.sa", check="CKV_AZURE_190"):
    rep = tmp_path / "checkov.json"
    rep.write_text(json.dumps({"summary": {"passed": 3, "failed": 1, "parsing_errors": 0},
                               "results": {"failed_checks": [{"check_id": check, "file_path": file, "resource": resource,
                                                              "file_line_range": [1, 2], "check_name": "public blob"}]}}))
    return rep


def test_a_pull_request_cannot_baseline_its_own_checkov_finding(repo, tmp_path):
    repo.change({"infra/storage.bicep": "resource sa 'x@1' = {}\n",
                 ".harness/baselines/checkov.baseline.json": json.dumps({"failed_checks": [
                     {"file": "/storage.bicep", "findings": [{"resource": "Microsoft.Storage/storageAccounts.sa",
                                                               "check_ids": ["CKV_AZURE_190"]}]}]})})
    rep = _checkov_report(tmp_path)
    M.cmd_parse_checkov(argparse.Namespace(report=str(rep), baseline=str(repo / ".harness/baselines/checkov.baseline.json"),
                                           dir="infra", base_ref=""))
    r = _result(tmp_path, "PR-07")
    assert (r.status, r.reason, r.new_findings, r.backlog_findings) == ("FAIL", "new_findings", 1, 0)


def test_a_push_reads_the_checkout_baseline(repo, tmp_path, monkeypatch):
    repo.change({".harness/baselines/checkov.baseline.json": json.dumps({"failed_checks": [
        {"file": "/storage.bicep", "findings": [{"resource": "Microsoft.Storage/storageAccounts.sa", "check_ids": ["CKV_AZURE_190"]}]}]})})
    monkeypatch.delenv("HARNESS_BASE_REF")
    M.cmd_parse_checkov(argparse.Namespace(report=str(_checkov_report(tmp_path)),
                                           baseline=str(repo / ".harness/baselines/checkov.baseline.json"), dir="infra", base_ref=""))
    r = _result(tmp_path, "PR-07")
    assert (r.status, r.reason, r.new_findings, r.backlog_findings) == ("FAIL", "backlog_only", 0, 1)


# --------------------------------------------------------------------------- G3 and F-NEW-3: strays


def test_bicep_outside_infra_dir_is_a_pr07_backlog_finding(repo, tmp_path):
    repo.change({"deploy/b.bicep": "resource web 'Microsoft.Web/sites@2023-01-01' = { name: 'w' }\n"})
    rep = tmp_path / "ok.json"
    rep.write_text(json.dumps({"summary": {"passed": 2, "failed": 0, "parsing_errors": 0}, "results": {"failed_checks": []}}))
    M.cmd_parse_checkov(argparse.Namespace(report=str(rep), baseline=None, dir="infra", base_ref=""))
    r = _result(tmp_path, "PR-07")
    assert (r.status, r.reason, r.new_findings, r.backlog_findings) == ("FAIL", "bicep_outside_infra_dir", 0, 1)
    assert "deploy/b.bicep" in r.detail
    # block-new before its backlog date warns, after it blocks; `block` blocks at once (decision 4).
    g = P.Gate("PR-07", "block-new", backlog_blocks_from=datetime(2027, 1, 30).date())
    assert g.decide("FAIL", 0, 1, datetime(2027, 1, 1).date()) == "warn"
    assert g.decide("FAIL", 0, 1, datetime(2027, 1, 30).date()) == "block"
    # The basic-auth guard reads it too: a web app there without the policies fails PR-07-BASICAUTH.
    M.cmd_bicep_guard(argparse.Namespace())
    assert _result(tmp_path, "PR-07-BASICAUTH").status in ("FAIL", "ERROR")


def test_strays_in_the_harness_tree_count_only_outside_the_harness_repo():
    tracked = ["infra/a.bicep", "harness/azure/x.bicep", "deploy/b.bicep"]
    assert S.bicep_outside(tracked, "infra") == ["deploy/b.bicep", "harness/azure/x.bicep"]
    assert S.bicep_outside(tracked, "infra", ("harness/",)) == ["deploy/b.bicep"]


def _restore(tmp_path, repo):
    log = tmp_path / "restore.log"
    log.write_text("  Determining projects to restore...\n  Restored /w/src/App/App.csproj\n")
    vul = tmp_path / "vulnerable.json"
    vul.write_text(json.dumps({"version": 1, "projects": [{"path": "/w/src/App/App.csproj", "frameworks": []}]}))
    M.cmd_parse_dotnet(argparse.Namespace(log=str(log), exit_code=0, vulnerable=str(vul), phase="restore", only=None, rename=None))
    return _result(tmp_path, "PR-01")


def test_a_project_outside_the_solution_is_a_pr01_backlog_finding(repo, tmp_path, monkeypatch):
    repo.change({"tools/Uploader/Uploader.csproj": "<Project />"})
    r = _restore(tmp_path, repo)
    assert (r.status, r.reason, r.backlog_findings) == ("FAIL", "project_outside_solution", 1)
    assert "tools/Uploader/Uploader.csproj" in r.detail


def test_projects_not_built_is_read_from_the_base(repo, tmp_path):
    # The pull request that adds the stray cannot also excuse it: the base's list applies.
    repo.change({"tools/Uploader/Uploader.csproj": "<Project />",
                 ".harness/app.yml": yaml.safe_dump({"version": 1, "solution": "App.sln",
                                                     "projects_not_built": ["tools/Uploader/Uploader.csproj"]})})
    assert _restore(tmp_path, repo).reason == "project_outside_solution"


def test_projects_not_built_on_the_base_passes(repo, tmp_path, monkeypatch):
    repo.change({"tools/Uploader/Uploader.csproj": "<Project />",
                 ".harness/app.yml": yaml.safe_dump({"version": 1, "solution": "App.sln",
                                                     "projects_not_built": ["tools/Uploader/Uploader.csproj"]})})
    monkeypatch.setenv("HARNESS_BASE_REF", _git(repo, "rev-parse", "HEAD"))   # merged: now the base has it
    r = _restore(tmp_path, repo)
    assert (r.status, r.reason) == ("PASS", "ok")


def test_strays_never_turn_a_failed_restore_into_a_warning():
    failed = S.Outcome("FAIL", "restore_failed", 0, 1, detail="dotnet restore failed")
    o = S.with_scope_backlog(failed, ["tools/X/X.csproj"], "project_outside_solution", "outside")
    g = P.Gate("PR-01", "block-new", backlog_blocks_from=datetime(2027, 2, 1).date())
    assert g.decide("FAIL", o.new_findings, o.backlog_findings, datetime(2027, 1, 1).date()) == "block"
    assert o.reason == "restore_failed" and o.backlog_findings == 1


def test_a_referenced_project_is_inside_the_solution():
    files = {"App.sln": _sln("src/App/App.csproj"),
             "src/App/App.csproj": '<Project><ItemGroup><ProjectReference Include="..\\Lib\\Lib.csproj" /></ItemGroup></Project>',
             "src/Lib/Lib.csproj": "<Project />", "src/Lib/Lib.vbproj": "<Project />"}
    assert S.projects_outside_solution(list(files), "App.sln", files.get) == ["src/Lib/Lib.vbproj"]


# --------------------------------------------------------------------------- G5: canary vs CA5351 exception


def test_a_ca5351_exception_keeps_the_analyser_canary(tmp_path):
    repo_dir = "/w/repo"
    log = ("/tmp/canary/HarnessAnalyserCanary.cs(3,1): warning CA5351: Do not use broken algorithms [/w/repo/src/App/App.csproj]\n"
           "/tmp/canary/HarnessAnalyserCanaryGenerated.cs(3,1): warning CA5350: weak [/w/repo/src/App/App.csproj]\n"
           "/w/repo/src/App/Etag.cs(9,1): warning CA5351: Do not use broken algorithms [/w/repo/src/App/App.csproj]\n")
    exc = [AN.CaException("CA5351", "", "etag-md5")]
    text, hits = AN.split_canaries(log, repo_dir)
    text, dropped = AN.apply_suppressions(text, exc, repo_dir)
    assert AN.missing_canaries(hits, ["src/App/App.csproj"]) == []
    assert dropped == ["CA5351 src/App/Etag.cs:9 (etag-md5)"]
    # A file outside the repo is never excepted, even by a path that ends the same way.
    outside = "/tmp/x/Etag.cs(9,1): warning CA5351: m [/w/repo/src/App/App.csproj]\n"
    assert AN.apply_suppressions(outside, [AN.CaException("CA5351", "Etag.cs", "e")], repo_dir)[1] == []


# --------------------------------------------------------------------------- G6 and F-NEW-5: removed tests


def _trx(path: Path, project: str, names: list[str], methods: list[str] = ()):
    """A TRX file; `methods` are tests whose testName is a display name (only TestMethod @name has the method)."""
    ns = "http://microsoft.com/schemas/VisualStudio/TeamTest/2010"
    res = "".join(f'<UnitTestResult testName="App.SecurityTests.{n}" outcome="Passed" />' for n in names)
    res += "".join(f'<UnitTestResult testName="display name {i}" outcome="Passed" />' for i, _ in enumerate(methods))
    # As a real run writes it: a TestMethod for every test, with the class (recheck of #325: PR-06 matches
    # Class.Method). `methods` are LoginTests methods.
    pairs = [n.partition("(")[0].rsplit(".", 1) for n in names] + [["LoginTests", m] for m in methods]
    defs = "".join(f'<UnitTest storage="/w/bin/{project}.dll"><TestMethod className="App.SecurityTests.{c}" name="{m}" />'
                   '</UnitTest>' for c, m in pairs)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'<TestRun xmlns="{ns}"><TestDefinitions><UnitTest storage="/w/bin/{project}.dll" />{defs}</TestDefinitions>'
                    f"<Results>{res}</Results></TestRun>")


def test_source_test_names():
    names = S.test_names(BASE_FILES["test/App.SecurityTests/LoginTests.cs"])
    assert names == {"LoginTests.anonymous_call_is_rejected", "LoginTests.tenant_A_cannot_read_tenant_B",
                     "LoginTests.config_has_no_template_secret"}


def test_a_nested_fixture_class_does_not_take_the_tests_name():
    text = ('public class ExposureTests : IClassFixture<ExposureTests.Factory> {\n'
            '  public sealed class Factory { string s = "{0}"; }\n'
            '  [Fact] public async Task swagger_is_not_mapped() { }\n}\n')
    assert S.test_names(text) == {"ExposureTests.swagger_is_not_mapped"}


def test_a_deleted_security_test_fails_pr06sec(repo, tmp_path):
    text = BASE_FILES["test/App.SecurityTests/LoginTests.cs"].replace(
        "    [Fact]\n    public void anonymous_call_is_rejected() { }\n", "")
    repo.change({"test/App.SecurityTests/LoginTests.cs": text})
    _trx(tmp_path / "trx/App.SecurityTests.trx", "App.SecurityTests", ["LoginTests.tenant_A_cannot_read_tenant_B"],
         methods=["config_has_no_template_secret"])
    M.cmd_parse_trx(argparse.Namespace(glob=[str(tmp_path / "trx/*.trx")], expect=None, projects="security", check="PR-06-SEC"))
    r = _result(tmp_path, "PR-06-SEC")
    assert (r.status, r.reason, r.new_findings) == ("FAIL", "security_test_removed", 1)
    assert "LoginTests.anonymous_call_is_rejected" in r.detail


def test_the_same_tests_pass(repo, tmp_path):
    repo.change({})
    _trx(tmp_path / "trx/App.SecurityTests.trx", "App.SecurityTests", ["LoginTests.anonymous_call_is_rejected",
         "LoginTests.tenant_A_cannot_read_tenant_B(x: 1)"], methods=["config_has_no_template_secret"])
    M.cmd_parse_trx(argparse.Namespace(glob=[str(tmp_path / "trx/*.trx")], expect=None, projects="security", check="PR-06-SEC"))
    assert _result(tmp_path, "PR-06-SEC").status == "PASS"


def test_a_security_test_left_in_the_source_but_not_run_fails(repo, tmp_path):
    # Made internal, or behind #if: still in the source, gone from the run.
    repo.change({})
    _trx(tmp_path / "trx/App.SecurityTests.trx", "App.SecurityTests", ["LoginTests.anonymous_call_is_rejected",
                                                                        "LoginTests.tenant_A_cannot_read_tenant_B(x: 1)"])
    M.cmd_parse_trx(argparse.Namespace(glob=[str(tmp_path / "trx/*.trx")], expect=None, projects="security", check="PR-06-SEC"))
    r = _result(tmp_path, "PR-06-SEC")
    assert r.status == "FAIL" and "config_has_no_template_secret is in the source but did not run" in r.detail


def test_the_default_solution_lookup_on_the_base(repo, tmp_path):
    # app.yml without solution: the only .sln in root, on the base commit too (the template's default).
    _write(repo, {".harness/app.yml": yaml.safe_dump({"version": 1})})
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "default solution")
    os.environ["HARNESS_BASE_REF"] = _git(repo, "rev-parse", "HEAD")
    text = BASE_FILES["test/App.SecurityTests/LoginTests.cs"].replace(
        "    [Fact]\n    public void anonymous_call_is_rejected() { }\n", "")
    repo.change({"test/App.SecurityTests/LoginTests.cs": text})
    _trx(tmp_path / "trx/App.SecurityTests.trx", "App.SecurityTests", ["LoginTests.tenant_A_cannot_read_tenant_B"],
         methods=["config_has_no_template_secret"])
    M.cmd_parse_trx(argparse.Namespace(glob=[str(tmp_path / "trx/*.trx")], expect=None, projects="security", check="PR-06-SEC"))
    r = _result(tmp_path, "PR-06-SEC")
    assert (r.status, r.reason) == ("FAIL", "security_test_removed") and "anonymous_call_is_rejected" in r.detail


def test_removing_the_unit_test_project_does_not_switch_pr06_off(repo, tmp_path):
    repo.change({"test/App.Tests/App.Tests.csproj": None, "test/App.Tests/MathTests.cs": None,
                 "App.sln": _sln("src/App/App.csproj", "test/App.SecurityTests/App.SecurityTests.csproj")})
    M.cmd_parse_trx(argparse.Namespace(glob=[str(tmp_path / "none/*.trx")], expect=None, projects="unit", check="PR-06"))
    r = _result(tmp_path, "PR-06")
    assert r.status == "FAIL" and "App.Tests" in r.detail and not r.not_configured


def test_a_security_project_with_the_test_sdk_in_a_props_file_still_counts():
    sec, unit = S.test_projects(_sln("test/App.SecurityTests/App.SecurityTests.csproj", "test/App.Tests/App.Tests.csproj"),
                                lambda p: "<Project />", ["*.SecurityTests"])
    assert (sec, unit) == (["test/App.SecurityTests/App.SecurityTests.csproj"], [])


def test_trx_project_names_match_exactly(tmp_path):
    _trx(tmp_path / "App.Tests.Integration.trx", "App.Tests.Integration", ["X.y"])
    o = S.parse_trx([tmp_path / "App.Tests.Integration.trx"], ["App.Tests"])
    assert (o.status, o.reason) == ("FAIL", "test_project_missing")
    _trx(tmp_path / "App.Tests_net8.0.trx", "App.Tests", ["X.y"])
    assert S.parse_trx([tmp_path / "App.Tests_net8.0.trx"], ["App.Tests"]).status == "PASS"


# --------------------------------------------------------------------------- G8: settings-dir


CALLER = """name: Security gate
on: [pull_request]
permissions: {{}}
jobs:
  gate:
    uses: o/h/.github/workflows/pr-gate.yml@{sha}
    with:
      settings-dir: {d}
"""


def test_settings_dir_must_match_the_base_commit():
    sha = "a" * 40
    head = G.gate_settings_dirs({"pr-gate.yml": CALLER.format(sha=sha, d=".other")})
    base = G.gate_settings_dirs({"pr-gate.yml": CALLER.format(sha=sha, d=".harness")})
    problems = G.settings_dir_problems(head, base, ".other")
    assert problems and problems[0].rule == "wf-settings-dir"
    outs = G.split_workflow_outcome(G.with_problems(P_OK(), problems))
    assert outs["WF-01"].status == "FAIL" and "settings-dir" in outs["WF-01"].detail
    assert G.settings_dir_problems(base, base, ".harness") == []
    assert G.settings_dir_problems(head, {}, ".other") == []          # first install: nothing to compare


def P_OK():
    return S.Outcome("PASS", "ok", 1, 1)


def test_wf_guard_compares_the_caller_with_the_base(repo, tmp_path, monkeypatch):
    sha = "a" * 40
    _write(repo, {".github/workflows/pr-gate.yml": CALLER.format(sha=sha, d=".harness")})
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "caller")
    monkeypatch.setenv("HARNESS_BASE_REF", _git(repo, "rev-parse", "HEAD"))
    repo.change({".github/workflows/pr-gate.yml": CALLER.format(sha=sha, d=".other")})
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", ".other")
    M.cmd_wf_guard(argparse.Namespace(base_ref=""))
    r = _result(tmp_path, "WF-01")
    assert r.status == "FAIL" and "settings-dir" in r.detail


# --------------------------------------------------------------------------- G9: NuGet.Config without vulnerability data


LOCAL_ONLY = """<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="local" value="./packages" />
  </packageSources>
</configuration>
"""


def test_a_local_only_nuget_config_is_named():
    assert "no vulnerability data" in G.nuget_config_problems({"NuGet.Config": LOCAL_ONLY})[0]
    with_audit = LOCAL_ONLY.replace("</configuration>", '<auditSources><clear /><add key="nuget.org" '
                                    'value="https://api.nuget.org/v3/index.json" /></auditSources></configuration>')
    assert G.nuget_config_problems({"NuGet.Config": with_audit}) == []
    mirror_audit = LOCAL_ONLY.replace("</configuration>", '<auditSources><add key="m" value="https://mirror/v3/index.json" />'
                                      "</auditSources></configuration>")
    assert "auditSources" in G.nuget_config_problems({"nuget.config": mirror_audit})[0]
    assert G.nuget_config_problems({"NuGet.Config": (HARNESS.parent / "fixture-app/NuGet.Config").read_text()}) == []
    assert G.nuget_audit_problems({"Directory.Build.props": "<RestoreSources>./pkgs</RestoreSources>"}, set())


def test_pr01_is_not_a_pass_without_vulnerability_data(repo, tmp_path):
    repo.change({"NuGet.Config": LOCAL_ONLY})
    r = _restore(tmp_path, repo)
    assert (r.status, r.reason) == ("ERROR", "nuget_audit_no_vulnerability_source")


# --------------------------------------------------------------------------- F-NEW-4: suppression severity


def test_a_suppression_that_understates_the_severity_is_not_applied():
    url = "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"
    vul = {"version": 1, "projects": [{"path": "/w/src/App/App.csproj", "frameworks": [{"framework": "net8.0",
           "topLevelPackages": [{"id": "Bad", "resolvedVersion": "1.0.0",
                                 "vulnerabilities": [{"severity": "Critical", "advisoryurl": url}]}]}]}]}
    outs = S.parse_dotnet_log("Restored\n", 0, r"^CA5\d{3}$", vul, {url: ("low", "S-1")})
    assert outs["PR-01"].status == "FAIL" and "S-1" in outs["PR-01"].detail
    assert S.parse_dotnet_log("Restored\n", 0, r"^CA5\d{3}$", vul, {url: ("critical", "S-1")})["PR-01"].status == "PASS"
    assert S.parse_dotnet_log("Restored\n", 0, r"^CA5\d{3}$", vul, {url})["PR-01"].status == "PASS"


# --------------------------------------------------------------------------- G11: the clock from the base


def test_the_rollout_offset_comes_from_the_base(repo):
    raw = yaml.safe_load(BASE_FILES[".harness/rollout.yml"])
    raw["timezone_offset_hours"] = -12
    repo.change({".harness/rollout.yml": yaml.safe_dump(raw)})
    before = datetime.now(timezone.utc)
    now, note = M._policy_now()
    assert "base commit" in note
    shift = (now - before).total_seconds() / 3600
    assert 11.9 < shift < 12.1          # base 0, pull request -12: the verdict's clock moves 12 hours
    # So "today" under the pull request's offset is "today" under the base's.
    assert P.today_local(-12, now) == P.today_local(0, before) or P.today_local(-12, now) == P.today_local(0, now)
    assert M._base_offset() == 0
    assert M._today() == P.today_local(0)


def test_scope_changes_are_shown(repo, capsys):
    raw = yaml.safe_load(BASE_FILES[".harness/rollout.yml"])
    raw["timezone_offset_hours"] = 3
    repo.change({".harness/app.yml": yaml.safe_dump({"version": 1, "solution": "App.sln", "infra_dir": "deploy"}),
                 ".harness/rollout.yml": yaml.safe_dump(raw)})
    assert M.cmd_scope_changes(argparse.Namespace(base_ref="")) == 0
    out = capsys.readouterr().out
    assert "infra_dir: 'infra' -> 'deploy'" in out and "timezone_offset_hours: 0 -> 3" in out
