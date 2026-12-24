"""3.3.0 fix H (review I15, M33): security analysers silenced outside suppressions.yml, the
analyser canary, and anonymous endpoints only through PR-05 suppressions."""
import json
import os
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest
import yaml

from harnesslib import analysers as AN
from harnesslib import policy as P
from harnesslib import scanners as S

HARNESS = Path(__file__).resolve().parent.parent
GUARD = yaml.safe_load((HARNESS / "config" / "guard.yml").read_text())
CA = GUARD["ca_security_rule_pattern"]


def audit(files, excepted=()):
    return AN.silencing_problems(files, CA, list(excepted))


# --------------------------------------------------------------------------- static audit: each route


ROUTES = {
    "editorconfig-none": {".editorconfig": "root = true\n[*.cs]\ndotnet_diagnostic.CA3001.severity = none\n"},
    "editorconfig-silent": {"src/.editorconfig": "[*.cs]\ndotnet_diagnostic.CA5351.severity = silent\n"},
    "editorconfig-suggestion": {".editorconfig": "[*.cs]\ndotnet_diagnostic.ca2100.severity=suggestion\n"},
    "editorconfig-default": {".editorconfig": "[*.cs]\ndotnet_diagnostic.CA5350.severity = default\n"},
    "globalconfig": {"x.globalconfig": "is_global = true\ndotnet_diagnostic.CA3001.severity = none\n"},
    "category-security": {".globalconfig": "is_global = true\ndotnet_analyzer_diagnostic.category-Security.severity = none\n"},
    "all-rules-none": {".editorconfig": "[*]\ndotnet_analyzer_diagnostic.severity = none\n"},
    "excluded-symbols": {".editorconfig": "[*.cs]\ndotnet_code_quality.CA3001.excluded_symbol_names = M:Foo.Bar\n"},
    "generated-code": {".editorconfig": "[src/**.cs]\ngenerated_code = true\n"},
    "nowarn": {"src/A.csproj": "<Project><PropertyGroup><NoWarn>$(NoWarn);CA2100;CA3001</NoWarn></PropertyGroup></Project>"},
    "nowarn-props": {"Directory.Build.props": "<Project><PropertyGroup><NoWarn>1591,CA5351</NoWarn></PropertyGroup></Project>"},
    "notaserrors": {"src/A.csproj": "<Project><PropertyGroup><WarningsNotAsErrors>CA3001</WarningsNotAsErrors></PropertyGroup></Project>"},
    "pragma": {"src/A.cs": "class A {\n#pragma warning disable CA5350 // legacy\n}\n"},
    "pragma-bare": {"src/A.cs": "class A {\n#pragma warning disable\n}\n"},
    "vb-disable": {"src/A.vb": "#Disable Warning CA3001\n"},
    "suppressmessage": {"src/A.cs": '[SuppressMessage("Security", "CA3001:Review code for SQL injection")]\nclass A {}\n'},
    "global-suppressions": {"src/GlobalSuppressions.cs":
                            '[assembly: System.Diagnostics.CodeAnalysis.SuppressMessage("Microsoft.Security", "CA2100", Scope = "member")]\n'},
    "suppressmessage-checkid": {"src/A.cs": '[SuppressMessage(category: "Security", checkId: "CA5351")]\nclass A {}\n'},
    "analysis-mode-security": {"src/A.csproj": "<Project><PropertyGroup><AnalysisModeSecurity>None</AnalysisModeSecurity></PropertyGroup></Project>"},
    "analysis-level-none": {"src/A.csproj": "<Project><PropertyGroup><AnalysisLevel>none</AnalysisLevel></PropertyGroup></Project>"},
    "analysis-level-minimum": {"src/A.csproj": "<Project><PropertyGroup><AnalysisLevel>latest-minimum</AnalysisLevel></PropertyGroup></Project>"},
    "analysis-level-security": {"src/A.csproj": "<Project><PropertyGroup><AnalysisLevelSecurity>5</AnalysisLevelSecurity></PropertyGroup></Project>"},
    "enable-net-analyzers": {"src/A.csproj": "<Project><PropertyGroup><EnableNETAnalyzers>false</EnableNETAnalyzers></PropertyGroup></Project>"},
    "run-analyzers": {"Directory.Build.props": "<Project><PropertyGroup><RunAnalyzers>false</RunAnalyzers></PropertyGroup></Project>"},
    "run-analyzers-during-build": {"src/A.csproj": "<Project><PropertyGroup><RunAnalyzersDuringBuild>false</RunAnalyzersDuringBuild></PropertyGroup></Project>"},
    "warning-level-0": {"src/A.csproj": "<Project><PropertyGroup><WarningLevel>0</WarningLevel></PropertyGroup></Project>"},
    "ruleset": {"src/A.csproj": "<Project><PropertyGroup><CodeAnalysisRuleSet>x.ruleset</CodeAnalysisRuleSet></PropertyGroup></Project>"},
    "ruleset-file": {"x.ruleset": '<RuleSet><Rules AnalyzerId="x"><Rule Id="CA3001" Action="None" /></Rules></RuleSet>'},
    "ruleset-includeall": {"x.ruleset": '<RuleSet><IncludeAll Action="Hidden" /></RuleSet>'},
    "treat-as-local": {"src/A.csproj": '<Project TreatAsLocalProperty="RunAnalyzers;Foo"></Project>'},
    "config-item": {"src/A.csproj": '<Project><ItemGroup><GlobalAnalyzerConfigFiles Include="quiet.txt" /></ItemGroup></Project>'},
    "analyzer-remove": {"Directory.Build.targets": '<Project><ItemGroup><Analyzer Remove="@(Analyzer)" /></ItemGroup></Project>'},
    "rsp": {"Directory.Build.rsp": "-p:RunAnalyzers=false\n"},
    "rsp-nowarn": {"Directory.Build.rsp": "-nowarn:CA3001\n"},
}


@pytest.mark.parametrize("route", sorted(ROUTES))
def test_every_silencing_route_is_a_problem(route):
    out = audit(ROUTES[route])
    assert out, route
    path = next(iter(ROUTES[route]))
    assert out[0].startswith(path + ":"), out


def test_suppression_audit_fails_for_a_route():
    from harnesslib import guards as G
    o = G.suppression_audit([".editorconfig"], audit(ROUTES["editorconfig-none"]))
    assert o.status == "FAIL" and o.findings[0]["file"] == ".editorconfig" and o.findings[0]["line"] == 3


@pytest.mark.parametrize("files", [
    {".editorconfig": "[*.cs]\ndotnet_diagnostic.CA1062.severity = none\ndotnet_diagnostic.IDE0005.severity = none\n"
                      "dotnet_diagnostic.CA3001.severity = warning\ndotnet_diagnostic.CA5350.severity = error\n"
                      "# dotnet_diagnostic.CA3001.severity = none\ndotnet_analyzer_diagnostic.category-Style.severity = none\n"},
    {"src/Migrations/20240101_Init.Designer.cs": "// <auto-generated />\n#pragma warning disable 612, 618\nclass M {}\n"},
    {"src/A.cs": '#pragma warning disable CS1591, CA1822\n[SuppressMessage("Style", "IDE0060")]\n[SuppressMessage("Design", "CA1031")]\nclass A {}\n'},
    {"src/A.csproj": "<Project><PropertyGroup><NoWarn>$(NoWarn);1591;CA1822</NoWarn><AnalysisMode>Recommended</AnalysisMode>"
                     "<AnalysisLevel>latest</AnalysisLevel><EnableNETAnalyzers>true</EnableNETAnalyzers>"
                     "<TreatWarningsAsErrors>true</TreatWarningsAsErrors><AnalysisModeSecurity>All</AnalysisModeSecurity>"
                     "</PropertyGroup><!-- <RunAnalyzers>false</RunAnalyzers> --></Project>"},
    {"src/A.csproj": '<Project><ItemGroup><GlobalAnalyzerConfigFiles Include="team.globalconfig" /></ItemGroup></Project>',
     "team.globalconfig": "is_global = true\ndotnet_diagnostic.CA1822.severity = none\n"},
    {"README.md": "dotnet_diagnostic.CA3001.severity = none"},   # documentation is not config
])
def test_non_security_and_harmless_settings_are_not_problems(files):
    assert audit(files) == []


def test_pattern_comes_from_the_harness_guard():
    # CA2xxx outside the security set (CA2007, a reliability rule) is not a security rule.
    assert audit({"src/A.cs": "#pragma warning disable CA2007\n"}) == []
    assert audit({"src/A.cs": "#pragma warning disable CA2100\n"})


# --------------------------------------------------------------------------- suppressions.yml route


def _sup(tmp_path, entries):
    f = tmp_path / "suppressions.yml"
    f.write_text(yaml.safe_dump({"version": 1, "suppressions": entries}))
    return P.load_suppressions(f, date.today())


def _entry(check, finding, **kw):
    today = date.today()
    e = {"id": f"S-{abs(hash((check, finding))) % 10000}", "check": check, "finding": finding, "severity": "medium",
         "reason": "r", "owner": "[Dev lead]", "approved_by": "[Security owner]",
         "created": (today - timedelta(days=1)).isoformat(), "expires": (today + timedelta(days=30)).isoformat()}
    e.update(kw)
    return e


def test_pr01ca_suppression_covers_the_pragma_and_the_log(tmp_path):
    sup = _sup(tmp_path, [_entry("PR-01-CA", "CA5350:src/A.cs")])
    assert not sup.errors
    ex = AN.exceptions(sup.active)
    assert audit(ROUTES["pragma"], ex) == []
    # The same entry does not cover another file or another rule.
    assert audit({"src/B.cs": "#pragma warning disable CA5350\n"}, ex)
    assert audit({"src/A.cs": "#pragma warning disable CA5351\n"}, ex)
    log = ("/w/repo/src/A.cs(3,5): warning CA5350: weak [/w/repo/src/App.csproj]\n"
           "/w/repo/src/B.cs(3,5): warning CA5350: weak [/w/repo/src/App.csproj]\n")
    kept, dropped = AN.apply_suppressions(log, ex, "/w/repo")
    assert "A.cs" not in kept and "B.cs" in kept and dropped and "src/A.cs:3" in dropped[0]


def test_switches_and_blanket_forms_have_no_exception(tmp_path):
    ex = AN.exceptions(_sup(tmp_path, [_entry("PR-01-CA", "CA3001")]).active)
    for route in ("enable-net-analyzers", "run-analyzers", "analysis-mode-security", "pragma-bare", "category-security", "rsp"):
        assert audit(ROUTES[route], ex), route


def test_expired_pr01ca_suppression_is_not_active(tmp_path):
    sup = _sup(tmp_path, [_entry("PR-01-CA", "CA5350:src/A.cs", created="2026-01-01", expires="2026-02-01")])
    assert sup.errors and not sup.active
    assert audit(ROUTES["pragma"], AN.exceptions(sup.active))


@pytest.mark.parametrize("finding", ["CA50", "CA5350:/abs.cs", "CA5350:../x.cs", "CA5350:src/*.cs", "src/A.cs"])
def test_pr01ca_suppression_shape(tmp_path, finding):
    sup = _sup(tmp_path, [_entry("PR-01-CA", finding)])
    assert sup.errors and "PR-01-CA suppression" in sup.errors[0]


def test_pr01ca_and_pr05_are_applied_checks():
    assert "PR-01-CA" in P.APPLIED and "PR-05" in P.APPLIED


# --------------------------------------------------------------------------- canary

CANARY = "/tmp/rt/harness-analyser-canary/HarnessAnalyserCanary.cs"
GEN = "/tmp/rt/harness-analyser-canary/HarnessAnalyserCanaryGenerated.cs"


def _canary_lines(proj, gen=True):
    out = f"{CANARY}(12,28): warning CA5351: Probe uses MD5 [{proj}]\n"
    if gen:
        out += f"{GEN}(14,20): warning CA5350: Probe uses TripleDES [{proj}]\n"
    return out


SLN = ('Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "App", "src\\App\\App.csproj", "{1}"\nEndProject\n'
       'Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "Tests", "test\\Tests\\Tests.csproj", "{2}"\nEndProject\n')


def _ca(log, repo="/w/repo"):
    projects = AN.solution_projects(SLN)
    text, hits = AN.split_canaries(log, repo)
    o = S.parse_dotnet_log(text, 0, CA)["PR-01-CA"]
    return AN.check_canaries(o, AN.missing_canaries(hits, projects), projects), text


def test_clean_build_with_canaries_passes_and_canary_lines_are_not_findings():
    log = _canary_lines("/w/repo/src/App/App.csproj") + _canary_lines("/w/repo/test/Tests/Tests.csproj::TargetFramework=net10.0") + "Build succeeded.\n"
    o, text = _ca(log)
    assert o.status == "PASS" and "Canary" not in text


def test_no_findings_without_canaries_is_error_not_pass():
    o, _ = _ca("Build succeeded.\n    0 Warning(s)\n    0 Error(s)\n")
    assert o.status == "ERROR" and o.reason == "analysers_did_not_run"


def test_one_project_without_analysers_is_error_naming_it():
    o, _ = _ca(_canary_lines("/w/repo/test/Tests/Tests.csproj") + "Build succeeded.\n")
    assert o.status == "ERROR" and "src/App/App.csproj" in o.detail and "Tests.csproj" not in o.detail


def test_generated_code_skipped_is_error():
    o, _ = _ca(_canary_lines("/w/repo/src/App/App.csproj", gen=False) + _canary_lines("/w/repo/test/Tests/Tests.csproj"))
    assert o.status == "ERROR" and "generated code" in o.detail


def test_findings_kept_when_a_project_is_unanalysed():
    log = (_canary_lines("/w/repo/test/Tests/Tests.csproj")
           + "/w/repo/test/Tests/T.cs(3,5): warning CA5351: md5 [/w/repo/test/Tests/Tests.csproj]\n")
    o, _ = _ca(log)
    assert o.status == "ERROR" and o.findings and o.findings[0]["rule"] == "CA5351"


def test_a_product_file_named_like_the_canary_is_a_finding_not_a_canary():
    fake = "/w/repo/src/App/HarnessAnalyserCanary.cs(1,1): warning CA5351: md5 [/w/repo/src/App/App.csproj]\n"
    o, text = _ca(fake + _canary_lines("/w/repo/test/Tests/Tests.csproj"))
    assert o.status == "ERROR" and "src/App/App.csproj" in o.detail
    assert "src/App/HarnessAnalyserCanary.cs" in text


def test_canary_wrong_rule_does_not_count():
    log = (f"{CANARY}(12,28): warning CA1822: static [/w/repo/src/App/App.csproj]\n"
           f"{GEN}(14,20): warning CA1822: static [/w/repo/src/App/App.csproj]\n" + _canary_lines("/w/repo/test/Tests/Tests.csproj"))
    o, _ = _ca(log)
    assert o.status == "ERROR"


def test_failed_build_stays_error_build_failed():
    o = S.Outcome("ERROR", "build_failed")
    assert AN.check_canaries(o, ["x"], ["x"]).reason == "build_failed"


def test_slnx_projects():
    slnx = '<Solution><Folder Name="/src/"><Project Path="src/App/App.csproj" /></Folder><Project Path="x.vbproj" /></Solution>'
    assert AN.solution_projects(slnx, "app") == ["app/src/App/App.csproj"]


def test_canary_props_and_sources(tmp_path):
    paths = AN.install_canaries(HARNESS, tmp_path / "c")
    assert set(paths) == set(AN.CANARIES) and all(p.is_file() for p in paths.values())
    props = AN.with_canary(S.nuget_props([]), AN.canary_props(paths))
    assert props.rstrip().endswith("</Project>") and str(paths["HarnessAnalyserCanary.cs"]) in props
    assert "CA5351;CA5350" in props and "MSBuildProjectExtension" in props
    gen = paths["HarnessAnalyserCanaryGenerated.cs"].read_text()
    assert "<auto-generated" in gen and "GeneratedCode(" in gen and "TripleDES" in gen
    assert "MD5.Create" in paths["HarnessAnalyserCanary.cs"].read_text()
    # The canary sources themselves pass the audit (the harness repo tracks them).
    assert audit({str(p): p.read_text() for p in paths.values()}) == []


# --------------------------------------------------------------------------- CLI: suppression-audit and parse-dotnet


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def clean_manifest(folder):
    """A clean scan-prep manifest (4.0.0-beta.5 FR10-1): parse-gitleaks and parse-semgrep are ERROR without one.
    Here, in a test file the base commit has, so the tests that import it run in HX-SELFTEST too."""
    p = Path(folder) / "scan-prep.json"
    p.write_text(json.dumps({"version": 1, "attributes_neutralised": True, "transcoded": [], "unreadable": [],
                             "blocking_unreadable": [], "range": None, "encoded": {}, "copies": ""}))
    return p


def _run(tmp_path, repo, *args):
    res = tmp_path / "res"
    env = {**os.environ, "PYTHONPATH": str(HARNESS / "lib"), "HARNESS_REPO_ROOT": str(repo), "HARNESS_SETTINGS_DIR": str(repo / ".harness"),
           "HARNESS_HOME": str(HARNESS), "HARNESS_RESULTS_DIR": str(res), "HARNESS_FINDINGS_DIR": str(tmp_path / "f"), "PYTHONSAFEPATH": "1"}
    env.pop("HARNESS_CENTRAL", None)
    p = subprocess.run([sys.executable, "-m", "harnesslib", *args], capture_output=True, text=True, env=env, cwd=repo)
    assert p.returncode == 0, p.stderr
    return p.stdout


def _repo(tmp_path, files, sups=()):
    repo = tmp_path / "app"
    (repo / ".harness").mkdir(parents=True)
    (repo / ".harness" / "suppressions.yml").write_text(yaml.safe_dump({"version": 1, "suppressions": list(sups)}))
    (repo / ".harness" / "rollout.yml").write_text(yaml.safe_dump({"default": "block", "gates": {}}))
    (repo / ".harness" / "app.yml").write_text(yaml.safe_dump({"version": 1, "solution": "App.sln",
                                                               "anonymous_allowlist_file": "test/Sec/Security/anonymous-allowlist.txt"}))
    (repo / "App.sln").write_text(SLN)
    for name, text in {"src/App/App.csproj": "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>",
                       "test/Tests/Tests.csproj": "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>",
                       "test/Sec/Security/anonymous-allowlist.txt": "# login allowlist\n", **files}.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text)
    _git(repo, "init", "-q"); _git(repo, "add", "-A")
    return repo


def test_cli_suppression_audit_blocks_editorconfig_and_passes_clean(tmp_path):
    repo = _repo(tmp_path, ROUTES["editorconfig-none"])
    assert "HX-SUPPRESS: FAIL" in _run(tmp_path, repo, "suppression-audit")
    clean = _repo(tmp_path / "c", {})
    assert "HX-SUPPRESS: PASS" in _run(tmp_path / "c", clean, "suppression-audit")


def test_cli_suppression_audit_accepts_a_pr01ca_entry(tmp_path):
    repo = _repo(tmp_path, ROUTES["pragma"], [_entry("PR-01-CA", "CA5350:src/A.cs")])
    assert "HX-SUPPRESS: PASS" in _run(tmp_path, repo, "suppression-audit")


def test_cli_parse_dotnet_build_needs_the_canary(tmp_path):
    repo = _repo(tmp_path, {})
    log = tmp_path / "build.log"
    log.write_text("Build succeeded.\n    0 Warning(s)\n    0 Error(s)\n")
    out = _run(tmp_path, repo, "parse-dotnet", "--phase", "build", "--log", str(log), "--exit-code", "0")
    assert "PR-01-CA: ERROR analysers_did_not_run" in out
    r = str(repo.resolve())
    log.write_text(_canary_lines(f"{r}/src/App/App.csproj") + _canary_lines(f"{r}/test/Tests/Tests.csproj")
                   + f"{r}/src/App/A.cs(3,5): warning CA5350: weak [{r}/src/App/App.csproj]\nBuild succeeded.\n")
    out = _run(tmp_path, repo, "parse-dotnet", "--phase", "build", "--log", str(log), "--exit-code", "0")
    assert "PR-01-CA: FAIL security_analyser_warnings" in out and "new=1" in out
    # An active PR-01-CA suppression takes the finding out of the log.
    sup = repo / ".harness" / "suppressions.yml"
    sup.write_text(yaml.safe_dump({"version": 1, "suppressions": [_entry("PR-01-CA", "CA5350:src/App/A.cs")]}))
    out = _run(tmp_path, repo, "parse-dotnet", "--phase", "build", "--log", str(log), "--exit-code", "0")
    assert "PR-01-CA: PASS" in out and "excepted by suppressions.yml" in out


def test_cli_nuget_props_writes_the_canary(tmp_path):
    repo = _repo(tmp_path, {})
    out_file = tmp_path / "rt" / "harness.props"
    out_file.parent.mkdir()
    _run(tmp_path, repo, "nuget-props", "--out", str(out_file))
    text = out_file.read_text()
    assert "HarnessAnalyserCanary.cs" in text and (tmp_path / "rt" / "harness-analyser-canary" / "HarnessAnalyserCanaryGenerated.cs").is_file()


# --------------------------------------------------------------------------- M33: anonymous endpoints


def test_allowlist_line_without_pr05_suppression_fails(tmp_path):
    repo = _repo(tmp_path, {"test/Sec/Security/anonymous-allowlist.txt": "# x\nApp.Svc.Open # public\n"})
    out = _run(tmp_path, repo, "suppression-audit")
    assert "HX-SUPPRESS: FAIL" in out and "App.Svc.Open" in out


def test_allowlist_line_with_pr05_suppression_passes(tmp_path):
    repo = _repo(tmp_path, {"test/Sec/Security/anonymous-allowlist.txt": "App.Svc.Open # public\n"},
                 [_entry("PR-05", "App.Svc.Open")])
    assert "HX-SUPPRESS: PASS" in _run(tmp_path, repo, "suppression-audit")


def test_product_guard_allowlist_needs_pr05_suppression(tmp_path):
    repo = _repo(tmp_path, {".harness/guard.yml": yaml.safe_dump({"version": 1, "harness_anonymous_allowlist": ["App.Svc.Open"]})})
    out = _run(tmp_path, repo, "suppression-audit")
    assert "HX-SUPPRESS: FAIL" in out and "harness_anonymous_allowlist" in out


def test_allowlist_problems_unit():
    assert AN.allowlist_problems("a.txt", "# c\n\nA.B.C # r\n", {"A.B.C": "S1"}) == []
    assert AN.allowlist_problems("a.txt", "A.B.D # r\n", {"A.B.C": "S1"})[0].startswith("a.txt:1 ")


@pytest.mark.parametrize("finding", ["Open", "App Svc.Open", "App.Svc.*"])
def test_pr05_suppression_shape(tmp_path, finding):
    sup = _sup(tmp_path, [_entry("PR-05", finding)])
    assert sup.errors and "PR-05 suppression" in sup.errors[0]


def _semgrep_report(tmp_path):
    import json
    r = {"results": [{"check_id": "harness-abp-appservice-no-authorize", "path": "src/App/Svc.cs", "start": {"line": 3},
                      "end": {"line": 3}, "extra": {"lines": "public string Open()", "message": "x",
                                                     "metavars": {"$CLASS": {"abstract_content": "Svc"},
                                                                  "$METHOD": {"abstract_content": "Open"}}}}],
         "errors": [], "paths": {"scanned": ["src/App/Svc.cs"]}}
    f = tmp_path / "semgrep.json"
    f.write_text(json.dumps(r))
    return f


def test_pr05_allowlist_file_alone_does_not_allow(tmp_path):
    repo = _repo(tmp_path, {"test/Sec/Security/anonymous-allowlist.txt": "App.Svc.Open # public\n"})
    out = _run(tmp_path, repo, "parse-semgrep", "--prep", str(clean_manifest(tmp_path)), "--report", str(_semgrep_report(tmp_path)), "--diff-aware")
    assert "PR-05: FAIL" in out


def test_pr05_suppression_allows(tmp_path):
    repo = _repo(tmp_path, {"test/Sec/Security/anonymous-allowlist.txt": "App.Svc.Open # public\n"}, [_entry("PR-05", "App.Svc.Open")])
    out = _run(tmp_path, repo, "parse-semgrep", "--prep", str(clean_manifest(tmp_path)), "--report", str(_semgrep_report(tmp_path)), "--diff-aware")
    assert "PR-05: PASS" in out
