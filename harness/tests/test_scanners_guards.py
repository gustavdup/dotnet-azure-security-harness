import json
from datetime import date
from pathlib import Path

from harnesslib import guards as G
from harnesslib import scanners as S
from harnesslib.policy import Suppression

CA = r'^CA(2100|2109|2119|21[5-9]\d|23\d\d|3\d{3}|5\d{3})$'


def test_nuget_props_only_active_suppressions():
    s = Suppression("EX-1", "PR-01", "GHSA-a", "r", "o", date(2027, 1, 1), nuget_advisory_url="https://github.com/advisories/GHSA-a")
    xml = S.nuget_props([s])
    assert "<NuGetAuditMode>all</NuGetAuditMode>" in xml and "NU1903;NU1904" in xml
    assert 'Include="https://github.com/advisories/GHSA-a"' in xml and "EX-1" in xml
    assert "NuGetAuditSuppress" not in S.nuget_props([]).split("<ItemGroup>")[1].split("</ItemGroup>")[0]


def test_dotnet_log_high_fails_and_moderate_warns():
    log = ("/src/a.csproj : error NU1903: Package 'System.Data.SqlClient' 4.8.5 has a known high severity vulnerability, "
           "https://github.com/advisories/GHSA-98g6-xh36-x2p7 [/src/x.sln]\n"
           "/src/a.csproj : warning NU1902: Package 'Foo' 1.0.0 has a known moderate severity vulnerability, https://github.com/advisories/GHSA-m [/src/x.sln]\n"
           "/src/C.cs(10,5): warning CA5350: Do Not Use Weak Cryptographic Algorithms [/src/a.csproj]\n"
           "/src/C.cs(11,5): warning CA1822: Mark members as static [/src/a.csproj]\n")
    o = S.parse_dotnet_log(log, 1, CA)
    assert o["PR-01"].status == "FAIL" and "System.Data.SqlClient" in o["PR-01"].detail
    assert o["PR-01-MED"].new_findings == 1
    assert o["PR-01-CA"].new_findings == 1 and "CA5350" in o["PR-01-CA"].detail


def test_dotnet_log_audit_source_down_is_error():
    o = S.parse_dotnet_log("warning NU1900: Error occurred while getting package vulnerability data", 0, CA)
    assert o["PR-01"].status == "ERROR"


def test_dotnet_log_clean_and_build_failure():
    assert S.parse_dotnet_log("Build succeeded.\n    0 Warning(s)\n    0 Error(s)", 0, CA)["PR-01"].status == "PASS"
    assert S.parse_dotnet_log("error CS1002: ; expected\nBuild FAILED.", 1, CA)["PR-01"].reason == "build_failed"


TRX = """<?xml version="1.0" encoding="utf-8"?>
<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010"><Results>{rows}</Results></TestRun>"""


def _trx(tmp_path, name, outcomes):
    rows = "".join(f'<UnitTestResult testName="T{i}" outcome="{o}" />' for i, o in enumerate(outcomes))
    p = tmp_path / name
    p.write_text(TRX.format(rows=rows))
    return p


def test_trx_skip_is_not_pass(tmp_path):
    assert S.parse_trx([_trx(tmp_path, "a.trx", ["Passed", "Passed"])]).status == "PASS"
    o = S.parse_trx([_trx(tmp_path, "b.trx", ["Passed", "NotExecuted"])])
    assert o.status == "FAIL" and o.reason == "tests_skipped" and (o.passed, o.total) == (1, 2)
    assert S.parse_trx([_trx(tmp_path, "c.trx", ["Failed"])]).reason == "tests_failed"
    assert S.parse_trx([]).status == "ERROR"
    assert S.parse_trx([_trx(tmp_path, "d.trx", [])]).reason == "no_tests_ran"


def test_trx_expected_projects(tmp_path):
    p = _trx(tmp_path, "HarnessSample.Tests.trx", ["Passed"])
    o = S.parse_trx([p], ["HarnessSample.SecurityTests"])
    assert o.status == "FAIL" and o.reason == "test_project_missing"


def test_trx_project_from_storage_path(tmp_path):
    # Real dotnet test names TRX files after host and time; the project is in UnitTest/@storage.
    p = tmp_path / "_host_2026-12-14_13_55_03_net10.0.trx"
    p.write_text('<?xml version="1.0"?><TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">'
                 '<TestDefinitions><UnitTest storage="/src/test/harnesssample.securitytests/bin/x.dll" /></TestDefinitions>'
                 '<Results><UnitTestResult testName="T" outcome="Passed" /></Results></TestRun>')
    assert S.parse_trx([p], ["HarnessSample.SecurityTests"]).status == "PASS"


def test_gitleaks(tmp_path):
    (tmp_path / "git.json").write_text(json.dumps([{"RuleID": "abp-jwt-security-key", "File": "a.json", "StartLine": 3}]))
    (tmp_path / "dir.json").write_text(json.dumps([{"RuleID": "abp-jwt-security-key", "File": "/repo/a.json", "StartLine": 3}]))
    o = S.parse_gitleaks({"git": tmp_path / "git.json", "dir": tmp_path / "dir.json"})
    assert o.status == "FAIL" and o.new_findings == 1 and "rotate" in o.detail
    (tmp_path / "e.json").write_text("[]")
    assert S.parse_gitleaks({"git": tmp_path / "e.json"}).status == "PASS"
    assert S.parse_gitleaks({"git": tmp_path / "missing.json"}).status == "ERROR"


def test_key_files():
    files = ["src/a.pfx", "cert.pem", "pub.pem", "x.cs"]
    marker = "PRIVATE KEY" + "-----"  # built at run time so secret scanners do not flag this test
    text = {"cert.pem": "-----BEGIN " + marker, "pub.pem": "-----BEGIN CERTIFICATE-----"}
    o = S.scan_key_files(files, text.get, [".pfx", ".key"], "PRIVATE KEY-----", [])
    assert o.status == "FAIL" and o.new_findings == 2
    assert S.scan_key_files(["x.cs"], text.get, [".pfx"], "PRIVATE KEY-----", []).status == "PASS"


def _semgrep(tmp_path, results, errors=()):
    p = tmp_path / "s.json"
    p.write_text(json.dumps({"results": results, "errors": list(errors)}))
    return p


def _r(rule, cls="", method="", path="a.cs", line=1, lines="x"):
    return {"check_id": f"harness.config.semgrep.{rule}", "path": path, "start": {"line": line},
            "extra": {"lines": lines, "metavars": {"$CLASS": {"abstract_content": cls}, "$METHOD": {"abstract_content": method}}}}


def test_semgrep_split_allowlist_and_baseline(tmp_path):
    allow = S.load_allowlist("HarnessSample.Sessions.SessionAppService.GetCurrentLoginInformations # reason\n")
    res = [_r("harness-abp-appservice-method-without-authorization", "SessionAppService", "GetCurrentLoginInformations"),
           _r("harness-abp-appservice-method-without-authorization", "UserLookupAppService", "GetUserEmailsAsync"),
           _r("csharp-sqli", path="b.cs", lines="old")]
    base = {S.fingerprint("csharp-sqli", "b.cs", "old")}
    out = S.parse_semgrep(_semgrep(tmp_path, res), False, base, allow)
    assert out["PR-05"].new_findings == 1 and "UserLookup" not in out["PR-05"].reason
    assert (out["PR-02"].new_findings, out["PR-02"].backlog_findings) == (0, 1)
    diff = S.parse_semgrep(_semgrep(tmp_path, res), True, base, allow)
    assert diff["PR-02"].new_findings == 1  # diff-aware: everything reported is new


def test_semgrep_allowlist_from_message_without_metavars(tmp_path):
    # Semgrep CE JSON has no metavars; class and method come from the rule message.
    allow = S.load_allowlist("HarnessSample.Sessions.SessionAppService.GetCurrentLoginInformations # reason\n")
    r = {"check_id": "harness.config.semgrep.harness-abp-appservice-method-without-authorization", "path": "a.cs",
         "start": {"line": 1}, "extra": {"lines": "x", "message":
         "Public method GetCurrentLoginInformations on application service SessionAppService has no [AbpAuthorize]"}}
    out = S.parse_semgrep(_semgrep(tmp_path, [r]), False, set(), allow)
    assert out["PR-05"].status == "PASS"


def test_semgrep_rule_error_is_error(tmp_path):
    out = S.parse_semgrep(_semgrep(tmp_path, [], [{"level": "error", "type": "Rule parse error", "message": "bad"}]), False, set(), set())
    assert out["PR-02"].status == out["PR-05"].status == "ERROR"


def test_checkov(tmp_path):
    rep = {"summary": {"passed": 24, "failed": 1, "parsing_errors": 0},
           "results": {"failed_checks": [{"check_id": "HX_AZURE_1", "file_path": "/main.bicep", "file_line_range": [18, 51]}]}}
    (tmp_path / "c.json").write_text(json.dumps(rep))
    o = S.parse_checkov(tmp_path / "c.json", 0)
    assert o.status == "FAIL" and "HX_AZURE_1 main.bicep:18" in o.detail
    rep["results"]["failed_checks"] = []
    (tmp_path / "c.json").write_text(json.dumps(rep))
    assert S.parse_checkov(tmp_path / "c.json", 0).status == "PASS"
    assert S.parse_checkov(tmp_path / "c.json", 2).reason == "backlog_only"
    rep["summary"]["parsing_errors"] = 1
    (tmp_path / "c.json").write_text(json.dumps(rep))
    assert S.parse_checkov(tmp_path / "c.json", 0).status == "ERROR"
    (tmp_path / "b.json").write_text(json.dumps({"failed_checks": [{"file": "/main.bicep", "findings": [{"resource": "r", "check_ids": ["A", "B"]}]}]}))
    assert S.checkov_baseline_count(tmp_path / "b.json") == 2
    # Baseline applied by the parser: a baselined failure is backlog, an unknown one is new.
    keys = S.checkov_baseline_keys(tmp_path / "b.json")
    rep = {"summary": {"passed": 3, "failed": 2, "parsing_errors": 0}, "results": {"failed_checks": [
        {"check_id": "A", "file_path": "/main.bicep", "resource": "r", "file_line_range": [1, 2]},
        {"check_id": "C", "file_path": "/main.bicep", "resource": "r", "file_line_range": [1, 2]}]}}
    (tmp_path / "c.json").write_text(json.dumps(rep))
    o = S.parse_checkov(tmp_path / "c.json", baseline_keys=keys)
    assert (o.status, o.new_findings, o.backlog_findings) == ("FAIL", 1, 1)
    rep["results"]["failed_checks"].pop()
    (tmp_path / "c.json").write_text(json.dumps(rep))
    assert S.parse_checkov(tmp_path / "c.json", baseline_keys=keys).reason == "backlog_only"


SITE = """resource app 'Microsoft.Web/sites@2023-12-01' = {
  name: 'x'
  properties: { httpsOnly: true }
}
"""
POLICIES = """resource scm 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2023-12-01' = {
  parent: app
  name: 'scm'
  properties: { allow: false }
}
resource ftp 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2023-12-01' = {
  parent: app
  name: 'ftp'
  properties: { allow: %s }
}
"""


def test_bicep_basic_auth():
    assert G.bicep_basic_auth({"main.bicep": SITE}).status == "FAIL"
    assert G.bicep_basic_auth({"main.bicep": SITE + POLICIES % "false"}).status == "PASS"
    o = G.bicep_basic_auth({"main.bicep": SITE + POLICIES % "true"})
    assert o.status == "FAIL" and "ftp" in o.detail
    assert G.bicep_basic_auth({"main.bicep": "param x string\n"}).reason == "no_web_sites_in_infra"


GOOD_WF = """name: x
on: [pull_request]
permissions: {}
jobs:
  a:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions: {contents: read}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with: {persist-credentials: false}
      - run: echo hi
"""


def test_workflow_hardening():
    assert G.workflow_hardening({"a.yml": GOOD_WF}).status == "PASS"
    bad = {
        "tag.yml": GOOD_WF.replace("@3d3c42e5aac5ba805825da76410c181273ba90b1", "@v7"),
        "prt.yml": GOOD_WF.replace("[pull_request]", "[pull_request_target]"),
        "perm.yml": GOOD_WF.replace("permissions: {}\n", ""),
        "cred.yml": GOOD_WF.replace("with: {persist-credentials: false}", "with: {fetch-depth: 0}"),
        "secret.yml": GOOD_WF.replace("run: echo hi", "run: echo ${{ secrets.TEAMS_WEBHOOK_URL }}"),
        "runner.yml": GOOD_WF.replace("ubuntu-24.04", "[self-hosted, vnet]"),
        "timeout.yml": GOOD_WF.replace("    timeout-minutes: 5\n", ""),
    }
    for name, text in bad.items():
        assert G.workflow_hardening({name: text}).status == "FAIL", name


def test_shipped_workflows_pass_the_guard():
    root = Path(__file__).resolve().parents[2] / ".github" / "workflows"
    files = G.read_tree(root, "*.yml")
    assert files, "no workflows found"
    o = G.workflow_hardening(files)
    assert o.status == "PASS", o.detail


# --------------------------------------------------------------------------- HX-SELFTEST (JUnit)

def _junit(path, cases):
    body = "".join(f'<testcase classname="tests.t" name="{n}">{inner}</testcase>' for n, inner in cases)
    path.write_text(f'<?xml version="1.0"?><testsuites><testsuite tests="{len(cases)}">{body}</testsuite></testsuites>')
    return path


def test_junit_all_passed(tmp_path):
    a = _junit(tmp_path / "harness.xml", [("t1", ""), ("t2", "")])
    b = _junit(tmp_path / "advisory-watch.xml", [("t3", "")])
    o = S.parse_junit([a, b], ["harness", "advisory-watch"])
    assert (o.status, o.reason, o.passed, o.total) == ("PASS", "ok", 3, 3)


def test_junit_failure_skip_missing_suite_and_empty(tmp_path):
    a = _junit(tmp_path / "harness.xml", [("t1", '<failure message="x"/>'), ("t2", "")])
    o = S.parse_junit([a], ["harness"])
    assert (o.status, o.reason, o.passed, o.total) == ("FAIL", "tests_failed", 1, 2)
    assert "x" not in o.findings[0]["message"].split(":")[0] and o.findings[0]["test"].endswith("tests.t.t1")
    s = _junit(tmp_path / "s.xml", [("t1", '<skipped message="later"/>')])
    assert S.parse_junit([s]).reason == "tests_skipped"
    ok = _junit(tmp_path / "harness.xml", [("t1", "")])
    assert S.parse_junit([ok], ["harness", "repo-baseline"]).reason == "test_suite_missing"
    assert S.parse_junit([_junit(tmp_path / "e.xml", [])]).reason == "no_tests_ran"
    (tmp_path / "bad.xml").write_text("<not xml")
    assert S.parse_junit([tmp_path / "bad.xml"]).status == "ERROR"


def test_selftest_job_feeds_the_verdict():
    import yaml as _y
    wf = _y.safe_load((Path(__file__).resolve().parents[2] / ".github/workflows/pr-gate.yml").read_text())
    job = wf["jobs"]["selftest"]
    assert "selftest" in wf["jobs"]["verdict"]["needs"]
    assert job["permissions"] == {"contents": "read", "packages": "read"}
    # 3.2.0: skipped unless the caller asks for it. Only gate.yml (the harness repo) does; a skip
    # there never passes, because a central run expects HX-SELFTEST (test_aggregate).
    assert job["if"].startswith("inputs.selftest && ")   # and not a draft (3.2.1 draft mode)
    inp = (wf.get("on") or wf[True])["workflow_call"]["inputs"]["selftest"]
    assert inp["type"] == "boolean" and inp["default"] is False
    gate = _y.safe_load((Path(__file__).resolve().parents[2] / ".github/workflows/gate.yml").read_text())
    assert gate["jobs"]["harness"]["with"]["selftest"] is True
    text = _y.safe_dump(job)
    assert "secrets." not in text and "--require-hashes" in text
    runs = "\n".join(str(st.get("run", "")) for st in job["steps"])   # the scripts as written (a dump wraps them)
    for suite in ("harness", "advisory-watch", "repo-baseline"):
        assert f"--expect {suite}" in runs and f"{suite}.xml" in runs


# ---------------------------------------------------------------- scanner-native suppressions (3.1.0)

def _sup07(finding, sid="EX-7"):
    return Suppression(sid, "PR-07", finding, "r", "o", date(2027, 1, 1), severity="low", created=date(2026, 12, 1))


def test_checkov_skip_comment_alone_is_a_finding_and_needs_a_suppression(tmp_path):
    skipped = {"check_id": "HX_AZURE_1", "file_path": "/public.bicep", "file_line_range": [5, 20],
               "resource": "Microsoft.Storage/storageAccounts.sa", "check_result": {"result": "SKIPPED"}}
    rep = {"summary": {"passed": 10, "failed": 0, "skipped": 1, "parsing_errors": 0},
           "results": {"failed_checks": [], "skipped_checks": [skipped]}}
    (tmp_path / "c.json").write_text(json.dumps(rep))
    o = S.parse_checkov(tmp_path / "c.json", 0, scan_dir="infra")
    assert o.status == "FAIL" and o.new_findings == 1 and "skipped without a suppression" in o.detail
    assert o.findings[0]["file"] == "infra/public.bicep" and "checkov:skip" in o.findings[0]["message"]
    # An active PR-07 entry for that check (any resource, or this resource) makes the skip an exception.
    for f in ("HX_AZURE_1", "HX_AZURE_1:Microsoft.Storage/storageAccounts.sa"):
        o = S.parse_checkov(tmp_path / "c.json", 0, suppressions=[_sup07(f)])
        assert o.status == "PASS" and "EX-7" in o.detail, f
    # Another resource, another check or another check's entry: still a finding.
    for f in ("HX_AZURE_1:Microsoft.Storage/storageAccounts.other", "CKV_AZURE_35"):
        assert S.parse_checkov(tmp_path / "c.json", 0, suppressions=[_sup07(f)]).status == "FAIL", f
    other = Suppression("EX-1", "PR-01", "HX_AZURE_1", "r", "o", date(2027, 1, 1))
    assert S.parse_checkov(tmp_path / "c.json", 0, suppressions=[other]).status == "FAIL"


def test_checkov_failed_check_covered_by_a_suppression_does_not_count(tmp_path):
    rep = {"summary": {"passed": 3, "failed": 1, "parsing_errors": 0},
           "results": {"failed_checks": [{"check_id": "CKV_AZURE_35", "file_path": "/m.bicep", "resource": "x"}]}}
    (tmp_path / "c.json").write_text(json.dumps(rep))
    assert S.parse_checkov(tmp_path / "c.json", 0).status == "FAIL"
    assert S.parse_checkov(tmp_path / "c.json", 0, suppressions=[_sup07("CKV_AZURE_35")]).status == "PASS"


def test_semgrep_full_scan_of_no_file_is_error(tmp_path):
    (tmp_path / "s.json").write_text(json.dumps({"results": [], "errors": [], "paths": {"scanned": []}}))
    out = S.parse_semgrep(tmp_path / "s.json", False, set(), set())
    assert out["PR-02"].status == "ERROR" and out["PR-02"].reason == "semgrep_nothing_scanned" and out["PR-05"].status == "ERROR"
    # Diff-aware (pull request): Semgrep scans the changed files only, so none is fine.
    assert S.parse_semgrep(tmp_path / "s.json", True, set(), set())["PR-02"].status == "PASS"
    (tmp_path / "s.json").write_text(json.dumps({"results": [], "errors": [], "paths": {"scanned": ["a.cs"]}}))
    assert S.parse_semgrep(tmp_path / "s.json", False, set(), set())["PR-02"].status == "PASS"


def test_suppression_audit_blocks_scanner_ignore_files_anywhere():
    assert G.suppression_audit(["src/a.cs", "README.md"]).status == "PASS"
    for f in (".gitleaksignore", ".semgrepignore", "src/Web/.semgrepignore", ".checkov.yaml", "infra/.checkov.yml"):
        o = G.suppression_audit(["src/a.cs", f])
        assert o.status == "FAIL" and o.findings[0]["file"] == f and "suppressions.yml" in o.detail, f
    o = G.suppression_audit([], ["src/A.csproj: NoWarn NU1903"])
    assert o.status == "FAIL" and o.new_findings == 1


def test_pr_gate_runs_scanners_with_their_own_suppressions_switched_off():
    wf = (Path(__file__).resolve().parents[2] / ".github" / "workflows" / "pr-gate.yml").read_text()
    assert wf.count("--ignore-gitleaks-allow") == 1 and '"${noallow[@]}"' in wf and "--gitleaks-ignore-path /noignore" in wf
    assert "--disable-nosem" in wf
    # 3.2.0: gitleaks reads <source>/.gitleaksignore even with --gitleaks-ignore-path, so the
    # secrets job deletes every ignore file from its checkout before the first gitleaks run.
    secrets = wf[wf.index("\n  secrets:"):wf.index("\n  semgrep:")]
    delete = secrets.index("find . -name .gitleaksignore -not -path './.git/*' -print -delete")
    assert delete < secrets.index('"$GITLEAKS_IMAGE"')
    assert "--exclude harness" not in wf and "harnesslib semgrep-excludes" in wf
    assert "harnesslib suppression-audit" in wf and "--check HX-SUPPRESS" in wf


# ---------------------------------------------------------------- NuGet Audit cannot be switched off per project (3.1.0)

VULN_LIST = {"version": 1, "projects": [
    {"path": "/w/src/Web/Web.csproj", "frameworks": [{"framework": "net10.0",
     "topLevelPackages": [{"id": "Newtonsoft.Json", "resolvedVersion": "12.0.1",
                           "vulnerabilities": [{"severity": "High", "advisoryurl": "https://github.com/advisories/GHSA-5crp-9r3c-p9vr"}]}],
     "transitivePackages": [{"id": "Old.Lib", "resolvedVersion": "1.0.0",
                             "vulnerabilities": [{"severity": "Moderate", "advisoryurl": "https://github.com/advisories/GHSA-mmmm-mmmm-mmmm"}]}]}]},
    {"path": "/w/test/T.csproj"}]}


def test_vulnerable_listing_fails_pr01_even_when_the_restore_log_is_silent():
    """A project with NoWarn NU1903 or NuGetAudit=false prints nothing in the restore log; the
    independent `dotnet list package --vulnerable` report still fails PR-01 and PR-01-MED."""
    out = S.parse_dotnet_log("Build succeeded.\n    0 Error(s)\n", 0, r"^CA(2100|3001)$", VULN_LIST)
    assert out["PR-01"].status == "FAIL" and "Newtonsoft.Json 12.0.1 GHSA-5crp-9r3c-p9vr" in out["PR-01"].detail
    assert out["PR-01-MED"].status == "FAIL" and "Old.Lib" in out["PR-01-MED"].detail
    # Only an active suppressions.yml entry (its nuget_advisory_url) takes an advisory out.
    sup = {"https://github.com/advisories/GHSA-5crp-9r3c-p9vr", "https://github.com/advisories/GHSA-mmmm-mmmm-mmmm"}
    out = S.parse_dotnet_log("Build succeeded.\n    0 Error(s)\n", 0, r"^CA(2100|3001)$", VULN_LIST, sup)
    assert out["PR-01"].status == "PASS" and out["PR-01-MED"].status == "PASS"
    assert S.parse_dotnet_log("Build succeeded.\n", 0, r"^CA\d+$", {"version": 1, "projects": []})["PR-01"].status == "PASS"


def test_nuget_audit_switched_off_in_project_files_fails_the_audit():
    url = "https://github.com/advisories/GHSA-5crp-9r3c-p9vr"
    bad = {
        "a/A.csproj": "<Project><PropertyGroup>\n<NuGetAudit>false</NuGetAudit>\n</PropertyGroup></Project>",
        "b/B.csproj": "<Project><PropertyGroup><NoWarn>$(NoWarn);NU1903</NoWarn></PropertyGroup></Project>",
        "c/C.csproj": '<Project><ItemGroup><PackageReference Include="X" Version="1" NoWarn="NU1904" /></ItemGroup></Project>',
        "d/D.csproj": '<Project TreatAsLocalProperty="NuGetAudit"></Project>',
        "Directory.Build.targets": "<Project><PropertyGroup><WarningsNotAsErrors>NU1903</WarningsNotAsErrors></PropertyGroup></Project>",
        "Directory.Build.rsp": "-p:NuGetAudit=false\n",
        "e/E.csproj": "<Project><PropertyGroup><NuGetAuditMode>direct</NuGetAuditMode><NuGetAuditLevel>high</NuGetAuditLevel></PropertyGroup></Project>",
        "f/F.csproj": f'<Project><ItemGroup><NuGetAuditSuppress Include="{url}" /></ItemGroup></Project>',
    }
    problems = G.nuget_audit_problems(bad, set())
    for path in bad:
        assert any(p.startswith(path + ":") for p in problems), path
    assert "a/A.csproj:2 sets NuGetAudit to false" in problems
    # A NuGetAuditSuppress for an advisory with an active suppressions.yml entry is fine.
    assert not any(p.startswith("f/F.csproj") for p in G.nuget_audit_problems(bad, {url}))
    ok = {"Web.csproj": "<Project><PropertyGroup><NoWarn>CS1591</NoWarn><NuGetAudit>true</NuGetAudit></PropertyGroup></Project>"}
    assert G.nuget_audit_problems(ok, set()) == []


def test_pr_gate_restore_forces_nuget_audit_and_lists_vulnerable_packages():
    wf = (Path(__file__).resolve().parents[2] / ".github" / "workflows" / "pr-gate.yml").read_text()
    for flag in ("-noAutoResponse", "-p:NuGetAudit=true", "-p:NuGetAuditMode=all", "-p:NuGetAuditLevel=low", "-p:NoWarn=",
                 "-p:WarningsNotAsErrors="):
        assert flag in wf, flag
    assert "package --vulnerable --include-transitive --format json" in wf and "--vulnerable harness-out/vulnerable.json" in wf
    # The app's own SDK pin, with the 10.0.x fallback when the pin cannot be installed (PR-09's finding).
    assert "global-json-file: ${{ steps.sdk.outputs.file }}" in wf and "continue-on-error: true" in wf



def test_the_build_job_records_restore_and_build_checks_separately():
    """3.1.1: PR-01/PR-01-MED come from the restore alone, PR-01-CA from the build alone."""
    restore_log = ("/s/App.csproj : error NU1903: Package 'Newtonsoft.Json' 12.0.1 has a known high severity vulnerability, "
                   "https://github.com/advisories/GHSA-5crp-9r3c-p9vr\n")
    out = S.split_dotnet_phase(S.parse_dotnet_log(restore_log, 1, CA), "restore", 1)
    assert set(out) == {"PR-01", "PR-01-MED"} and out["PR-01"].reason == "nuget_audit_high_or_critical"
    out = S.split_dotnet_phase(S.parse_dotnet_log("error NU1101: Unable to find package X", 1, CA), "restore", 1)
    assert out["PR-01"].status == "FAIL" and out["PR-01"].reason == "restore_failed"
    out = S.split_dotnet_phase(S.parse_dotnet_log("Build succeeded.\n    0 Error(s)", 0, CA), "restore", 0)
    assert out["PR-01"].status == "PASS"
    ok = S.split_dotnet_phase(S.parse_dotnet_log("Build succeeded.\n    0 Error(s)", 0, CA), "build", 0)
    assert set(ok) == {"PR-01-CA"} and ok["PR-01-CA"].status == "PASS"
    # A failed build blocks through PR-01-CA (ERROR), whatever PR-01-CA's rollout mode.
    bad = S.split_dotnet_phase(S.parse_dotnet_log("error CS1002: ; expected\nBuild FAILED.", 1, CA), "build", 1)
    assert bad["PR-01-CA"].status == "ERROR" and bad["PR-01-CA"].reason == "build_failed"
