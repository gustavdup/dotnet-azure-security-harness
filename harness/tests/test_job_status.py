"""Per-job status (harnesslib job-status), the findings sidecar and the PR-06 / PR-06-SEC split."""
import json
from datetime import datetime, timezone
from pathlib import Path

from xml.sax.saxutils import escape

from harnesslib import __main__ as M
from harnesslib import aggregate as A
from harnesslib import policy as P
from harnesslib import report
from harnesslib import result as R
from harnesslib import scanners as S

from test_aggregate import PR_IDS, _all_pass, _baselines

NOW = datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)   # PR-01-CA is warn-until 2027-01-11
LATER = datetime(2027, 1, 12, 10, 0, tzinfo=timezone.utc)   # ... and blocks from then on


def js(tmp_path, config_dir, checks, now=NOW, event="pull_request", tiers=None):
    root = _baselines(config_dir)
    return A.job_status(tmp_path / "res", config_dir, "pr-gate", event, tiers or {}, checks, now=now,
                        repo_root=root, findings_dir=tmp_path / "findings")


# --------------------------------------------------------------------------- job_status exit codes


def test_job_green_when_its_checks_pass_even_if_other_jobs_are_missing(tmp_path, config_dir):
    _all_pass(tmp_path / "res", ["PR-04", "PR-04-KEYS"])
    s = js(tmp_path, config_dir, ["PR-04", "PR-04-KEYS"])
    assert s.exit_code == 0 and [r.outcome for r in s.rows] == ["PASS", "PASS"]


def test_job_red_when_a_check_blocks(tmp_path, config_dir):
    R.finish(tmp_path / "res", "PR-04", "FAIL", "secrets_found", 1, 2, new_findings=1)
    R.finish(tmp_path / "res", "PR-04-KEYS", "PASS", "ok", 1, 1)
    assert js(tmp_path, config_dir, ["PR-04", "PR-04-KEYS"]).exit_code == 1


def test_warn_mode_stays_green_then_blocks_after_the_date(tmp_path, config_dir):
    _all_pass(tmp_path / "res", ["PR-01", "PR-01-MED", "PR-06"])
    R.finish(tmp_path / "res", "PR-01-CA", "FAIL", "security_analyser_warnings", 0, 1, new_findings=3)
    checks = ["PR-01", "PR-01-CA", "PR-01-MED", "PR-06"]
    s = js(tmp_path, config_dir, checks)
    assert s.exit_code == 0 and next(r for r in s.rows if r.check_id == "PR-01-CA").outcome == "WARN"
    lines = report.job_annotations(s, {})
    assert len(lines) == 1 and lines[0].startswith("::warning ") and "warn-until" in lines[0]
    assert js(tmp_path, config_dir, checks, now=LATER).exit_code == 1


def test_error_and_missing_turn_the_job_red(tmp_path, config_dir):
    R.start(tmp_path / "res", "PR-06-SEC")  # tool died after check_started
    assert js(tmp_path, config_dir, ["PR-06-SEC"]).exit_code == 2
    s = js(tmp_path, config_dir, ["PR-02", "PR-05"])  # nothing written at all
    assert s.exit_code == 1 and {r.reason for r in s.rows} == {"missing_result"}


def test_skipped_turns_the_job_red(tmp_path, config_dir):
    R.finish(tmp_path / "res", "PR-06-SEC", "SKIPPED", "user_skipped")
    assert js(tmp_path, config_dir, ["PR-06-SEC"]).exit_code == 1


def test_unknown_or_unexpected_check_is_a_config_error(tmp_path, config_dir):
    _all_pass(tmp_path / "res", ["PR-04"])
    assert js(tmp_path, config_dir, ["PR-04", "NOPE"]).exit_code == 3
    R.finish(tmp_path / "res", "PR-03", "PASS", "ok", 1, 1)
    assert js(tmp_path, config_dir, ["PR-03"]).exit_code == 3  # Tier 1 off: PR-03 is not expected
    assert js(tmp_path, config_dir, ["PR-03"], tiers={"code_security": True}).exit_code == 0


def test_job_status_uses_the_same_policy_as_the_verdict(tmp_path, config_dir):
    _all_pass(tmp_path / "res", PR_IDS)
    R.finish(tmp_path / "res", "PR-07", "FAIL", "backlog_only", 0, 1, backlog_findings=2)  # block-new, backlog only
    v = A.aggregate(tmp_path / "res", config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=_baselines(config_dir))
    s = js(tmp_path, config_dir, ["PR-07"])
    assert next(r for r in v.rows if r.check_id == "PR-07").outcome == s.rows[0].outcome == "WARN"
    assert s.exit_code == 0


# --------------------------------------------------------------------------- annotations


def test_annotations_carry_file_and_line_escape_and_cap(tmp_path, config_dir):
    R.finish(tmp_path / "res", "PR-02", "FAIL", "new_findings", 0, 1, new_findings=60)
    R.finish(tmp_path / "res", "PR-05", "PASS", "ok", 1, 1)
    s = js(tmp_path, config_dir, ["PR-02", "PR-05"])
    found = {"PR-02": [{"file": "src/a,b.cs", "line": i, "message": "rule 100%\nnext"} for i in range(7, 67)]}
    lines = report.job_annotations(s, found, cap=50)
    assert len(lines) == 50
    assert lines[0].startswith("::error title=PR-02 BLOCK::")
    assert lines[1] == "::error file=src/a%2Cb.cs,line=7,title=PR-02::rule 100%25%0Anext"
    assert lines[-1].startswith("::warning::") and "more annotations" in lines[-1]
    assert not any(line.startswith("::") and "PR-05" in line for line in lines)


def test_annotation_without_file():
    assert report.annotation("error", "a: b") == "::error::a: b"
    assert report.annotation("warning", "m", title="T:1", file=None, line=3) == "::warning title=T%3A1::m"


# --------------------------------------------------------------------------- findings sidecar


def test_findings_sidecar_round_trip_and_never_decides(tmp_path):
    R.write_findings(tmp_path / "f", "PR-04", [{"file": "a.json", "line": "3", "message": "x\ny"}])
    assert R.read_findings(tmp_path / "f", "PR-04") == [{"file": "a.json", "line": 3, "message": "x y"}]
    R.write_findings(tmp_path / "f", "PR-04", [])
    assert R.read_findings(tmp_path / "f", "PR-04") == []
    (tmp_path / "f" / "PR-02.json").write_text("not json")
    assert R.read_findings(tmp_path / "f", "PR-02") == []
    assert R.read_findings(None, "PR-02") == []
    # The sidecar folder is not the results folder: read_dir never sees it.
    assert R.read_dir(tmp_path / "f") == ({}, [])


def test_finish_writes_repo_relative_findings(tmp_path, monkeypatch):
    monkeypatch.setattr(M, "REPO", tmp_path)
    monkeypatch.setattr(M, "RESULTS", tmp_path / "out" / "results")
    monkeypatch.setattr(M, "FINDINGS", tmp_path / "out" / "findings")
    o = S.Outcome("FAIL", "x", 0, 1, new_findings=3, findings=[
        {"file": str(tmp_path / "src" / "A.cs"), "line": 4, "message": "in repo"},
        {"file": "/elsewhere/B.cs", "line": 1, "message": "outside the repo"},
        {"file": "./infra/main.bicep", "line": None, "message": "relative"}])
    M._finish("PR-01-CA", o)
    got = R.read_findings(tmp_path / "out" / "findings", "PR-01-CA")
    assert [f["file"] for f in got] == ["src/A.cs", None, "infra/main.bicep"]
    assert R.read(tmp_path / "out" / "results" / "PR-01-CA.result").status == "FAIL"


def test_parsers_fill_findings(tmp_path):
    log = ("/w/src/R.cs(29,13): warning CA2100: Review SQL queries for security vulnerabilities [/w/src/X.csproj]\n"
           "/w/src/R.cs(29,13): warning CA2100: Review SQL queries for security vulnerabilities [/w/src/Y.csproj]\n")
    ca = S.parse_dotnet_log(log, 0, r"^CA2100$")["PR-01-CA"]
    assert ca.findings == [{"file": "/w/src/R.cs", "line": 29, "message": "CA2100: Review SQL queries for security vulnerabilities",
                            "rule": "CA2100"}]
    semgrep = {"results": [{"check_id": "x.csharp-sqli", "path": "src/R.cs", "start": {"line": 29},
                            "extra": {"lines": "SELECT secret", "message": "m"}}], "errors": []}
    (tmp_path / "s.json").write_text(json.dumps(semgrep))
    f = S.parse_semgrep(tmp_path / "s.json", True, set(), set())["PR-02"].findings
    # Never the matched lines; the fingerprint (a hash) is there for the backlog baseline.
    assert f == [{"file": "src/R.cs", "line": 29, "message": "csharp-sqli", "rule": "csharp-sqli",
                  "fingerprint": S.fingerprint("csharp-sqli", "src/R.cs", "SELECT secret"),
                  # 4.0.0 (N4): the fingerprint a PR-02 suppression names (a hash too).
                  "suppress_fingerprint": S.fingerprint("csharp-sqli", "src/R.cs", "SELECT secret")}]
    (tmp_path / "g.json").write_text(json.dumps([{"RuleID": "r", "File": "/repo/a.json", "StartLine": 3, "Secret": "REDACTED"}]))
    g = S.parse_gitleaks({"git": tmp_path / "g.json"}).findings
    assert g[0]["file"] == "a.json" and g[0]["line"] == 3 and "REDACTED" not in g[0]["message"]


# --------------------------------------------------------------------------- PR-06 / PR-06-SEC

TRX = ('<?xml version="1.0"?><TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010"><Results>{}</Results></TestRun>')
FAIL_ROW = ('<UnitTestResult testName="HarnessSample.SecurityTests.{cls}.{name}" outcome="Failed"><Output><ErrorInfo>'
            '<Message>Expected "s3cret" to be empty</Message><StackTrace>   at X.Y() in /w/test/{cls}.cs:line {line}</StackTrace>'
            '</ErrorInfo></Output></UnitTestResult>')
T_NAMES = [("T01_UnauthenticatedRejectionTests", "T01a_every_api_method_requires_login"),
           ("T01_UnauthenticatedRejectionTests", "T01b_allowlist_names_only_existing_methods"),
           ("T02_TenantIsolationTests", "T02a_get_all_does_not_return_other_tenant_rows"),
           ("T02_TenantIsolationTests", "T02b_get_by_id_of_other_tenant_fails"),
           ("T03_ConfigGuardTests", "T03a_no_committed_appsettings_has_a_jwt_security_key"),
           ("T03_ConfigGuardTests", "T03b_pass_phrase_is_not_a_template_default_or_hard_coded"),
           ("T03_ConfigGuardTests", "T03c_seeded_admin_users_do_not_use_the_template_password"),
           ("T04_ProductionExposureTests", "T04a_swagger_ui_is_not_served(path: \"/swagger/index.html\")"),
           ("T04_ProductionExposureTests", "T04a_swagger_ui_is_not_served(path: \"/swagger/v1/swagger.json\")"),
           ("T04_ProductionExposureTests", "T04b_hangfire_is_not_served"),
           ("T04_ProductionExposureTests", "T04c_host_starts_in_production"),
           ("T04_ProductionExposureTests", "T04d_extra_path_is_not_served")]


def test_twelve_security_failures_are_each_listed_under_pr_06_sec(tmp_path, config_dir):
    rows = "".join(FAIL_ROW.format(cls=c, name=escape(n, {"\"": "&quot;"}), line=10 + i) for i, (c, n) in enumerate(T_NAMES))
    (tmp_path / "HarnessSample.SecurityTests.trx").write_text(TRX.format(rows + '<UnitTestResult testName="ok" outcome="Passed" />'))
    o = S.parse_trx([tmp_path / "HarnessSample.SecurityTests.trx"], ["HarnessSample.SecurityTests"])
    assert (o.status, o.reason, o.passed, o.total, o.new_findings) == ("FAIL", "tests_failed", 1, 13, 12)
    assert len(o.findings) == 12 and o.findings[0]["file"] == "/w/test/T01_UnauthenticatedRejectionTests.cs"
    assert not any("s3cret" in f["message"] for f in o.findings)  # never the assertion message
    assert "HarnessSample.SecurityTests." not in o.detail and o.detail.startswith("T01a_")

    res, fdir = tmp_path / "res", tmp_path / "findings"
    _all_pass(res, [i for i in PR_IDS if i != "PR-06-SEC"])
    R.finish(res, "PR-06-SEC", **o.finish_kwargs())
    R.write_findings(fdir, "PR-06-SEC", o.findings)
    v = A.aggregate(res, config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=_baselines(config_dir), findings_dir=fdir)
    assert v.exit_code == 1
    md = report.markdown(v)
    section = md.split("**PR-06-SEC findings (blocking):**", 1)[1].split("\n\n", 2)[1]
    for c, n in T_NAMES:
        assert f"{c}.{n}" in section, n
    assert "s3cret" not in md


SLN = '''Microsoft Visual Studio Solution File, Format Version 12.00
Project("{9A19103F-16F7-4668-BE54-9A1E7A4F7556}") = "App.Core", "src\\App.Core\\App.Core.csproj", "{1}"
EndProject
Project("{9A19103F-16F7-4668-BE54-9A1E7A4F7556}") = "App.Tests", "test\\App.Tests\\App.Tests.csproj", "{2}"
EndProject
Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "App.SecurityTests", "test\\App.SecurityTests\\App.SecurityTests.csproj", "{3}"
EndProject
Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "App.IsolationChecks", "test\\App.IsolationChecks\\App.IsolationChecks.csproj", "{4}"
EndProject
'''
TEST_CSPROJ = '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Microsoft.NET.Test.Sdk" /></ItemGroup></Project>'


def _read(path):
    return "" if path.startswith("src") else TEST_CSPROJ


def test_test_projects_split_by_name_pattern():
    sec, unit = S.test_projects(SLN, _read, S.DEFAULT_SECURITY_TEST_PATTERNS)
    assert sec == ["test/App.SecurityTests/App.SecurityTests.csproj"]
    assert unit == ["test/App.IsolationChecks/App.IsolationChecks.csproj", "test/App.Tests/App.Tests.csproj"]
    sec, unit = S.test_projects(SLN, _read, ["*.securitytests", "*.IsolationChecks"])
    assert len(sec) == 2 and unit == ["test/App.Tests/App.Tests.csproj"]
    assert S.test_projects(SLN, _read, ["*.Nothing"])[0] == []


def _repo(tmp_path, monkeypatch, patterns):
    import shutil
    root = tmp_path / "repo"
    shutil.copytree(Path(M.__file__).resolve().parents[2] / "config", root / "harness" / "config")
    import yaml
    (root / "harness/config/app.yml").write_text(yaml.safe_dump(
        {"version": 1, "root": ".", "solution": "App.sln", "security_test_projects": patterns}))
    (root / "App.sln").write_text(SLN)
    for p in ("test/App.Tests/App.Tests.csproj", "test/App.SecurityTests/App.SecurityTests.csproj",
              "test/App.IsolationChecks/App.IsolationChecks.csproj"):
        (root / p).parent.mkdir(parents=True, exist_ok=True)
        (root / p).write_text(TEST_CSPROJ)
    monkeypatch.setattr(M, "REPO", root)
    monkeypatch.setattr(M, "SETTINGS", root / "harness" / "config")
    monkeypatch.setattr(M, "CENTRAL", root / "harness" / "config")
    monkeypatch.setattr(M, "RESULTS", tmp_path / "out" / "results")
    monkeypatch.setattr(M, "FINDINGS", tmp_path / "out" / "findings")
    return root


def test_no_matching_security_project_is_a_fail_never_a_pass(tmp_path, monkeypatch):
    _repo(tmp_path, monkeypatch, ["*.DoesNotExist"])
    (tmp_path / "SomeTests.trx").write_text(TRX.format('<UnitTestResult testName="x" outcome="Passed" />'))
    M.main(["parse-trx", "--check", "PR-06-SEC", "--glob", str(tmp_path / "*.trx"), "--projects", "security"])
    r = R.read(tmp_path / "out" / "results" / "PR-06-SEC.result")
    assert (r.status, r.reason) == ("FAIL", "no_security_tests_found")


def test_security_project_without_results_is_not_a_pass(tmp_path, monkeypatch, capsys):
    _repo(tmp_path, monkeypatch, ["*.SecurityTests"])
    M.main(["test-projects", "--kind", "security"])
    assert capsys.readouterr().out.split() == ["test/App.SecurityTests/App.SecurityTests.csproj"]
    M.main(["parse-trx", "--check", "PR-06-SEC", "--glob", str(tmp_path / "none" / "*.trx"), "--projects", "security"])
    assert R.read(tmp_path / "out" / "results" / "PR-06-SEC.result").status == "ERROR"
    # Results for some other project only: the security project is missing, so FAIL.
    (tmp_path / "App.Tests.trx").write_text(TRX.format('<UnitTestResult testName="x" outcome="Passed" />'))
    M.main(["parse-trx", "--check", "PR-06-SEC", "--glob", str(tmp_path / "*.trx"), "--projects", "security"])
    r = R.read(tmp_path / "out" / "results" / "PR-06-SEC.result")
    assert (r.status, r.reason) == ("FAIL", "test_project_missing")
    # And with its results present and passing, PASS.
    (tmp_path / "App.SecurityTests.trx").write_text(TRX.format('<UnitTestResult testName="s" outcome="Passed" />'))
    M.main(["parse-trx", "--check", "PR-06-SEC", "--glob", str(tmp_path / "App.SecurityTests.trx"), "--projects", "security"])
    assert R.read(tmp_path / "out" / "results" / "PR-06-SEC.result").status == "PASS"


def test_unit_tests_check_expects_every_non_security_project(tmp_path, monkeypatch):
    _repo(tmp_path, monkeypatch, ["*.SecurityTests"])
    (tmp_path / "App.Tests.trx").write_text(TRX.format('<UnitTestResult testName="x" outcome="Passed" />'))
    M.main(["parse-trx", "--check", "PR-06", "--glob", str(tmp_path / "*.trx"), "--projects", "unit"])
    r = R.read(tmp_path / "out" / "results" / "PR-06.result")
    assert (r.status, r.reason) == ("FAIL", "test_project_missing") and "App.IsolationChecks" in r.detail



def test_no_unit_test_project_is_not_configured_unless_required(tmp_path, monkeypatch):
    """3.1.1: a solution whose only test projects are security tests (or none): PR-06 is NOT_CONFIGURED
    with reason no_unit_test_projects, named in the report; app.yml require_unit_tests: true fails it."""
    import yaml
    from harnesslib import aggregate as A
    from harnesslib import report as REP
    root = _repo(tmp_path, monkeypatch, ["*.SecurityTests", "*.Tests", "*.IsolationChecks"])
    M.main(["parse-trx", "--check", "PR-06", "--glob", str(tmp_path / "none" / "*.trx"), "--projects", "unit"])
    r = R.read(tmp_path / "out" / "results" / "PR-06.result")
    assert (r.status, r.reason) == ("NOT_RUN", "no_unit_test_projects") and r.not_configured
    reg = P.load_registry(root / "harness" / "config" / "checks.yml")
    c = next(x for x in reg.workflows["pr-gate"] if x.id == "PR-06")
    gate = P.load_rollout(root / "harness" / "config" / "rollout.yml").gate("PR-06")
    assert A._classify(r, c, gate, NOW.date(), {}) == ("NOT_CONFIGURED", "no_unit_test_projects")
    row = {"outcome": "NOT_CONFIGURED", "check_id": "PR-06", "name": c.name, "reason": r.reason, "detail": r.detail,
           "turn_on": c.turn_on}
    table = "\n".join(REP.not_running_table([row]))
    assert "no_unit_test_projects" in table and "require_unit_tests" in table
    cfg = yaml.safe_load((root / "harness/config/app.yml").read_text())
    (root / "harness/config/app.yml").write_text(yaml.safe_dump({**cfg, "require_unit_tests": True}))
    M.main(["parse-trx", "--check", "PR-06", "--glob", str(tmp_path / "none" / "*.trx"), "--projects", "unit"])
    r = R.read(tmp_path / "out" / "results" / "PR-06.result")
    assert (r.status, r.reason) == ("FAIL", "no_unit_tests_found")


def test_job_status_command_exit_code_and_summary(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path, monkeypatch, ["*.SecurityTests"])
    _baselines(root / "harness" / "config")
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    R.finish(tmp_path / "out" / "results", "PR-06-SEC", "FAIL", "tests_failed", 1, 2, new_findings=1, detail="T01a_x")
    R.write_findings(tmp_path / "out" / "findings", "PR-06-SEC",
                     [{"file": "test/App.SecurityTests/T01.cs", "line": 12, "message": "test failed: T01.T01a_x"}])
    code = M.main(["job-status", "--check", "PR-06-SEC", "--job", "Security tests", "--event", "pull_request",
                   "--results", str(tmp_path / "out" / "results")])
    out = capsys.readouterr().out
    assert code == 1
    assert "::error file=test/App.SecurityTests/T01.cs,line=12,title=PR-06-SEC::test failed: T01.T01a_x" in out
    assert "PR-06-SEC findings (blocking)" in summary.read_text()


def test_test_findings_use_the_first_stack_frame_inside_the_repo(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "test" / "App.SecurityTests").mkdir(parents=True)
    (repo / "test" / "App.SecurityTests" / "T03.cs").write_text("// test")
    monkeypatch.setattr(M, "REPO", repo)
    monkeypatch.setattr(M, "RESULTS", tmp_path / "out" / "results")
    monkeypatch.setattr(M, "FINDINGS", tmp_path / "out" / "findings")
    st = ("   at Shouldly.ShouldBe() in /_/src/Shouldly/ShouldBe.cs:line 12\n"
          "   at T03.T03a() in /_/test/App.SecurityTests/T03.cs:line 40\n")
    row = (f'<UnitTestResult testName="App.SecurityTests.T03.T03a" outcome="Failed"><Output><ErrorInfo>'
           f'<StackTrace>{st}</StackTrace></ErrorInfo></Output></UnitTestResult>'
           '<UnitTestResult testName="App.SecurityTests.T03.T03b" outcome="Failed"><Output><ErrorInfo>'
           '<StackTrace>   at Lib.X() in /_/src/Lib/X.cs:line 1</StackTrace></ErrorInfo></Output></UnitTestResult>')
    (tmp_path / "a.trx").write_text(TRX.format(row))
    M._finish("PR-06-SEC", S.parse_trx([tmp_path / "a.trx"]))
    got = R.read_findings(tmp_path / "out" / "findings", "PR-06-SEC")
    assert got[0] == {"file": "test/App.SecurityTests/T03.cs", "line": 40, "message": "test failed: T03.T03a", "test": "T03.T03a"}
    assert got[1] == {"file": None, "line": None, "message": "test failed: T03.T03b", "test": "T03.T03b"}  # no frame in the repo


def test_checkov_findings_are_repo_relative(tmp_path):
    rep = [{"summary": {"passed": 1, "failed": 1, "parsing_errors": 0}, "results": {"failed_checks": [
        {"check_id": "CKV_AZURE_44", "check_name": "TLS", "file_path": "/main.bicep", "file_line_range": [18, 30], "resource": "s"}]}}]
    (tmp_path / "c.json").write_text(json.dumps(rep))
    assert S.parse_checkov(tmp_path / "c.json", scan_dir="infra").findings[0]["file"] == "infra/main.bicep"
    assert S.parse_checkov(tmp_path / "c.json").findings[0]["file"] == "main.bicep"


def test_findings_at_the_same_place_share_one_annotation(tmp_path, config_dir):
    R.finish(tmp_path / "res", "PR-06-SEC", "FAIL", "tests_failed", 2, 5, new_findings=3)
    s = js(tmp_path, config_dir, ["PR-06-SEC"])
    found = {"PR-06-SEC": [{"file": "src/M.cs", "line": 99, "message": "test failed: T04a"},
                           {"file": "src/M.cs", "line": 99, "message": "test failed: T04b"},
                           {"file": "test/T01.cs", "line": 46, "message": "test failed: T01"}]}
    lines = report.job_annotations(s, found)
    assert len(lines) == 3
    assert lines[1] == "::error file=src/M.cs,line=99,title=PR-06-SEC::2 findings here: test failed: T04a; test failed: T04b"


SLNX = '''\ufeff<Solution>
  <Folder Name="/src/">
    <Project Path="src/App.Core/App.Core.csproj" />
  </Folder>
  <Folder Name="/test/">
    <Project Path="test\\App.Tests\\App.Tests.csproj" />
    <Project Type="Classic C#" Path="test/App.SecurityTests/App.SecurityTests.csproj" Id="x" />
  </Folder>
</Solution>
'''


def test_slnx_solutions_are_read_too():
    sec, unit = S.test_projects(SLNX, _read, S.DEFAULT_SECURITY_TEST_PATTERNS)
    assert sec == ["test/App.SecurityTests/App.SecurityTests.csproj"]
    assert unit == ["test/App.Tests/App.Tests.csproj"]
