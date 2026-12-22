"""3.1.3: what the verdict and the fix-it comment say (tamper, missing, blocks soon, package
projects, dependency review, WF-01 fixes, compile errors, doc links)."""
import json
from dataclasses import asdict
from datetime import date
from pathlib import Path

from harnesslib import aggregate as A
from harnesslib import doclinks
from harnesslib import guards as G
from harnesslib import policy as Pol
from harnesslib import prcomment as P
from harnesslib import result as R
from harnesslib import scanners as S

from test_aggregate import NOW, PR_IDS, _baselines
from test_prcomment import _ctx, _hints, _sections


def _owned_digests(tmp_path, config_dir):
    owners = Pol.load_registry(config_dir / "checks.yml").owners("pr-gate")
    res = tmp_path / "res"
    for cid in PR_IDS:
        R.finish(res / f"harness-results-{owners[cid]}", cid, "PASS", "ok", 1, 1)
    bt = res / "harness-results-build-test"
    digests = {j: R.results_digest(res / f"harness-results-{j}") for j in {owners[c] for c in PR_IDS}}
    digests["build-test"] = ";".join([R.seal(bt, ["PR-01", "PR-01-MED"]), R.seal(bt, ["PR-01-CA"]), R.seal(bt, ["PR-06"]), R.seal(bt, ["PR-11"])])
    return res, digests


def _agg(tmp_path, config_dir, res, digests):
    return A.aggregate(res, config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=_baselines(config_dir), digests=digests)


def test_seal_check_tells_tampering_from_a_job_that_published_nothing(tmp_path, config_dir):
    res, digests = _owned_digests(tmp_path, config_dir)
    bt = res / "harness-results-build-test"
    assert R.seal_check(bt, "build-test", digests["build-test"]) == ([], "")
    R.finish(bt, "PR-01", "FAIL", "x", 0, 1, new_findings=1)
    assert R.seal_check(bt, "build-test", digests["build-test"])[1] == R.TAMPERED
    sec = res / "harness-results-secrets"
    assert R.seal_check(sec, "secrets", "")[1] == R.UNVERIFIED          # job crashed before its digest step
    assert R.seal_check(sec, "secrets", "f" * 64)[1] == R.TAMPERED      # a digest exists and differs


def test_a_tampered_job_marks_its_checks_untrusted_and_the_comment_says_so(tmp_path, config_dir):
    """Drill #16: a unit test rewrote PR-01.result as PASS after the PR-01 seal."""
    res, digests = _owned_digests(tmp_path, config_dir)
    R.finish(res / "harness-results-build-test", "PR-01", "PASS", "ok", 2, 2)  # forged after the seal
    v = _agg(tmp_path, config_dir, res, digests)
    rows = {r.check_id: r for r in v.rows}
    assert v.exit_code == 1
    assert rows["HX-RESULTS"].reason == A.RESULTS_TAMPERED and "changed after they were recorded" in rows["HX-RESULTS"].detail
    for cid in ("PR-01", "PR-01-CA", "PR-01-MED", "PR-06"):
        # Warn-mode gates too (PR-01-CA, PR-01-MED): never a finding, never a pass.
        assert (rows[cid].outcome, rows[cid].reason, rows[cid].status) == ("BLOCK", "results_not_trusted", "MISSING")
        assert rows[cid].findings == []
    body = P.render(json.loads(json.dumps(asdict(v), default=str)), _hints(), _ctx())
    top, _ = _sections(body)
    assert "FAIL: the harness's results were changed by code in this pull request" in top
    assert "Results changed after they were sealed (blocked on purpose)" in top
    assert "This is blocked on purpose" in top and "A re-run does not help" in top
    assert "Not counted because of this" in top and "PR-01-CA" in top
    # 3.2.0: long check names are not cut mid-word (PR-06 read "...except the security t...").
    assert "xUnit unit tests (all test projects except the security tests)" in top
    assert "A unit test failed" not in body and "A .NET security analyser flagged" not in body
    assert "A result file could not be read" not in body
    assert "**Blocking**" not in top          # nothing else blocks


def test_a_job_that_published_no_digest_is_not_called_tampering(tmp_path, config_dir):
    res, digests = _owned_digests(tmp_path, config_dir)
    v = _agg(tmp_path, config_dir, res, {**digests, "secrets": ""})
    rows = {r.check_id: r for r in v.rows}
    assert rows["HX-RESULTS"].reason == A.RESULTS_UNREADABLE
    assert rows["PR-04"].reason == "results_not_verified" and rows["PR-04"].outcome == "BLOCK"
    body = P.render(json.loads(json.dumps(asdict(v), default=str)), _hints(), _ctx())
    assert "changed after they were sealed" not in body and "published no seal" in body


def test_a_missing_result_says_missing_not_a_finding(tmp_path, config_dir):
    from test_aggregate import _all_pass
    res = tmp_path / "res"
    _all_pass(res, [c for c in PR_IDS if c != "PR-06"])
    v = A.aggregate(res, config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=_baselines(config_dir))
    body = P.render(json.loads(json.dumps(asdict(v), default=str)), _hints(), _ctx())
    assert "No result: the job that runs this check did not report it" in body and "A unit test failed" not in body


def test_blocks_soon_lists_gates_with_findings_and_expiring_baselines(tmp_path, config_dir):
    rollout = Pol.load_rollout(config_dir / "rollout.yml")
    reg = Pol.load_registry(config_dir / "checks.yml")
    raw = Pol.load_yaml(config_dir / "rollout.yml")
    g = rollout.gate("PR-07-BASICAUTH")
    flip = g.flip_date()
    today = date.fromordinal(flip.toordinal() - 5)
    row = A.Row("PR-07-BASICAUTH", "n", "o", "c", "FAIL", "WARN", "r", g.mode_text, new_findings=2)
    got = A.upcoming_blocks([row], rollout, reg, raw, today, "pr-gate")
    assert {"check_id": "PR-07-BASICAUTH", "days_left": 5, "findings": 2}.items() <= got[0].items()
    assert A.upcoming_text(got[0]).startswith(f"In 5 days ({flip}) PR-07-BASICAUTH will block: 2 existing findings")
    # No findings in this run: nothing to warn about in a pull request.
    assert not [u for u in A.upcoming_blocks([], rollout, reg, raw, today, "pr-gate") if u["kind"] == "gate"
                and u["check_id"] == "PR-07-BASICAUTH"]
    # The nightly cannot see pull request findings: it lists the date.
    night = [u for u in A.upcoming_blocks([], rollout, reg, raw, today, "repo-nightly") if u["check_id"] == "PR-07-BASICAUTH"]
    assert night and night[0]["findings"] is None and "starts to block" in A.upcoming_text(night[0])
    # A dated baseline that expires soon: HX-POLICY blocks every pull request the day after.
    exp = Pol.to_date(raw["baselines"]["semgrep"]["expires"], "x")
    near = A.upcoming_blocks([], rollout, reg, raw, date.fromordinal(exp.toordinal() - 3), "repo-nightly")
    b = next(u for u in near if u["kind"] == "baseline")
    assert b["days_left"] == 4 and "HX-POLICY then blocks every pull request" in A.upcoming_text(b)
    assert not A.upcoming_blocks([row], rollout, reg, raw, date.fromordinal(flip.toordinal() - 30), "pr-gate")


def test_pr01_names_the_project_that_brings_the_package_in():
    log = ("/home/runner/work/app/app/src/App.Web/App.Web.csproj : warning NU1903: Package 'System.Data.SqlClient' 4.8.5 "
           "has a known high severity vulnerability, https://github.com/advisories/GHSA-98g6-xh36-x2p7 [/w/App.sln]\n")
    o = S.parse_dotnet_log(log, 0, r"^CA\d+$")["PR-01"]
    assert o.findings[0]["file"].endswith("src/App.Web/App.Web.csproj") and o.findings[0]["via"] == "App.Web.csproj"
    listing = {"projects": [{"path": "/w/src/App.Core/App.Core.csproj", "frameworks": [{"transitivePackages": [
        {"id": "System.Data.SqlClient", "resolvedVersion": "4.8.5", "vulnerabilities": [
            {"severity": "High", "advisoryurl": "https://github.com/advisories/GHSA-98g6-xh36-x2p7"}]}]}]}]}
    o = S.parse_dotnet_log(log, 0, r"^CA\d+$", listing)["PR-01"]
    assert o.findings[0]["via"] == "App.Core.csproj (transitive), App.Web.csproj"
    what = P._finding_what("PR-01", o.findings[0], P.Hint(), "job")
    assert "brought in by App.Core.csproj (transitive), App.Web.csproj" in what


def test_dependency_review_names_package_advisory_and_manifest():
    vuln = json.dumps([{"change_type": "added", "manifest": "src/App/packages.lock.json", "name": "System.Data.SqlClient",
                        "version": "4.8.5", "vulnerabilities": [{"severity": "high", "advisory_ghsa_id": "GHSA-98g6-xh36-x2p7",
                                                                 "advisory_url": "https://github.com/advisories/GHSA-98g6-xh36-x2p7"}]},
                       {"change_type": "removed", "name": "Old", "version": "1", "vulnerabilities": [{"severity": "high"}]}])
    o = S.parse_dependency_review("failure", vuln, json.dumps({"forbidden": [{"name": "Gpl", "version": "2", "license": "GPL-3.0"}]}))
    assert o.status == "FAIL" and o.new_findings == 2
    pkg = o.findings[0]
    assert (pkg["package"], pkg["version"], pkg["severity"], pkg["file"]) == ("System.Data.SqlClient", "4.8.5", "High", "src/App/packages.lock.json")
    assert "licence forbidden: Gpl 2 (GPL-3.0)" in o.findings[1]["message"]
    assert S.parse_dependency_review("success").status == "PASS"
    bare = S.parse_dependency_review("failure", "not json")
    assert bare.status == "FAIL" and bare.detail == "see the dependency-review step"
    h = _hints().find("PR-03", "dependency_review_failed", rule="dependency-review")
    assert "Upgrade {package}" in h.fix


def test_wf01_problems_get_their_own_fix():
    o = G.workflow_hardening({"codeql.yml": "on: pull_request_target\npermissions: {}\njobs: {}\n"})
    assert o.findings[0]["rule"] == "wf-pull-request-target"
    hints = _hints()
    for rule, _ in G.WF_RULES:
        assert hints.find("WF-01", rule=rule).level == "rule", rule
    assert "pull_request_target runs with a write token" in hints.find("WF-01", rule="wf-pull-request-target").fix


def test_a_broken_build_shows_the_first_compile_errors():
    log = ("/w/src/App/Program.cs(12,30): error CS1002: ; expected [/w/src/App/App.csproj]\n"
           "/w/src/App/Program.cs(12,30): error CS1002: ; expected [/w/src/App/App.csproj]\n"
           "Build FAILED.\n")
    outs = S.split_dotnet_phase(S.parse_dotnet_log(log, 1, r"^CA\d+$"), "build", 1)
    ca = outs["PR-01-CA"]
    assert ca.status == "ERROR" and ca.reason == "build_failed"
    assert ca.findings == [{"file": "/w/src/App/Program.cs", "line": 12, "rule": "CS1002", "message": "CS1002: ; expected"}]
    assert "first error CS1002: ; expected at Program.cs:12" in ca.detail
    v = {"overall": "ERROR", "rows": [{"check_id": "PR-01-CA", "name": "Build", "outcome": "ERROR", "reason": "build_failed",
                                       "findings": [{**ca.findings[0], "file": "src/App/Program.cs"}]}]}
    body = P.render(v, _hints(), _ctx())
    assert "  - `src/App/Program.cs:12`: CS1002: ; expected" in body


def test_doc_links_point_at_the_harness_release_not_the_product_repo():
    server, src, app = "https://example.test", "acme/" + "dotnet-azure-security-harness", "acme/app"
    url = doclinks.harness_url("reading-the-results", server, src, "3.1.3", app)
    assert url == f"{server}/{src}/blob/v3.1.3/{doclinks.path('reading-the-results')}"
    # The harness repo itself, or no release: HEAD of the running repo.
    assert "/blob/HEAD/" in doclinks.harness_url("reading-the-results", server, "acme/h", "3.1.3", "acme/h")
    assert "/blob/HEAD/" in doclinks.harness_url("reading-the-results", server, "workspace", "3.1.3", app)
    ctx = _ctx()
    P._docs(ctx, {"harness_version": "3.1.3", "harness_source": src}, server, app)
    assert ctx.readme_url.startswith(f"{server}/{src}/blob/v3.1.3/")
    assert ctx.rollout_url.endswith("#rollout-dates")


def test_comment_links_product_developers_to_the_setup_and_usage_guide():
    """3.4.0 G13 (guide review M6): "how to read this" opens USING.md, rendered on GitHub, at the
    harness release that ran, so a developer who has only the product repo reaches the guide."""
    server, src, app = "https://example.test", "acme/" + "dotnet-azure-security-harness", "acme/app"
    ctx = _ctx()
    P._docs(ctx, {"harness_version": "3.4.0", "harness_source": src}, server, app)
    assert ctx.readme_url == f"{server}/{src}/blob/v3.4.0/harness/docs/USING.md#reading-a-verdict-and-the-report"
    body = P.render({"overall": "PASS", "rows": [], "harness_source": src, "harness_version": "3.4.0"}, _hints(), ctx)
    assert f"[how to read this]({ctx.readme_url})" in body
    for key in ("guide-verdict", "guide-fixing", "guide-false-positive", "guide-cards"):
        assert doclinks.path(key).startswith("harness/docs/USING.md#")


def test_package_hints_name_the_fixed_version_and_say_no_fix_only_when_there_is_none():
    """3.2.0 upgrade finding: System.Data.SqlClient 4.8.5 has a fix (4.8.6), so the hint names it."""
    from harnesslib import prcomment as P
    adv = "https://github.com/advisories/GHSA-98g6-xh36-x2p7"
    nofix = "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"
    verdict = {"rows": [
        {"check_id": "PR-01", "outcome": "BLOCK", "reason": "nuget_audit_high_or_critical", "name": "NuGet", "findings": [
            {"package": "System.Data.SqlClient", "version": "4.8.5", "advisory": adv, "rule": "NU1904"},
            {"package": "Some.Lib", "version": "1.0.0", "advisory": nofix, "rule": "NU1904"},
            {"package": "Other.Lib", "version": "2.0.0", "advisory": "https://github.com/advisories/GHSA-zzzz-zzzz-zzzz", "rule": "NU1904"}]},
        {"check_id": "PR-03", "outcome": "BLOCK", "reason": "dependency_review_failed", "name": "Dependency review", "findings": [
            {"package": "System.Data.SqlClient", "version": "4.8.5", "advisory": adv, "rule": "dependency-review"}]}]}
    calls = []

    def api(method, path, body=None):
        calls.append(path)
        if path == "/advisories/GHSA-98g6-xh36-x2p7":
            return 200, {"vulnerabilities": [
                {"package": {"ecosystem": "nuget", "name": "System.Data.SqlClient"}, "first_patched_version": "4.2.1"},
                {"package": {"ecosystem": "nuget", "name": "System.Data.SqlClient"}, "first_patched_version": "4.8.6"}]}
        if path == "/advisories/GHSA-aaaa-bbbb-cccc":
            return 200, {"vulnerabilities": [{"package": {"name": "Some.Lib"}, "first_patched_version": None}]}
        return 500, None
    ctx = P.Context()
    ctx.fixed = P.fixed_versions(api, verdict)
    assert sorted(calls) == ["/advisories/GHSA-98g6-xh36-x2p7", "/advisories/GHSA-aaaa-bbbb-cccc", "/advisories/GHSA-zzzz-zzzz-zzzz"]
    hints = P.Hints.load(Path(__file__).resolve().parents[1] / "config" / "fix-hints.yml")
    body = P.render(verdict, hints, ctx)
    sql = [line for line in body.splitlines() if "System.Data.SqlClient" in line]
    assert len(sql) == 2 and all("4.8.6 or later (fixed in 4.8.6" in line for line in sql)
    assert all("no fixed version" not in line.lower() for line in sql)
    some = next(line for line in body.splitlines() if "Some.Lib" in line)
    assert "has no fixed version of" in some and "PR-01 suppression" in some
    other = next(line for line in body.splitlines() if "Other.Lib" in line)   # lookup failed: read the advisory
    assert "fixed version" in other and "If the advisory names no fixed version" in other and "has no fixed version" not in other
    ctx.dependabot = True
    dep = P.render(verdict, hints, ctx)
    assert "Fixed in 4.8.6: update" in dep


def test_a_cut_comment_never_ends_in_half_a_tag():
    assert P._cut("ok\n<details><summary>x</summary>", 8) == "ok\n"
    assert P._cut("a < b and more", 6) == "a < b "
    assert P._cut("ok <sub>x</sub>", 15) == "ok <sub>x</sub>"
