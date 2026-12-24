"""The fix-it pull request comment (harnesslib pr-comment): rendering, redaction, sticky update, fork fallback."""
import json
import re
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

import yaml

from harnesslib import aggregate as A
from harnesslib import policy
from harnesslib import prcomment as P
from harnesslib import result as R
from harnesslib import scanners as S

from test_aggregate import PR_IDS, _all_pass, _baselines

NOW = datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)
HARNESS = Path(__file__).resolve().parent.parent
HINTS = HARNESS / "config" / "fix-hints.yml"
RUN = "https://github.com/o/r/actions/runs/7"
JOBS = {name: f"https://github.com/o/r/actions/runs/7/job/{i}" for i, name in enumerate(sorted(set(P.CHECK_JOB.values())))}
TRX = ('<?xml version="1.0"?><TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010"><Results>{}</Results></TestRun>')


def _fake(*parts: str) -> str:
    return "".join(parts)


def _hints():
    return P.Hints.load(HINTS)


def _ctx(**kw):
    return P.Context(run_url=RUN, job_urls=JOBS, **kw)


def _verdict(tmp_path, config_dir, results: dict, findings: dict | None = None) -> dict:
    """A real verdict (aggregate) from result files: {check: (status, reason, passed, total, new)}."""
    res, fdir = tmp_path / "res", tmp_path / "findings"
    _all_pass(res, [i for i in PR_IDS + ["PR-03"] if i not in results])
    for cid, (st, reason, passed, total, new) in results.items():
        R.finish(res, cid, st, reason, passed, total, new_findings=new)
    for cid, items in (findings or {}).items():
        R.write_findings(fdir, cid, items)
    v = A.aggregate(res, config_dir, "pr-gate", "pull_request", {"code_security": True}, now=NOW,
                    repo_root=_baselines(config_dir), findings_dir=fdir)
    return json.loads(json.dumps(asdict(v), default=str))


def _sections(body: str) -> tuple[str, str]:
    """(visible part, collapsed part)."""
    i = body.find("<details>")
    return (body, "") if i < 0 else (body[:i], body[i:])


# --------------------------------------------------------------------------- rendering


def test_dependabot_update_with_a_vulnerable_package_and_a_build_break(tmp_path, config_dir):
    """PR #21 'Bump the microsoft group with 8 updates': PR-01, PR-03, PR-06 ERROR, PR-06-SEC, PR-07-BASICAUTH warn."""
    log = ("/src/a.csproj : error NU1903: Package 'Microsoft.Bcl.Cryptography' 11.0.0 has a known high severity "
           "vulnerability, https://github.com/advisories/GHSA-jhxf-6qff-p2jg [/src/x.sln]\n")
    pr01 = S.parse_dotnet_log(log, 1, r"^CA\d+$")["PR-01"]
    sec = [{"file": "src/HarnessSample.Web.Host/Startup/Startup.cs", "line": 105, "test": f"ProductionExposureTests.{n}",
            "message": f"test failed: ProductionExposureTests.{n}"} for n in
           ("production_host_is_up", 'swagger_is_not_mapped_in_production(path: "/swagger")')]
    # The gate date this test reads (14 days after NOW), not the shipped one, which moves.
    roll = config_dir / "rollout.yml"
    roll.write_text(re.sub(r'(PR-07-BASICAUTH: \{ mode: "warn-until:)[0-9-]+', r"\g<1>2026-12-28", roll.read_text()))
    v = _verdict(tmp_path, config_dir, {
        "PR-01": (pr01.status, pr01.reason, 0, 1, 1), "PR-03": ("FAIL", "dependency_review_failed", 0, 1, 1),
        "PR-06": ("ERROR", "no_trx_files", 0, 0, 0), "PR-06-SEC": ("FAIL", "tests_failed", 2, 13, 11),
        "PR-07-BASICAUTH": ("FAIL", "basic_auth_publishing_enabled", 0, 2, 2)},
        {"PR-01": pr01.findings, "PR-06-SEC": sec,
         "PR-07-BASICAUTH": [{"file": "infra/main.bicep", "line": 66, "message": "functionApp: no basicPublishingCredentialsPolicies 'scm' with allow: false"}]})
    body = P.render(v, _hints(), _ctx(dependabot=True))
    top, collapsed = _sections(body)
    assert body.startswith(P.MARKER)
    assert "FAIL: 3 checks block this pull request" in top
    assert ("This update brings in a package with a known High vulnerability: Microsoft.Bcl.Cryptography version 11.0.0 "
            "([GHSA-jhxf-6qff-p2jg](https://github.com/advisories/GHSA-jhxf-6qff-p2jg))") in top
    assert "Wait for a fixed version of the update, or add a dated suppression" in top
    assert "Dependency review rejects this update" in top
    build = JOBS["Build, vulnerable packages and unit tests"]
    assert re.search(r"\]\(" + re.escape(build) + r"\) <sub>PR-06</sub>.*could not run: The build or tests did not produce results.*"
                     + re.escape(f"[Build, vulnerable packages and unit tests job]({build}) log"), top)
    assert f"]({JOBS['Security tests (access, tenants, secrets)']}) <sub>PR-06-SEC</sub>" in top
    assert "`ProductionExposureTests.production_host_is_up` failed" in top
    assert "`src/HarnessSample.Web.Host/Startup/Startup.cs:105`" in top
    assert "+9 more" in top                                     # 11 failed, 2 findings in the sidecar
    # Blocking first; warn and passed collapsed.
    assert top.index("**Blocking**") < top.index("**Could not run**")
    # The warn gate's rows are collapsed; only the "blocks soon" notice (14 days before 2026-12-28) is on top.
    assert "**Blocks soon:** In 14 days (2026-12-28) PR-07-BASICAUTH will block: 2 existing findings" in top
    assert "<sub>PR-07-BASICAUTH</sub> | blocks from" not in top and "<sub>PR-07-BASICAUTH</sub> | blocks from" in collapsed and "blocks from 2026-12-28" in collapsed
    assert "| Check | Protects against | Mode | Result |" in collapsed and "<sub>PR-04" in collapsed


def test_a_human_pull_request_gets_the_upgrade_wording(tmp_path, config_dir):
    log = ("/src/a.csproj : error NU1904: Package 'Foo' 1.2.3 has a known critical severity vulnerability, "
           "https://github.com/advisories/GHSA-aaaa-bbbb-cccc [/src/x.sln]\n")
    o = S.parse_dotnet_log(log, 1, r"^CA\d+$")["PR-01"]
    v = _verdict(tmp_path, config_dir, {"PR-01": (o.status, o.reason, 0, 1, 1)}, {"PR-01": o.findings})
    body = P.render(v, _hints(), _ctx())
    assert "Foo 1.2.3 has a known Critical vulnerability ([GHSA-aaaa-bbbb-cccc](https://github.com/advisories/GHSA-aaaa-bbbb-cccc))" in body
    assert "Upgrade Foo to the fixed version" in body and "This update" not in body


def test_the_teams_own_security_test_shows_name_assertion_and_line(tmp_path, config_dir):
    """A test the team wrote (no hint): name, the assertion message as the fix instruction, file:line, fallback fix."""
    msg = ("invoiceMethods should be empty but had 1 item and was [&quot;InvoiceAppService.Export&quot;]. "
           "Add [AbpAuthorize(PermissionNames.Invoices_Export)] to InvoiceAppService.Export or allowlist it with a reason.")
    row = ('<UnitTestResult testName="App.SecurityTests.T05_InvoiceTests.T05_export_needs_permission" outcome="Failed"><Output>'
           f'<ErrorInfo><Message>{msg}</Message><StackTrace>   at Shouldly.X() in /_/src/Shouldly/X.cs:line 9\n'
           '   at T05.T05_export_needs_permission() in /w/test/App.SecurityTests/T05_InvoiceTests.cs:line 31</StackTrace>'
           '</ErrorInfo></Output></UnitTestResult><UnitTestResult testName="ok" outcome="Passed" />')
    (tmp_path / "App.SecurityTests.trx").write_text(TRX.format(row))
    o = S.parse_trx([tmp_path / "App.SecurityTests.trx"])
    found = [{**f, "file": "test/App.SecurityTests/T05_InvoiceTests.cs", "line": 31} for f in o.findings]
    v = _verdict(tmp_path, config_dir, {"PR-06-SEC": (o.status, o.reason, o.passed, o.total, o.new_findings)}, {"PR-06-SEC": found})
    body = P.render(v, _hints(), _ctx())
    line = next(x for x in body.splitlines() if "T05_export_needs_permission" in x)
    assert "`T05_InvoiceTests.T05_export_needs_permission` failed: invoiceMethods should be empty" in line
    assert "Add \\[AbpAuthorize(PermissionNames.Invoices_Export)\\] to InvoiceAppService.Export" in line   # brackets escaped (I4)
    assert "`test/App.SecurityTests/T05_InvoiceTests.cs:31`" in line
    assert P.TEST_FALLBACK in line
    # Annotations and the report still name the test only.
    assert all("Should" not in f["message"] and "invoiceMethods" not in f["message"] for f in o.findings)


def test_a_repeated_assertion_message_is_shown_once(tmp_path, config_dir):
    sec = [{"file": "src/M.cs", "line": 99, "test": f"T04.T04_{n}", "assertion": "Startup failed: pass phrase is a template default",
            "message": f"test failed: T04.T04_{n}"} for n in ("a", "b")]
    v = _verdict(tmp_path, config_dir, {"PR-06-SEC": ("FAIL", "tests_failed", 0, 2, 2)}, {"PR-06-SEC": sec})
    body = P.render(v, _hints(), _ctx())
    assert body.count("Startup failed: pass phrase") == 1 and "`T04.T04_b` failed: same message as above" in body


def test_a_hint_for_a_test_name_prefix_is_used(tmp_path):
    h = P.Hints.load(HINTS)
    assert h.find("PR-06-SEC", "tests_failed", test="ProductionExposureTests.production_host_is_up").key.endswith("host_is_up")
    assert h.find("PR-06-SEC", "tests_failed", test='ProductionExposureTests.swagger_is_not_mapped_in_production(path: "/x")').key == "ProductionExposureTests.swagger_is_not_mapped_in_production"
    assert h.find("PR-05", "new_findings", rule="harness-abp-crud-appservice-without-authorization").key == "harness-abp-*"
    assert h.find("PR-04", "secrets_found", rule="stripe-api-key").key == "*-api-key"
    assert h.find("PR-06", "tests_failed", test="Mine.Test1").level == "check"
    custom = tmp_path / "h.yml"
    custom.write_text(yaml.safe_dump({"version": 1, "tests": {"InvoiceTests.": "Check the invoice permission."}}))
    assert P.Hints.load(custom).find("PR-06", "tests_failed", test="InvoiceTests.T1").fix == "Check the invoice permission."


def test_pass_verdict(tmp_path, config_dir):
    body = P.render(_verdict(tmp_path, config_dir, {}), _hints(), _ctx())
    top, collapsed = _sections(body)
    assert "PASS: nothing blocks this pull request" in top and "**Blocking**" not in top
    assert "**All checks** (25 passed of 25)" in top and "<summary>Harness internals" in collapsed


def test_no_verdict_is_not_a_pass():
    body = P.render(None, _hints(), _ctx())
    assert "no verdict" in body and "not a pass" in body and RUN in body


def test_every_pr_gate_check_has_a_fallback_hint_and_a_job():
    checks = yaml.safe_load((HARNESS / "config" / "checks.yml").read_text())["workflows"]["pr-gate"]["checks"]
    h = _hints()
    for c in checks:
        assert c["id"] in h.checks and h.checks[c["id"]].fix, c["id"]
        if c.get("planned"):   # 4.0.0: its job name joins CHECK_JOB when the pr-gate step lands (group W2)
            continue
        assert c["id"] in P.CHECK_JOB, c["id"]
    for v in list(h.rules.values()) + list(h.checks.values()) + list(h.reasons.values()) + list(h.dependabot.values()):
        assert "\u2014" not in v.fix + v.what


def test_check_job_map_matches_pr_gate():
    wf = yaml.safe_load((HARNESS.parent / ".github" / "workflows" / "pr-gate.yml").read_text())
    seen = {}
    for job in wf["jobs"].values():
        for step in job.get("steps") or []:
            run = str(step.get("run", ""))
            if "harnesslib job-status" in run:
                for cid in re.findall(r"--check (\S+)", run):
                    seen[cid] = job["name"]
    # 4.0.0: a planned check's job-status step runs only once switched on; its CHECK_JOB entry lands then.
    planned = set(policy.load_registry(HARNESS / "config" / "checks.yml").planned())
    seen = {cid: name for cid, name in seen.items() if cid not in planned}
    assert seen and all(P.CHECK_JOB[cid] == name for cid, name in seen.items()), seen
    assert {k for k in P.CHECK_JOB if k not in ("HX-POLICY", "HX-RESULTS")} == set(seen)
    comment = wf["jobs"]["comment"]
    assert comment["permissions"] == {"actions": "read", "pull-requests": "write", "packages": "read"}
    assert comment["needs"] == ["verdict"] and "pull_request" in comment["if"]
    assert "secrets." not in yaml.safe_dump(comment)


# --------------------------------------------------------------------------- redaction and escaping


def test_gitleaks_shows_rule_and_place_never_the_value(tmp_path, config_dir):
    # Fake values are assembled at run time so the harness's own Gitleaks scan does not match this file.
    secret = _fake("q9fK2", "mQ7xLp4", "Rt8Vw3Yz6")
    (tmp_path / "g.json").write_text(json.dumps([{"RuleID": "abp-jwt-security-key", "File": "/repo/src/appsettings.json",
                                                  "StartLine": 16, "Secret": secret, "Match": _fake('"Security', 'Key": "', secret, '"'),
                                                  "Commit": "abcdef1234567890"}]))
    o = S.parse_gitleaks({"git": tmp_path / "g.json"})
    v = _verdict(tmp_path, config_dir, {"PR-04": (o.status, o.reason, o.passed, o.total, o.new_findings)}, {"PR-04": o.findings})
    v["rows"][[r["check_id"] for r in v["rows"]].index("PR-04")]["detail"] += f" {secret}"  # even if a value got in
    body = P.render(v, _hints(), _ctx())
    assert secret not in body and "9fK2mQ7x" not in body
    assert "Secret found by rule `abp-jwt-security-key` (value not shown)" in body
    assert "`src/appsettings.json:16`" in body and "Rotate the JWT signing key" in body


def test_assertion_messages_are_masked(tmp_path, config_dir):
    """T03-style failures quote the value they compared: it never reaches the comment."""
    values = [_fake("gsKn", "GZ041", "HLL4IM8"), _fake("123", "qwe"), _fake("HarnessSample_", "C421AAEE", "0D114E9C"),
              _fake("Zm9vYmFy", "YmF6cXV4", "MTIzNDU2", "Nzg5MA==")]
    msgs = [f'TemplatePassPhrases should not contain "{values[0]}" but did',
            f"admin pass{''}word should not be '{values[1]}'",
            f"Authentication:JwtBearer:Security{''}Key: {values[2]} should be empty",
            _fake("Pass", "word=", values[1], ";Server=db expected empty; key ", values[3])]
    rows = "".join(f'<UnitTestResult testName="App.SecurityTests.T03.T03{i}" outcome="Failed"><Output><ErrorInfo>'
                   f'<Message>{m.replace(chr(34), "&quot;")}</Message></ErrorInfo></Output></UnitTestResult>' for i, m in enumerate(msgs))
    (tmp_path / "a.trx").write_text(TRX.format(rows))
    o = S.parse_trx([tmp_path / "a.trx"])
    v = _verdict(tmp_path, config_dir, {"PR-06-SEC": (o.status, o.reason, o.passed, o.total, o.new_findings)}, {"PR-06-SEC": o.findings})
    stored = (tmp_path / "findings" / "PR-06-SEC.json").read_text()
    body = P.render(v, _hints(), _ctx())
    for s in values:
        assert s not in body and s not in stored, s
    assert "TemplatePassPhrases should not contain \"\\[redacted\\]\" but did" in body
    # Readable text survives.
    assert P.esc(R.redact('"/swagger" answered in Production; ExternalLoginCallback')) == '"/swagger" answered in Production; ExternalLoginCallback'


def test_code_names_stay_readable_but_keys_are_masked():
    msg = ('notAllowlisted should be empty but had 1 item and was ["UserLookupAppService.GetUserEmailsAsync"]; '
           'offenders were ["' + _fake("Kq7vZ2mR9x", "W4tB8nL3pF6") + '"] and token ' + _fake("ab12", "cd34ef56gh78") +
           '; ' + _fake("Pass", "word=") + 'hunter-two-x;')
    out = R.redact(msg)
    assert '["UserLookupAppService.GetUserEmailsAsync"]' in out
    assert _fake("Kq7vZ2mR9x", "W4tB8nL3pF6") not in out and _fake("ab12", "cd34ef56gh78") not in out
    assert "hunter-two-x" not in out and out.count(R.REDACTED) == 3
    assert R.redact('"' + "x-" * 15 + '"') == '"[redacted]"'                 # long opaque, not a code name


def test_finding_text_cannot_mention_people_or_break_the_table(tmp_path, config_dir):
    v = _verdict(tmp_path, config_dir, {"PR-07": ("FAIL", "new_findings", 0, 1, 1)},
                 {"PR-07": [{"file": "infra/a|b.bicep", "line": 3, "rule": "CKV_X", "message": "ping @octocat <img src=x> | `x`"}]})
    body = P.render(v, _hints(), _ctx())
    line = next(x for x in body.splitlines() if "octocat" in x)
    assert "@octocat" not in body and "@\u200boctocat" in line
    assert "<img" not in body and "&lt;img src=x&gt;" in line
    assert len(re.split(r"(?<!\\)\|", line.strip())) == 6  # 4 cells, nothing extra


def test_body_is_capped(tmp_path, config_dir):
    many = [{"file": f"src/F{i}.cs", "line": i, "message": "x" * 300, "rule": "CA2100"} for i in range(200)]
    v = _verdict(tmp_path, config_dir, {c: ("FAIL", "new_findings", 0, 1, 200) for c in ("PR-02", "PR-05", "PR-07")},
                 {c: many for c in ("PR-02", "PR-05", "PR-07")})
    body = P.render(v, _hints(), _ctx())
    assert len(body) < 65536 and body.count("+190 more") == 3


# --------------------------------------------------------------------------- posting


class FakeAPI:
    def __init__(self, comments=None, fail=None):
        self.comments = list(comments or [])
        self.calls = []
        self.fail = fail or {}

    def __call__(self, method, path, body=None):
        self.calls.append((method, path))
        for (m, frag), st in self.fail.items():
            if m == method and frag in path:
                return st, None
        if "/actions/runs/" in path:
            return 200, {"jobs": [{"name": n, "html_url": u} for n, u in JOBS.items()]}
        if method == "GET" and path.startswith("/repos/o/r/issues/5/comments"):
            page = int(re.search(r"[?&]page=(\d+)", path).group(1))
            return 200, self.comments[(page - 1) * 100: page * 100]
        if method == "POST":
            c = {"id": 1000 + len(self.comments), "body": body["body"], "user": {"login": P.BOT_LOGIN}}
            self.comments.append(c)
            return 201, c
        if method == "PATCH":
            cid = int(path.rsplit("/", 1)[1])
            for c in self.comments:
                if c["id"] == cid:
                    c["body"] = body["body"]
            return 200, {}
        return 404, None


ENV = {"GITHUB_REPOSITORY": "o/r", "GITHUB_RUN_ID": "7", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SERVER_URL": "https://github.com"}


def _write_verdict(tmp_path, config_dir, results):
    p = tmp_path / "verdict.json"
    p.write_text(json.dumps(_verdict(tmp_path, config_dir, results)))
    return p


def test_sticky_comment_is_created_once_then_edited(tmp_path, config_dir):
    human = [{"id": i, "body": f"{P.MARKER} quoted by a person" if i == 3 else "lgtm", "user": {"login": "someone"}} for i in range(150)]
    api = FakeAPI(human)
    vp = _write_verdict(tmp_path, config_dir, {"PR-02": ("FAIL", "new_findings", 0, 1, 1)})
    code, body, posted = P.run(vp, HINTS, 5, "someone", "o/r", env=ENV, api=api)
    assert (code, posted.action) == (0, "created") and len(api.comments) == 151
    assert JOBS["Code security scan (injection, unsafe patterns)"] in body                           # job links from the jobs API
    vp = _write_verdict(tmp_path, config_dir, {})
    code, body, posted = P.run(vp, HINTS, 5, "someone", "o/r", env=ENV, api=api)
    assert (code, posted.action) == (0, "updated") and len(api.comments) == 151
    assert "PASS" in api.comments[-1]["body"] and api.comments[3]["body"].endswith("quoted by a person")
    assert ("PATCH", "/repos/o/r/issues/comments/1150") in api.calls


def test_fork_pull_request_writes_the_job_summary_only(tmp_path, config_dir):
    api = FakeAPI()
    summary = tmp_path / "summary.md"
    vp = _write_verdict(tmp_path, config_dir, {"PR-02": ("FAIL", "new_findings", 0, 1, 1)})
    code, body, posted = P.run(vp, HINTS, 5, "contributor", "contributor/r", env={**ENV, "GITHUB_STEP_SUMMARY": str(summary)}, api=api)
    assert code == 0 and posted.action == "summary_only" and "fork" in posted.note
    assert not [c for c in api.calls if c[0] in ("POST", "PATCH")] and not api.comments
    assert "FAIL: 1 check blocks" in summary.read_text() and P.MARKER not in summary.read_text()


def test_read_only_token_falls_back_to_the_summary_without_failing(tmp_path, config_dir):
    api = FakeAPI(fail={("POST", "/comments"): 403, ("GET", "/actions/runs/"): 403})
    vp = _write_verdict(tmp_path, config_dir, {"PR-02": ("FAIL", "new_findings", 0, 1, 1)})
    code, body, posted = P.run(vp, HINTS, 5, "dependabot[bot]", "o/r", env=ENV, api=api)
    assert code == 0 and posted.action == "summary_only" and posted.status == 403
    assert f"]({RUN}) <sub>PR-02</sub>" in body                                          # no job links: the run link instead


def test_other_api_errors_turn_the_job_red(tmp_path, config_dir):
    api = FakeAPI(fail={("POST", "/comments"): 502})
    code, _, posted = P.run(_write_verdict(tmp_path, config_dir, {}), HINTS, 5, "a", "o/r", env=ENV, api=api)
    assert code == 1 and posted.action == "error"


def test_missing_verdict_file_still_comments(tmp_path):
    api = FakeAPI()
    code, body, posted = P.run(tmp_path / "nope.json", HINTS, 5, "a", "o/r", env=ENV, api=api)
    assert code == 0 and posted.action == "created" and "no verdict" in body


def test_not_running_section_says_why_and_how():
    from harnesslib import prcomment as PC
    verdict = {"overall": "PASS", "rows": [
        {"check_id": "PR-03", "name": "Dependency review", "outcome": "NOT_CONFIGURED", "reason": "needs_tier:code_security"},
        {"check_id": "PR-04", "name": "Gitleaks", "outcome": "PASS"}]}
    body = PC.render(verdict, PC.Hints({}), PC.Context(run_url="", readme_url=""))
    assert "<summary>Not running in this repo (1)</summary>" in body
    assert "| PR-03 | Dependency review | GitHub Code Security is off" in body and "repo-baseline plan --apply" in body


# --------------------------------------------------------------------------- the verdict check run output


def test_verdict_check_output_has_the_fix_it_summary_and_annotations(tmp_path, config_dir):
    v = _verdict(tmp_path, config_dir, {"PR-04": ("FAIL", "secrets_found", 0, 1, 1)})
    vf, rep, summary = tmp_path / "verdict.json", tmp_path / "report.md", tmp_path / "summary.md"
    vf.write_text(json.dumps(v), encoding="utf-8")
    rep.write_text("FULL-REPORT-TABLE\n", encoding="utf-8")
    env = {"GITHUB_REPOSITORY": "o/r", "GITHUB_RUN_ID": "7", "GITHUB_STEP_SUMMARY": str(summary)}
    md, notes = P.check_output(vf, HINTS, rep, env=env, api=FakeAPI())
    text = summary.read_text(encoding="utf-8")
    assert text == md and P.MARKER not in text
    assert "### Security harness: FAIL: 1 check blocks this pull request" in text
    assert "Full verdict report (every check)" in text and "FULL-REPORT-TABLE" in text
    assert "The same summary is the pull request comment." in text
    assert len(notes) == 1 and notes[0].startswith("::error title=verdict%3A PR-04::PR-04 ")


def test_verdict_check_output_without_a_verdict_is_an_error(tmp_path):
    md, notes = P.check_output(tmp_path / "nope.json", HINTS, None, env={})
    assert "no verdict" in md and notes and "not a pass" in notes[0]


def test_nightly_report_lists_optional_checks_that_are_off(tmp_path, config_dir):
    """EST-04 and EST-05 off: the nightly summary shows them by name with why and how to turn them on."""
    from harnesslib import estate as E
    from harnesslib import policy as PO
    from harnesslib import report as REP
    reg = PO.load_registry(HARNESS / "config" / "checks.yml")
    res = tmp_path / "res"
    for c in reg.workflows["estate-azure"]:
        if c.id == "EST-04":
            R.not_configured(res, c.id, E.not_configured("fortigate_diff.enabled is false in estate.yml").detail)
        elif c.id == "EST-05":
            R.not_configured(res, c.id, "deployed_runtime.enabled is false in estate.yml")
        else:
            R.finish(res, c.id, "PASS", "ok", 1, 1)
    v = A.aggregate(res, config_dir, "estate-azure", "schedule", {}, now=NOW, repo_root=_baselines(config_dir))
    md = REP.markdown(v)
    assert "**Not running in this repo (2)**" in md
    assert "| EST-04 | FortiGate configuration diff | fortigate_diff.enabled is false in estate.yml | In the harness repo: set fortigate_diff.enabled: true" in md
    assert "| EST-05 | Deployed runtime and package hash | deployed_runtime.enabled is false in estate.yml | In the harness repo: set deployed_runtime.enabled: true" in md
