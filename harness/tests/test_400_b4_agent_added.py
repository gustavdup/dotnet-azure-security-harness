"""4.0.0 beta.4 (D14, owner decision 23 Dec 2026): what a self-improvement agent adds starts as block-new.
New findings block at once; findings in code that was already there warn until backlog_blocks_from
(added + 56 days), then count like any other check's. Registry: harness/config/agent-added.yml."""
from __future__ import annotations

import json
from datetime import date, datetime, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import agentadded as AA
from harnesslib import aggregate as A
from harnesslib import estate, scanners
from harnesslib import policy as P
from harnesslib import result as R
from harnesslib.selfimprove import health

HARNESS = Path(__file__).resolve().parents[1]
ADDED, DATE = date(2026, 12, 23), date(2027, 2, 17)


def reg(**sections) -> AA.AgentAdded:
    doc = {"version": 1}
    doc.update(sections)
    return AA.parse(doc)


def chk(cid="PR-99", added=ADDED, until=DATE, **kw):
    return {"check": cid, "added": added.isoformat(), "backlog_blocks_from": until.isoformat(), **kw}


# ---------------------------------------------------------------- the registry


def test_window_dates_are_56_days():
    assert AA.window_dates(ADDED) == (ADDED, DATE)
    assert AA.BACKLOG_DAYS == 56


@pytest.mark.parametrize("doc,msg", [
    ({"checks": [chk(), chk()]}, "listed twice"),
    ({"checks": [chk(colour="red")]}, "unknown key"),
    ({"other": []}, "unknown key"),
    ({"checks": [{"check": "PR-99", "added": "soon", "backlog_blocks_from": "2027-02-17"}]}, "not a YYYY-MM-DD"),
    ({"checks": [{"check": "PR-99", "added": "2026-12-23"}]}, "backlog_blocks_from is required"),
    ({"scans": [{"workflow": "w.yml", "languages": "python", "added": "2026-12-23", "backlog_blocks_from": "2027-02-17"}]},
     "languages must be a list"),
    ({"checks": [chk(until=date(2027, 6, 1))]}, "needs an owner"),
])
def test_registry_loads_and_refuses_bad_shapes(doc, msg):
    with pytest.raises(P.PolicyError, match=msg):
        AA.parse(dict({"version": 1}, **doc))


def test_registry_refuses_an_unknown_check(tmp_path):
    (tmp_path / "checks.yml").write_text("version: 1\nworkflows:\n  pr-gate:\n    checks:\n      - { id: PR-01 }\n")
    (tmp_path / AA.FILE_NAME).write_text(yaml.safe_dump({"version": 1, "checks": [chk("PR-77")]}))
    with pytest.raises(P.PolicyError, match="no check has the id PR-77"):
        AA.load(tmp_path / AA.FILE_NAME, tmp_path / "checks.yml")
    assert AA.load(tmp_path / "missing.yml").entries == []


def test_a_person_may_set_any_date_with_an_owner():
    r = reg(checks=[chk(until=date(2028, 1, 1), owner="[Security owner]")], scans=[])
    assert r.check_date("PR-99") == date(2028, 1, 1) and r.entries[0].stretched
    assert reg(checks=[chk(until=date(2026, 12, 24))]).check_date("PR-99") == date(2026, 12, 24)   # earlier: no owner needed


def test_split_new_is_changed_files_only_and_all_backlog_off_a_pull_request():
    f = [{"file": "a.cs"}, {"file": "b.cs"}, {"file": None}]
    assert AA.split(f, {"a.cs"}) == ([f[0]], [f[1], f[2]])
    assert AA.split(f, None) == ([], f)


# ---------------------------------------------------------------- a new check id: block-new until its date


def _rollout(tmp_path, text="version: 1\ndefault: block\ngates: {}\n", agent=None):
    p = tmp_path / "rollout.yml"
    p.write_text(text)
    return P.load_rollout(p, datetime(2027, 1, 5, tzinfo=timezone.utc), agent_added=agent or reg(checks=[chk()]))


def test_unlisted_agent_check_is_block_new_until_its_date(tmp_path):
    g = _rollout(tmp_path).gate("PR-99")
    assert (g.kind, g.backlog_blocks_from) == ("block-new", DATE) and "self-improvement" in g.note
    assert _rollout(tmp_path).gate("PR-98").kind == "block"          # not in the registry: block, as before


def test_rollout_line_wins_over_the_registry(tmp_path):
    g = _rollout(tmp_path, "version: 1\ndefault: block\ngates:\n  PR-99: { mode: block }\n").gate("PR-99")
    assert g.kind == "block"


def test_a_locked_check_never_gets_a_window_from_the_registry(tmp_path):
    assert _rollout(tmp_path, agent=reg(checks=[chk("PR-04")])).gate("PR-04").kind == "block"


def test_agent_check_new_finding_blocks_backlog_warns_then_blocks(tmp_path):
    g = _rollout(tmp_path).gate("PR-99")
    assert g.decide("FAIL", 1, 0, date(2027, 1, 5)) == "block"
    assert g.decide("FAIL", 0, 3, date(2027, 2, 16)) == "warn"
    assert g.decide("FAIL", 0, 3, DATE) == "block"


def test_window_ends_on_the_date_without_a_commit():
    r = reg(rules=[{"check": "PR-05", "rule": "harness-abp-x", "added": "2026-12-23", "backlog_blocks_from": "2027-02-17"}])
    assert r.rule_until("PR-05", "harness-abp-x", date(2027, 2, 16)) == DATE
    assert r.rule_until("PR-05", "harness-abp-x", DATE) is None
    assert r.rule_windows(scanners.SEMGREP_CHECKS, DATE) == {}


def _with_pr99(config_dir, until=DATE):
    checks = config_dir / "checks.yml"
    text = checks.read_text()
    anchor = "      - { id: PR-11,"
    assert anchor in text
    checks.write_text(text.replace(anchor, '      - { id: PR-99, name: "Agent check", owner: "[Dev lead]", card: test-failure, '
                                           'job: build-test }\n' + anchor, 1))
    (config_dir / AA.FILE_NAME).write_text(yaml.safe_dump({"version": 1, "checks": [chk(until=until)], "rules": [], "scans": []}))


PR_IDS = ["PR-01", "PR-01-CA", "PR-01-MED", "PR-02", "PR-02-HX", "PR-04", "PR-04-KEYS", "PR-05", "PR-06", "PR-06-SEC", "PR-07",
          "PR-07-BASICAUTH", "PR-07-DOCKER", "PR-09", "WF-01", "WF-02", "HX-SUPPRESS", "HX-SELFTEST", "HX-ACTIONLINT",
          "PR-01-JS", "PR-10", "PR-11", "HX-BOTPR"]


def _verdict(tmp_path, config_dir, now):
    for cid in PR_IDS:
        if not (tmp_path / "res" / f"{cid}.result").exists():
            R.finish(tmp_path / "res", cid, "PASS", "ok", 1, 1)
    root = config_dir.parent.parent
    for b in ((yaml.safe_load((config_dir / "rollout.yml").read_text()) or {}).get("baselines") or {}).values():
        (root / b["file"]).parent.mkdir(parents=True, exist_ok=True)
        (root / b["file"]).write_text("{}")
    return A.aggregate(tmp_path / "res", config_dir, "pr-gate", "pull_request", {}, now=now, repo_root=root)


def test_agent_check_in_the_verdict(tmp_path, config_dir):
    _with_pr99(config_dir)
    R.finish(tmp_path / "res", "PR-99", "FAIL", "backlog_only", 0, 1, backlog_findings=2)
    v = _verdict(tmp_path, config_dir, datetime(2027, 2, 10, 10, tzinfo=timezone.utc))
    row = next(r for r in v.rows if r.check_id == "PR-99")
    assert row.outcome == "WARN" and "2027-02-17" in row.mode
    assert any(u["check_id"] == "PR-99" and u["date"] == "2027-02-17" and u["findings"] == 2 for u in v.upcoming_blocks)
    v = _verdict(tmp_path, config_dir, datetime(2027, 2, 17, 10, tzinfo=timezone.utc))
    assert next(r for r in v.rows if r.check_id == "PR-99").outcome == "BLOCK"


def test_agent_check_fail_without_counts_blocks(tmp_path, config_dir):
    _with_pr99(config_dir)
    R.finish(tmp_path / "res", "PR-99", "FAIL", "tool_broke", 0, 1)
    v = _verdict(tmp_path, config_dir, datetime(2027, 1, 10, 10, tzinfo=timezone.utc))
    assert next(r for r in v.rows if r.check_id == "PR-99").outcome == "BLOCK"


def test_bad_registry_is_a_configuration_error(tmp_path, config_dir):
    (config_dir / AA.FILE_NAME).write_text("version: 1\nchecks: [{check: PR-99}]\n")
    v = _verdict(tmp_path, config_dir, datetime(2027, 1, 10, 10, tzinfo=timezone.utc))
    assert v.overall == "CONFIG_ERROR" and "added is required" in " ".join(v.errors)


# ---------------------------------------------------------------- a new rule inside an existing check


A_REASON = scanners.WINDOW_REASON


def test_window_only_fail_warns_even_for_a_locked_check():
    r = R.Result("PR-02-HX", "FAIL", A_REASON, 0, 1, extra={"WINDOW_FINDINGS": "2"})
    assert A._classify(r, None, P.Gate("PR-02-HX", "block"), date(2027, 1, 5), {}) == ("WARN", A_REASON)


def test_window_plus_new_finding_blocks():
    r = R.Result("PR-05", "FAIL", "new_findings", 0, 1, new_findings=1, extra={"WINDOW_FINDINGS": "2"})
    assert A._classify(r, None, P.Gate("PR-05", "block-new"), date(2027, 1, 5), {})[0] == "BLOCK"
    r = R.Result("PR-05", "FAIL", "broken", 0, 1)
    assert A._classify(r, None, P.Gate("PR-05", "block"), date(2027, 1, 5), {})[0] == "BLOCK"


def test_window_findings_written_and_read_back(tmp_path):
    o = scanners.Outcome("FAIL", A_REASON, 0, 1, window_findings=3)
    r = R.finish(tmp_path, "PR-07", **o.finish_kwargs())
    assert A.window_count(r) == 3 and "WINDOW_FINDINGS=3" in (tmp_path / "PR-07.result").read_text()
    assert "window_findings" not in scanners.Outcome("PASS", "ok", 1, 1).finish_kwargs()


def _semgrep_report(tmp_path, rule="harness-abp-new"):
    p = tmp_path / "semgrep.json"
    p.write_text(json.dumps({"results": [{"check_id": f"rules.{rule}", "path": "src/A.cs", "start": {"line": 3},
                                          "extra": {"lines": "x()", "message": "m"}}],
                             "errors": [], "paths": {"scanned": ["src/A.cs"]}}))
    return p


def test_semgrep_window_rule_full_scan_warns_diff_aware_blocks(tmp_path):
    rep = _semgrep_report(tmp_path)
    win = {("PR-05", "harness-abp-new"): DATE}
    o = scanners.parse_semgrep(rep, False, set(), set(), today=date(2027, 1, 5), windows=win)["PR-05"]
    assert (o.status, o.reason, o.new_findings, o.window_findings) == ("FAIL", A_REASON, 0, 1)
    assert o.findings[0]["via"] == AA.VIA and o.findings[0]["blocks_from"] == "2027-02-17"
    assert o.findings[0]["message"].startswith("(new rule, blocks from 2027-02-17)")
    o = scanners.parse_semgrep(rep, True, set(), set(), today=date(2027, 1, 5), windows=win)["PR-05"]
    assert (o.new_findings, o.window_findings) == (1, 0)
    o = scanners.parse_semgrep(rep, False, set(), set(), today=date(2027, 1, 5), windows={})["PR-05"]
    assert (o.new_findings, o.window_findings) == (1, 0)


def _checkov_report(tmp_path):
    p = tmp_path / "checkov.json"
    p.write_text(json.dumps({"summary": {"passed": 1, "parsing_errors": 0},
                             "results": {"failed_checks": [{"check_id": "HX_NEW", "file_path": "/main.bicep", "resource": "r",
                                                            "file_line_range": [1, 2], "check_name": "n"}]}}))
    return p


def test_checkov_window_rule_unchanged_file_warns_changed_file_blocks(tmp_path):
    rep = _checkov_report(tmp_path)
    o = scanners.parse_checkov(rep, scan_dir="infra", windows={"HX_NEW": DATE}, changed={"src/x.cs"})
    assert (o.status, o.reason, o.new_findings, o.window_findings) == ("FAIL", A_REASON, 0, 1)
    o = scanners.parse_checkov(rep, scan_dir="infra", windows={"HX_NEW": DATE}, changed={"infra/main.bicep"})
    assert (o.reason, o.new_findings, o.window_findings) == ("new_findings", 1, 0)
    o = scanners.parse_checkov(rep, scan_dir="infra", windows={"HX_NEW": DATE}, changed=None)   # a push: all backlog
    assert o.window_findings == 1
    o = scanners.parse_checkov(rep, scan_dir="infra")
    assert o.new_findings == 1


def test_scope_backlog_keeps_window_findings():
    o = scanners.Outcome("FAIL", A_REASON, 0, 1, window_findings=2)
    o2 = scanners.with_scope_backlog(o, ["x.bicep"], "stray", "outside")
    assert (o2.new_findings, o2.backlog_findings, o2.window_findings) == (0, 1, 2)


def test_blocks_soon_lists_agent_check_and_agent_rule():
    pending = [{"blocks_from": "2027-02-17", "via": AA.VIA, "check_id": "PR-05", "rule": "harness-abp-new"}] * 2
    out = A.window_announcements(pending, date(2027, 1, 5))
    assert out == [{"kind": "agent-rule", "check_id": "PR-05", "name": "agent-added rule harness-abp-new",
                    "rule": "harness-abp-new", "date": "2027-02-17", "days_left": 43, "findings": 2,
                    "what": "existing findings", "owner": "[Dev lead]"}]
    assert "the new rule harness-abp-new of PR-05" in A.upcoming_text(out[0])
    assert A.window_announcements(pending, DATE) == []
    # a window finding is never announced as a PR-02-HX locked rule
    assert A.locked_announcements([], date(2027, 1, 5)) == []


# ---------------------------------------------------------------- an agent-added code scanning job (EST-07)


def _alert(n, key=".github/workflows/code-scan-extra.yml:scan", cat=".github/workflows/code-scan-extra.yml:scan/language:python"):
    return {"number": n, "created_at": "2026-12-23T08:04:33Z", "rule": {"id": "py/x", "security_severity_level": "high"},
            "most_recent_instance": {"analysis_key": key, "category": cat}}


def _est07(alerts, now, windows):
    def gh_get(path):
        if "code-scanning/alerts?state=open" in path:
            return 200, alerts
        return 200, []
    return estate.github_alerts(gh_get, "o/r", {"code_security": True}, now, {}, set(), gh_pages=None,
                                scan_windows=windows, today=now.date())


def test_est07_holds_agent_scan_alerts_until_the_date_then_fails():
    w = AA.load_central()
    o = _est07([_alert(1), _alert(2)], datetime(2027, 2, 10, tzinfo=timezone.utc), w)
    assert o.status == "PASS", o
    assert "held until 2027-02-17" in o.detail and "in 7 days (2027-02-17) its 2 open" in o.detail
    o = _est07([_alert(1), _alert(2)], datetime(2027, 2, 17, 1, tzinfo=timezone.utc), w)
    assert o.status == "FAIL" and "code scanning #1 high" in o.detail


def test_est07_other_alerts_keep_their_deadlines():
    w = AA.load_central()
    o = _est07([_alert(5, ".github/workflows/codeql.yml:analyze", ".github/workflows/codeql.yml:analyze/language:csharp")],
               datetime(2027, 2, 10, tzinfo=timezone.utc), w)
    assert o.status == "FAIL" and "#5" in o.detail
    o = _est07([_alert(6, cat=".github/workflows/code-scan-extra.yml:scan/language:go")], datetime(2027, 2, 10, tzinfo=timezone.utc), w)
    assert o.status == "FAIL"   # a language the entry does not list


def test_shipped_registry_code_scan_extra_blocks_from_2027_02_17():
    w = AA.load_central(HARNESS / "config")
    e, actions = w.entries        # beta.6: a person added CodeQL actions with its own entry (test_400_b6_coverage)
    wf = (HARNESS.parent / ".github/workflows/code-scan-extra.yml").read_text()
    langs = {lang for _w, lang in AA.scans_of(wf, ".github/workflows/code-scan-extra.yml")}
    assert (e.kind, e.workflow, e.languages, e.added, e.backlog_blocks_from, e.issue) == (
        "scans", ".github/workflows/code-scan-extra.yml", ("python",), ADDED, DATE, 270)
    assert set(e.languages) | set(actions.languages) == langs and actions.workflow == e.workflow
    assert w.of("checks") == [] and w.of("rules") == []
    assert "agent-added.yml" in wf


def test_an_agents_first_entry_in_the_shipped_registry_is_a_pure_addition(tmp_path):
    """new-gate may only add lines to an existing harness file: the shipped file keeps empty sections as
    bare keys, so appending the first rule entry passes HX-BOTPR."""
    import sys
    sys.path.insert(0, str(HARNESS / "validate" / "plants"))
    import g1_botpr as G
    from harnesslib import botpr as B
    shipped = (HARNESS / "config" / AA.FILE_NAME).read_text()
    today = datetime.now(timezone.utc).date()
    a, d = AA.window_dates(today)
    head_reg = shipped.replace("rules:\n", f"rules:\n  - {{ check: PR-05, rule: harness-abp-new, added: {a}, backlog_blocks_from: {d} }}\n", 1)
    assert AA.parse(yaml.safe_load(head_reg)).rule_until("PR-05", "harness-abp-new", today) == d
    base = {G.HX_RULE_FILE: G.HX_RULE_TEXT, G.REGISTRY: shipped}
    head = {G.HX_RULE_FILE: G.HX_RULE_TEXT + G.HX_RULE_NEW, G.REGISTRY: head_reg}
    b, h = tmp_path / "b", tmp_path / "h"
    for root, files in ((b, base), (h, head)):
        for rel, text in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text)
    f = B.PrFacts(repo="acme/harness", pr_number=2, author_login="acme-harness[bot]", author_type="Bot",
                  head_ref="harness-si/1-x", changed_files=sorted(base), task_issue=1, category="new-gate", go_ahead=True)
    assert B.judge(f, b, h, True).ok


# ---------------------------------------------------------------- the nightly (owner additions e and f)


def test_nightly_warns_14_days_before_a_date():
    r = reg(checks=[chk()])
    assert AA.nightly_notes(r, date(2027, 2, 2)) == []                        # 15 days ahead
    (line,) = AA.nightly_notes(r, date(2027, 2, 3))
    assert "check PR-99" in line and "in 14 days (2027-02-17)" in line
    (line,) = AA.nightly_notes(r, date(2027, 2, 3), counts={("checks", "PR-99"): 4})
    assert "its 4 existing findings start to block" in line
    assert AA.nightly_notes(r, DATE) == []                                    # from the date it simply blocks


def test_nightly_lists_every_stretched_date_with_its_owner():
    r = reg(checks=[chk(until=date(2027, 6, 1), owner="[Security owner]")])
    (line,) = AA.nightly_notes(r, date(2027, 1, 5))
    assert "stretched to 2027-06-01" in line and "[Security owner]" in line and "2027-02-17" in line
    (line,) = AA.nightly_notes(r, date(2027, 7, 1))
    assert "(date passed)" in line


def test_hx_selfimprove_carries_the_notes(monkeypatch):
    monkeypatch.setattr(AA, "load_central", lambda *a, **k: reg(checks=[chk()]))
    assert any("PR-99" in n for n in health.agent_added_notes(date(2027, 2, 10)))

    def broken(*a, **k):
        raise P.PolicyError("bad")
    monkeypatch.setattr(AA, "load_central", broken)
    assert health.agent_added_notes(date(2027, 2, 10)) == ["agent-added.yml could not be read: bad"]


# ---------------------------------------------------------------- the command line (parse-checkov, parse-semgrep, EST-07)

from test_331_A2_scope import _checkov_report as _a2_checkov_report  # noqa: E402
from test_331_A2_scope import _result, repo  # noqa: E402,F401 - repo is a fixture
from harnesslib import __main__ as M  # noqa: E402
from test_fix330_H_analysers import clean_manifest  # noqa: E402


def _window(monkeypatch, **sections):
    r = reg(**sections)
    monkeypatch.setattr(AA, "load_central", lambda *a, **k: r)


def _sidecar(tmp_path, cid):
    return json.loads(next((tmp_path / "findings").rglob(f"{cid}.json")).read_text())


def test_cli_parse_checkov_window_on_an_untouched_file(repo, tmp_path, monkeypatch):
    import argparse
    _window(monkeypatch, rules=[{"check": "PR-07", "rule": "CKV_AZURE_190", "added": "2026-12-23", "backlog_blocks_from": "2099-01-01", "owner": "[Dev lead]"}])
    repo.change({"src/other.cs": "x\n"})
    M.cmd_parse_checkov(argparse.Namespace(report=str(_a2_checkov_report(tmp_path)), baseline=None, dir="infra", base_ref=""))
    r = _result(tmp_path, "PR-07")
    assert (r.status, r.reason, r.new_findings, r.extra.get("WINDOW_FINDINGS")) == ("FAIL", A_REASON, 0, "1")
    (f,) = _sidecar(tmp_path, "PR-07")
    assert f["via"] == AA.VIA and f["blocks_from"] == "2099-01-01"
    repo.change({"infra/storage.bicep": "resource sa 'x@1' = {}\n"})      # the pull request changes the file: new
    M.cmd_parse_checkov(argparse.Namespace(report=str(_a2_checkov_report(tmp_path)), baseline=None, dir="infra", base_ref=""))
    r = _result(tmp_path, "PR-07")
    assert (r.reason, r.new_findings, r.extra.get("WINDOW_FINDINGS")) == ("new_findings", 1, None)


def test_cli_parse_semgrep_window_on_a_full_scan(repo, tmp_path, monkeypatch):
    import argparse
    _window(monkeypatch, rules=[{"check": "PR-05", "rule": "harness-abp-new", "added": "2026-12-23", "backlog_blocks_from": "2099-01-01", "owner": "[Dev lead]"}])
    M.cmd_parse_semgrep(argparse.Namespace(report=str(_semgrep_report(tmp_path)), diff_aware=False, baseline=None,
                                           prep=str(clean_manifest(tmp_path))))
    r = _result(tmp_path, "PR-05")
    assert (r.status, r.reason, r.extra.get("WINDOW_FINDINGS")) == ("FAIL", A_REASON, "1")
    assert _sidecar(tmp_path, "PR-05")[0]["via"] == AA.VIA


@pytest.mark.parametrize("central", [True, False])
def test_cli_est07_passes_the_registry_in_the_harness_repo_only(repo, tmp_path, monkeypatch, central):
    import argparse
    from harnesslib import paths, tokens
    seen = {}

    def fake(*a, **k):
        seen.update(k)
        return scanners.Outcome("PASS", "ok", 1, 1)
    monkeypatch.setattr(estate, "github_alerts", fake)
    monkeypatch.setattr(estate, "fetch_kev", lambda url: None)
    monkeypatch.setattr(tokens, "pick", lambda env, cid: ("token", "x"))
    monkeypatch.setattr(paths, "is_central", lambda: central)
    _window(monkeypatch, scans=[{"workflow": ".github/workflows/x.yml", "languages": ["lang-a"], "added": "2026-12-23",
                                 "backlog_blocks_from": "2099-01-01", "owner": "[Dev lead]"}])
    M.cmd_estate(argparse.Namespace(check="EST-07", scope="", aw_state=None, manifest="", alerts_out=None, pages_out=None,
                                    versions_out=None))
    # SI-off PR-4: the core holds (scan-holds.yml) go to every repo; the agent-added registry to the harness repo only.
    w = seen["scan_windows"]
    assert (w.agent is not None) is central and seen["today"]
    assert [h.category for h in w.core.holds] == ["harness-codeql/javascript-typescript"]


def test_controller_does_not_send_the_ai_to_fix_window_findings(monkeypatch, tmp_path):
    from harnesslib.selfimprove import controller
    (tmp_path / "rollout.yml").write_text("version: 1\ndefault: block\ngates: {}\n")
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", str(tmp_path))
    res = {"PR-02-HX": R.Result("PR-02-HX", "FAIL", A_REASON, 0, 1, extra={"WINDOW_FINDINGS": "1"}),
           "PR-05": R.Result("PR-05", "FAIL", "new_findings", 0, 1, new_findings=1, extra={"WINDOW_FINDINGS": "1"})}
    assert controller.warned(res) == {"PR-02-HX"}
