"""4.0.0 N4 policy items: PR-04 findings by fingerprint (TODO row 57), a per-finding exception for
PR-02 community Semgrep rules (row 59) and the per-check on and off switch in rollout.yml (row 8)."""
import json
from datetime import date, datetime, timedelta, timezone

import pytest
import yaml

from harnesslib import aggregate as A
from harnesslib import policy as P
from harnesslib import prcomment as PC
from harnesslib import report
from harnesslib import result as R
from harnesslib import scanners as S

from conftest import HARNESS
from test_aggregate import PR_IDS, _all_pass, _baselines
from test_fix330_H_analysers import _entry, _repo, _run
from test_fix330_H_analysers import clean_manifest  # noqa: E402

NOW = datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc)
TODAY = date(2026, 12, 15)
SQLI = "csharp.lang.security.sqli.csharp-sqli.csharp-sqli"        # a locked community rule (pending until 2027-02-01)
COMMUNITY = "csharp.dotnet.security.audit.mass-assignment.mass-assignment"   # a community rule that is not locked
FAKE = "ghp_" + "Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"   # a token shape, not a real token


# --------------------------------------------------------------------------- row 57: PR-04 by fingerprint


def _leak(line, match='"ApiKey": "REDACTED"', rule="generic-api-key", file="/repo/src/appsettings.json", secret="REDACTED", commit=""):
    return {"RuleID": rule, "File": file, "StartLine": line, "Match": match, "Secret": secret, "Commit": commit}


def _gitleaks(tmp_path, **modes):
    paths = {}
    for mode, findings in modes.items():
        p = tmp_path / f"{mode}.json"
        p.write_text(json.dumps(findings))
        paths[mode] = p
    return S.parse_gitleaks(paths)


def _fps(o):
    return sorted(f["fingerprint"] for f in o.findings)


def test_a_known_secret_that_moves_stays_the_same_finding(tmp_path):
    before = _gitleaks(tmp_path, dir=[_leak(3)])
    after = _gitleaks(tmp_path, dir=[_leak(8)])          # five lines added above it
    assert before.status == after.status == "FAIL" and before.new_findings == after.new_findings == 1
    assert _fps(before) == _fps(after)
    # The pull request comment's change count stays quiet too (it never keyed on the line).
    keys_b, ran_b = PC.fingerprints({"rows": [_row(before)]})
    keys_a, ran_a = PC.fingerprints({"rows": [_row(after)]})
    assert PC.changes({"keys": keys_b, "ran": ran_b}, keys_a, ran_a) == (0, 0, 0)


def _row(o):
    return {"check_id": "PR-04", "outcome": "BLOCK", "status": o.status, "reason": o.reason, "findings": o.findings}


def test_the_same_secret_seen_by_git_and_dir_at_other_lines_counts_once(tmp_path):
    o = _gitleaks(tmp_path, git=[_leak(3, commit="a" * 40)], dir=[_leak(9)])
    assert o.status == "FAIL" and o.new_findings == 1 and len(o.findings) == 1


def test_a_new_secret_is_a_new_finding_and_blocks(tmp_path):
    one = _gitleaks(tmp_path, dir=[_leak(3)])
    two = _gitleaks(tmp_path, dir=[_leak(3), _leak(9, match='"ClientSecret": "REDACTED"')])
    assert two.status == "FAIL" and two.new_findings == 2 and set(_fps(one)) < set(_fps(two))
    # An identical match a second time in the same file is a second finding, never folded into the first.
    copy = _gitleaks(tmp_path, dir=[_leak(3), _leak(30)])
    assert copy.new_findings == 2 and len(set(_fps(copy))) == 2


def test_a_secret_only_in_an_earlier_commit_still_fails(tmp_path):
    o = _gitleaks(tmp_path, git=[_leak(3, commit="b" * 40)], dir=[])
    assert o.status == "FAIL" and o.reason == "secrets_found" and o.new_findings == 1


def test_the_fingerprint_never_carries_the_secret(tmp_path):
    raw = _leak(3, match=f'"ApiKey": "{FAKE}"', secret=FAKE)          # an unredacted local run
    red = _leak(3)                                                   # the gate's redacted report
    a, b = _gitleaks(tmp_path, dir=[raw]), _gitleaks(tmp_path, dir=[red])
    assert _fps(a) == _fps(b)
    assert FAKE not in json.dumps(a.findings) and FAKE not in a.detail
    assert _fps(a)[0] != S.fingerprint("generic-api-key", "src/appsettings.json", f'"ApiKey": "{FAKE}"')


def test_pr04_stays_never_excepted(tmp_path):
    f = tmp_path / "s.yml"
    f.write_text(yaml.safe_dump({"suppressions": [_entry("PR-04", "0123456789abcdef01234567")]}))
    sup = P.load_suppressions(f, date.today())
    assert not sup.active and "never excepted" in sup.errors[0]
    assert "PR-04" not in P.APPLIED and "PR-04" in P.LOCKED


def test_a_moved_known_secret_still_blocks_the_verdict(tmp_path, config_dir):
    res = tmp_path / "res"
    _all_pass(res, [c for c in PR_IDS if c != "PR-04"])
    o = _gitleaks(tmp_path, dir=[_leak(8)])
    R.finish(res, "PR-04", o.status, o.reason, o.passed, o.total, new_findings=o.new_findings)
    v = A.aggregate(res, config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=_baselines(config_dir))
    assert next(r for r in v.rows if r.check_id == "PR-04").outcome == "BLOCK" and v.overall == "FAIL"


# --------------------------------------------------------------------------- row 59: PR-02 per-finding exception


def _semgrep(tmp_path, hits):
    f = tmp_path / "semgrep.json"
    f.write_text(json.dumps({"results": hits, "errors": [], "paths": {"scanned": ["src/A.cs"]}}))
    return f


def _hit(check_id, line=2):
    return {"check_id": check_id, "path": "src/A.cs", "start": {"line": line}, "end": {"line": line},
            "extra": {"lines": "requires login", "message": "m"}}


@pytest.fixture
def src(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.cs").write_text("class A {\n  Bind(model);\n  db.ExecuteSqlRaw(\"y\" + m);\n}\n")
    return S.read_repo_file(tmp_path)


def _locked():
    return S.load_locked_rules(HARNESS / "config" / "locked-rules.yml")


def _sups(tmp_path, entries, today=None):
    f = tmp_path / "sup.yml"
    f.write_text(yaml.safe_dump({"version": 1, "suppressions": entries}))
    return P.load_suppressions(f, today or date.today())


def test_the_community_rule_used_here_is_not_locked():
    assert _locked().state("mass-assignment", TODAY) == ("", None)
    assert _locked().state("csharp-sqli", TODAY)[0] == "pending"


def test_a_pr02_exception_removes_one_false_positive(tmp_path, src):
    rep = _semgrep(tmp_path, [_hit(COMMUNITY, 2)])
    before = S.parse_semgrep(rep, False, set(), set(), locked=_locked(), today=TODAY, read_source=src)["PR-02"]
    fp = before.findings[0]["suppress_fingerprint"]
    assert before.status == "FAIL" and fp == S.finding_fingerprint(_hit(COMMUNITY, 2), src)
    sup = _sups(tmp_path, [_entry("PR-02", fp, id="FP-1")])
    assert not sup.errors and P.fingerprint_suppressions(sup.active) == {P.PR02_KEY + fp: "FP-1"}
    out = S.parse_semgrep(rep, False, set(), set(), locked=_locked(), today=TODAY, read_source=src,
                          suppressed=P.fingerprint_suppressions(sup.active))["PR-02"]
    assert out.status == "PASS" and "FP-1" in out.detail
    # Editing the code on its line ends the exception: the finding is back.
    (tmp_path / "src" / "A.cs").write_text("class A {\n  Bind(model, all);\n  db.ExecuteSqlRaw(\"y\" + m);\n}\n")
    again = S.parse_semgrep(rep, False, set(), set(), locked=_locked(), today=TODAY, read_source=S.read_repo_file(tmp_path),
                            suppressed=P.fingerprint_suppressions(sup.active))["PR-02"]
    assert again.status == "FAIL" and again.new_findings == 1


def test_a_pr02_exception_never_covers_a_locked_rule(tmp_path, src):
    rep = _semgrep(tmp_path, [_hit(SQLI, 3)])
    fp = S.finding_fingerprint(_hit(SQLI, 3), src)
    sup = P.fingerprint_suppressions(_sups(tmp_path, [_entry("PR-02", fp)]).active)
    pending = S.parse_semgrep(rep, False, set(), set(), locked=_locked(), today=TODAY, read_source=src, suppressed=sup)
    assert pending["PR-02"].status == "FAIL" and pending["PR-02"].new_findings == 1
    enforced = S.parse_semgrep(rep, False, set(), set(), locked=_locked(), today=date(2027, 2, 1), read_source=src, suppressed=sup)
    assert enforced["PR-02-HX"].status == "FAIL"


def test_a_pr02hx_entry_does_not_cover_a_community_finding(tmp_path, src):
    rep = _semgrep(tmp_path, [_hit(COMMUNITY, 2)])
    fp = S.finding_fingerprint(_hit(COMMUNITY, 2), src)
    out = S.parse_semgrep(rep, False, set(), set(), locked=_locked(), today=TODAY, read_source=src, suppressed={fp: "HX-1"})
    assert out["PR-02"].status == "FAIL"


def test_a_pr02_exception_also_takes_a_finding_out_of_the_backlog(tmp_path, src):
    rep = _semgrep(tmp_path, [_hit(COMMUNITY, 2)])
    base = {S._semgrep_fp(_hit(COMMUNITY, 2))[1]}
    fp = S.finding_fingerprint(_hit(COMMUNITY, 2), src)
    out = S.parse_semgrep(rep, False, base, set(), locked=_locked(), today=TODAY, read_source=src, suppressed={P.PR02_KEY + fp: "FP-1"})
    assert out["PR-02"].status == "PASS"


FP = "0123456789abcdef01234567"


@pytest.mark.parametrize("change,needle", [
    ({"reason": ""}, "missing reason"),
    ({"expires": ""}, "missing expires"),
    ({"approved_by": ""}, "needs approved_by"),
    ({"approved_by": "[Dev lead]"}, "approver must not be the owner"),
    ({"finding": "csharp-sqli"}, "PR-02 suppression names one finding by its fingerprint"),
    ({"finding": "mass-assignment:src/A.cs"}, "fingerprint"),
    ({"expires": (date.today() + timedelta(days=120)).isoformat()}, "at most 90 days"),
    ({"created": (date.today() - timedelta(days=40)).isoformat(), "expires": (date.today() - timedelta(days=1)).isoformat()}, "expired"),
])
def test_a_pr02_exception_needs_a_reason_an_expiry_and_an_approver(tmp_path, change, needle):
    change = {"finding": FP, **change}
    sup = _sups(tmp_path, [_entry("PR-02", change.pop("finding"), **change)])
    assert not sup.active and needle in " ".join(sup.errors), sup.errors


def test_a_valid_pr02_exception_is_accepted(tmp_path):
    sup = _sups(tmp_path, [_entry("PR-02", FP)])
    assert not sup.errors and [s.check for s in sup.active] == ["PR-02"]
    assert "PR-02" in P.APPLIED and "PR-02" in P.NEEDS_APPROVER


def test_pr02_exception_through_the_command(tmp_path):
    """parse-semgrep (the gate's step) applies an active PR-02 entry from .harness/suppressions.yml."""
    repo = _repo(tmp_path, {"src/A.cs": "class A {\n  Bind(model);\n}\n"})
    rep = _semgrep(tmp_path, [_hit(COMMUNITY, 2)])
    assert "PR-02: FAIL" in _run(tmp_path, repo, "parse-semgrep", "--prep", str(clean_manifest(tmp_path)), "--report", str(rep), "--diff-aware")
    fp = S.finding_fingerprint(_hit(COMMUNITY, 2), S.read_repo_file(repo))
    (repo / ".harness" / "suppressions.yml").write_text(yaml.safe_dump({"version": 1, "suppressions": [_entry("PR-02", fp)]}))
    assert "PR-02: PASS" in _run(tmp_path, repo, "parse-semgrep", "--prep", str(clean_manifest(tmp_path)), "--report", str(rep), "--diff-aware")


def test_pr01js_exception_shape(tmp_path):
    ok = _sups(tmp_path, [_entry("PR-01-JS", "GHSA-jf85-cpcp-j695")])
    assert not ok.errors and ok.active
    bad = _sups(tmp_path, [_entry("PR-01-JS", "lodash")])
    assert not bad.active and "GHSA id" in bad.errors[0]
    assert "PR-01-JS" in P.NEEDS_APPROVER


# --------------------------------------------------------------------------- row 8: per-check on and off


def _rollout(config_dir, gates):
    f = config_dir / "rollout.yml"
    data = yaml.safe_load(f.read_text()) or {}
    data.setdefault("gates", {}).update(gates)
    f.write_text(yaml.safe_dump(data))


OFF = {"enabled": False, "owner": "[Dev lead]", "note": "no SDK pin in this repo"}


def _verdict(tmp_path, config_dir, **kw):
    return A.aggregate(tmp_path / "res", config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=_baselines(config_dir), **kw)


def test_a_switched_off_check_is_listed_and_never_a_pass(tmp_path, config_dir):
    _rollout(config_dir, {"PR-09": OFF})
    _all_pass(tmp_path / "res", [c for c in PR_IDS if c != "PR-09"])
    v = _verdict(tmp_path, config_dir)
    row = next(r for r in v.rows if r.check_id == "PR-09")
    assert (row.outcome, row.reason, row.status) == ("NOT_CONFIGURED", A.SWITCHED_OFF, "NOT_RUN")
    assert "no SDK pin in this repo" in row.detail and "[Dev lead]" in row.detail and "enabled: false" in row.turn_on
    assert row.mode.startswith("off") and v.overall == "PASS" and any(x.startswith("PR-09 ") for x in v.not_configured)
    table = "\n".join(report.not_running_table([vars(r) for r in v.rows]))
    assert "PR-09" in table and "no SDK pin in this repo" in table


def test_a_switched_off_check_result_is_not_read(tmp_path, config_dir):
    _rollout(config_dir, {"PR-09": OFF})
    _all_pass(tmp_path / "res", [c for c in PR_IDS if c != "PR-09"])
    R.finish(tmp_path / "res", "PR-09", "FAIL", "sdk_outdated", 0, 1, new_findings=1)
    v = _verdict(tmp_path, config_dir)
    assert v.overall == "PASS" and next(r for r in v.rows if r.check_id == "PR-09").outcome == "NOT_CONFIGURED"
    assert "PR-09" not in v.unexpected


def test_the_job_that_still_writes_it_stays_green(tmp_path, config_dir):
    _rollout(config_dir, {"PR-09": OFF})
    R.finish(tmp_path / "res", "PR-09", "FAIL", "sdk_outdated", 0, 1, new_findings=1)
    _all_pass(tmp_path / "res", ["WF-01", "WF-02", "HX-SUPPRESS"])
    s = A.job_status(tmp_path / "res", config_dir, "pr-gate", "pull_request", {}, ["PR-09", "WF-01", "WF-02", "HX-SUPPRESS"],
                     now=NOW, repo_root=_baselines(config_dir))
    assert s.exit_code == 0 and next(r for r in s.rows if r.check_id == "PR-09").reason == A.SWITCHED_OFF


@pytest.mark.parametrize("cid", ["PR-04", "PR-04-KEYS", "WF-01", "WF-02", "HX-SUPPRESS", "HX-BOTPR", "PR-01", "PR-01-CA",
                                 "PR-02-HX", "PR-07", "HX-SELFTEST", "EST-01", "GH-ACCESS"])
def test_a_locked_check_can_never_be_switched_off(tmp_path, config_dir, cid):
    _rollout(config_dir, {cid: OFF})
    v = _verdict(tmp_path, config_dir)
    assert v.overall == "CONFIG_ERROR" and v.exit_code == A.EXIT_CONFIG
    assert any(e.startswith(f"rollout.yml {cid}: asks enabled: false") and "never be switched off" in e for e in v.errors), v.errors


def test_the_locked_classes_say_which_class():
    assert "secrets" in P.never_off_why("PR-04") and "workflow hardening" in P.never_off_why("WF-02")
    assert "the build" in P.never_off_why("PR-01-CA") and P.never_off_why("PR-09") == ""


def test_every_refused_switch_is_listed_at_once(tmp_path, config_dir):
    _rollout(config_dir, {"PR-04": OFF, "WF-01": OFF, "PR-01-CA": OFF})
    v = _verdict(tmp_path, config_dir)
    assert v.overall == "CONFIG_ERROR" and len([e for e in v.errors if "enabled: false" in e]) == 3


@pytest.mark.parametrize("entry,needle", [
    ({"enabled": False, "owner": "[Dev lead]"}, "needs an owner and a note"),
    ({"enabled": False, "note": "why"}, "needs an owner and a note"),
    ({"enabled": "no", "owner": "o", "note": "n"}, "enabled is true or false"),
    ({"enabled": False, "owner": "o", "note": "n", "mode": "block"}, "takes no mode"),
])
def test_a_switch_off_needs_an_owner_and_a_note(tmp_path, config_dir, entry, needle):
    _rollout(config_dir, {"PR-09": entry})
    v = _verdict(tmp_path, config_dir)
    assert v.overall == "CONFIG_ERROR" and needle in " ".join(v.errors)


@pytest.mark.parametrize("cid,needle", [("PR-99", "no check has this id"), ("PR-10", "planned")])
def test_an_unknown_or_planned_check_cannot_be_switched_off(tmp_path, config_dir, cid, needle):
    if needle == "planned":   # 4.0.0 switched every planned check on: plan one again in this copy of checks.yml
        reg = config_dir / "checks.yml"
        text = reg.read_text()
        assert "job: startup-smoke, optional: true," in text
        reg.write_text(text.replace("job: startup-smoke, optional: true,", "job: startup-smoke, optional: true, planned: true,"))
    _rollout(config_dir, {cid: OFF})
    v = _verdict(tmp_path, config_dir)
    assert v.overall == "CONFIG_ERROR" and needle in " ".join(v.errors)


def test_enabled_true_is_the_normal_mode(tmp_path, config_dir):
    _rollout(config_dir, {"PR-09": {"enabled": True, "mode": "block"}})
    _all_pass(tmp_path / "res", PR_IDS)
    assert _verdict(tmp_path, config_dir).overall == "PASS"


def test_a_pull_request_cannot_switch_off_a_check_for_itself(tmp_path, config_dir):
    _rollout(config_dir, {"PR-09": OFF})
    _all_pass(tmp_path / "res", [c for c in PR_IDS if c != "PR-09"])
    R.finish(tmp_path / "res", "PR-09", "FAIL", "sdk_outdated", 0, 1, new_findings=1)
    v = _verdict(tmp_path, config_dir, base_switched_off=set())
    row = next(r for r in v.rows if r.check_id == "PR-09")
    assert row.outcome == "BLOCK" and v.overall == "FAIL" and "next one after it merges" in row.detail
    # Once the switch is on the base commit, it counts.
    assert _verdict(tmp_path, config_dir, base_switched_off={"PR-09"}).overall == "PASS"


def test_an_optional_check_in_another_workflow_can_be_switched_off(tmp_path, config_dir):
    _rollout(config_dir, {"repo-watch": OFF})
    v = A.aggregate(tmp_path / "res", config_dir, "repo-watch", "schedule", {}, now=NOW, repo_root=_baselines(config_dir))
    assert next(r for r in v.rows if r.check_id == "repo-watch").reason == A.SWITCHED_OFF


@pytest.mark.parametrize("cid", ["PR-02", "EST-02"])
def test_off_is_never_weaker_than_the_lock_table_allows(tmp_path, config_dir, cid):
    """A check that may not warn for ever (and is not optional) cannot be switched off for ever either."""
    _rollout(config_dir, {cid: OFF})
    v = _verdict(tmp_path, config_dir)
    assert v.overall == "CONFIG_ERROR" and any("only a check that may warn for ever" in e and cid in e for e in v.errors), v.errors


def test_the_git_and_dir_finding_shows_the_line_in_the_current_tree(tmp_path):
    o = _gitleaks(tmp_path, git=[_leak(3, commit="c" * 40)], dir=[_leak(9)])
    assert o.findings[0]["line"] == 9 and "cccccccccccc" in o.findings[0]["message"]
