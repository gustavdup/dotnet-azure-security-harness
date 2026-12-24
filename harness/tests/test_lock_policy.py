"""Lock policy (3.2.0; values outside it refused from 3.3.0): the lock table, class (b), the 90-day
warn cap, the default, WF-01/WF-02 split, locked Semgrep rules moving into PR-02-HX, PR-02-HX
fingerprint suppressions and the helpers."""
import json
import os
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import aggregate as A
from harnesslib import guards as G
from harnesslib import policy as P
from harnesslib import prcomment
from harnesslib import result as R
from harnesslib import scanners as S

HARNESS = Path(__file__).resolve().parent.parent
TODAY = date(2026, 12, 15)
NOW = datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc)
PR_IDS = ["PR-01", "PR-01-CA", "PR-01-MED", "PR-02", "PR-02-HX", "PR-04", "PR-04-KEYS", "PR-05", "PR-06", "PR-06-SEC", "PR-07",
          "PR-07-BASICAUTH", "PR-07-DOCKER", "PR-09", "WF-01", "WF-02", "HX-SUPPRESS", "HX-SELFTEST", "HX-ACTIONLINT", "HX-SHELLCHECK",
          "PR-01-JS", "PR-10", "PR-11", "HX-BOTPR"]   # 4.0.0


def rollout(tmp_path, gates: dict, default="block", baselines=None) -> P.Rollout:
    f = tmp_path / "rollout.yml"
    f.write_text(yaml.safe_dump({"version": 1, "timezone_offset_hours": 2, "default": default, "gates": gates,
                                 **({"baselines": baselines} if baselines else {})}))
    return P.load_rollout(f, NOW)


def refused(tmp_path, gates: dict, default="block") -> str:
    """The configuration error a rollout.yml raises (3.3.0: the lock table refuses, never forces)."""
    with pytest.raises(P.PolicyError) as exc:
        rollout(tmp_path, gates, default)
    return str(exc.value)


# --------------------------------------------------------------------------- the lock table


def test_lock_table_is_one_table_with_the_agreed_members():
    assert P.LOCKED == {"PR-04", "PR-04-KEYS", "HX-SUPPRESS", "HX-RESULTS", "HX-POLICY", "PR-02-HX", "EST-01",
                        "AW-HEARTBEAT", "GH-BASELINE", "WF-01", "EST-06", "EST-07", "GH-GATEPROOF",
                        "EST-01-ESTATE", "AW-HEARTBEAT-ESTATE", "EST-08", "EST-09", "HX-RELEASE",
                        "HX-BOTPR", "HX-SELFIMPROVE"}   # 4.0.0 (F0)
    assert P.NEW_ALWAYS_BLOCKS == {"PR-01", "PR-03", "PR-05", "PR-06-SEC", "PR-07", "WF-02", "GH-ACCESS", "GH-ORG"}
    assert not P.LOCKED & P.NEW_ALWAYS_BLOCKS
    assert P.PERMANENT_WARN_OK == {"PR-09", "PR-01-MED", "PR-01-CA", "PR-06", "EST-04", "EST-05",
                                   "HX-COVERAGE", "HX-FLAKY"}   # 4.0.0 (F0)
    assert not P.PERMANENT_WARN_OK & (P.LOCKED | P.NEW_ALWAYS_BLOCKS)
    # Every id in the table is a real check (or a check the aggregator builds itself).
    reg = P.load_registry(HARNESS / "config" / "checks.yml")
    known = {c.id for cs in reg.workflows.values() for c in cs} | {"HX-POLICY", "HX-RESULTS"}
    assert (P.LOCKED | P.NEW_ALWAYS_BLOCKS | P.PERMANENT_WARN_OK) <= known


# Mode warn on the secrets checks has its own error (test_secrets_warn_stays_a_configuration_error).
@pytest.mark.parametrize("cid,mode", [(c, m) for c in sorted(P.LOCKED) for m in ("warn-until:2027-01-10", "block-new", "warn")
                                      if not (m == "warn" and c in P.NEVER_WARN_ONLY)])
def test_locked_check_in_another_mode_is_a_configuration_error(tmp_path, cid, mode):
    msg = refused(tmp_path, {cid: {"mode": mode, "note": "x"}})
    assert f"{cid}: asks {mode}" in msg and f"{cid} always blocks" in msg
    assert f"Write `{cid}: {{ mode: block }}`" in msg and "harness/README.md#rollout-dates" in msg


@pytest.mark.parametrize("cid", sorted(P.LOCKED))
def test_locked_check_block_with_backlog_date_is_refused(tmp_path, cid):
    # backlog_blocks_from only parses with block-new, which is refused on a locked check.
    msg = refused(tmp_path, {cid: {"mode": "block-new", "backlog_blocks_from": "2027-01-11"}})
    assert "with backlog_blocks_from 2027-01-11" in msg and f"`{cid}: {{ mode: block }}`" in msg


@pytest.mark.parametrize("cid", ["PR-04", "PR-04-KEYS"])
def test_secrets_warn_stays_a_configuration_error(tmp_path, cid):
    with pytest.raises(P.PolicyError, match="not allowed for secrets"):
        rollout(tmp_path, {cid: {"mode": "warn", "note": "x"}})


def test_secrets_warn_until_says_rotate(tmp_path):
    assert "rotated, never excepted" in refused(tmp_path, {"PR-04": "warn-until:2027-01-01"})


def test_warn_without_a_note_stays_an_error(tmp_path):
    with pytest.raises(P.PolicyError, match="needs a note"):
        rollout(tmp_path, {"PR-09": {"mode": "warn"}})


def test_locked_check_in_block_mode_is_accepted(tmp_path):
    g = rollout(tmp_path, {"EST-01": {"mode": "block"}}).gate("EST-01")
    assert g.kind == "block" and g.mode_text == "block" and not hasattr(g, "forced")


def test_every_refused_value_is_listed_in_one_error(tmp_path):
    msg = refused(tmp_path, {"PR-04": "block-new", "PR-07": {"mode": "warn", "note": "x"},
                             "PR-02": "warn-until:2030-01-01"}, default="block-new")
    for part in ("default: asks block-new", "PR-04: asks block-new", "PR-07: asks warn", "PR-02: asks warn-until:2030-01-01"):
        assert part in msg, part


# --------------------------------------------------------------------------- class (b)


@pytest.mark.parametrize("cid", sorted(P.NEW_ALWAYS_BLOCKS))
def test_new_always_blocks_takes_block_and_block_new_as_they_are(tmp_path, cid):
    r = rollout(tmp_path, {cid: {"mode": "block-new", "backlog_blocks_from": "2027-01-11"}})
    g = r.gate(cid)
    assert g.kind == "block-new" and g.backlog_blocks_from == date(2027, 1, 11)
    assert rollout(tmp_path, {cid: "block"}).gate(cid).kind == "block"


@pytest.mark.parametrize("cid", sorted(P.NEW_ALWAYS_BLOCKS - {"GH-ACCESS"}))   # its own fix text, below
def test_new_always_blocks_refuses_warn_until_and_says_block_new_with_the_date(tmp_path, cid):
    msg = refused(tmp_path, {cid: {"mode": "warn-until:2027-01-20", "note": "x"}})
    assert f"new findings always block for {cid}" in msg
    assert f"`{cid}: {{ mode: block-new, backlog_blocks_from: 2027-01-20 }}`" in msg


def test_new_always_blocks_refuses_permanent_warn(tmp_path):
    msg = refused(tmp_path, {"PR-07": {"mode": "warn", "note": "infra later"}})
    assert f"backlog_blocks_from: {(TODAY + timedelta(days=90)).isoformat()}" in msg


def test_new_always_blocks_fix_hint_caps_a_far_date(tmp_path):
    msg = refused(tmp_path, {"PR-05": {"mode": "warn-until:2030-01-01", "note": "x"}})
    assert f"backlog_blocks_from: {(TODAY + timedelta(days=90)).isoformat()}" in msg


# --------------------------------------------------------------------------- warn windows


def test_warn_until_more_than_90_days_ahead_is_refused(tmp_path):
    msg = refused(tmp_path, {"PR-02": {"mode": "warn-until:2030-06-30", "note": "backlog"}})
    cap = (TODAY + timedelta(days=90)).isoformat()
    assert "PR-02: asks warn-until:2030-06-30" in msg and "at most 90 days ahead" in msg
    assert f'`PR-02: {{ mode: "warn-until:{cap}" }}`' in msg


def test_warn_until_cap_is_counted_from_the_run_day(tmp_path):
    """The same file is refused on one day and accepted 110 days later: the cap is today + 90."""
    f = tmp_path / "rollout.yml"
    f.write_text(yaml.safe_dump({"default": "block", "gates": {"PR-02": {"mode": "warn-until:2027-06-30", "note": "x"}}}))
    with pytest.raises(P.PolicyError, match="at most 90 days"):
        P.load_rollout(f, NOW)
    assert P.load_rollout(f, NOW + timedelta(days=110)).gate("PR-02").until == date(2027, 6, 30)


def test_warn_until_exactly_90_days_ahead_is_accepted(tmp_path):
    cap = TODAY + timedelta(days=90)
    g = rollout(tmp_path, {"PR-02": {"mode": f"warn-until:{cap.isoformat()}", "note": "x"}}).gate("PR-02")
    assert g.until == cap
    assert "PR-02" in refused(tmp_path, {"PR-02": {"mode": f"warn-until:{(cap + timedelta(days=1)).isoformat()}", "note": "x"}})


def test_warn_until_in_the_past_is_accepted_and_blocks(tmp_path):
    g = rollout(tmp_path, {"PR-02": {"mode": "warn-until:2026-01-01", "note": "x"}}).gate("PR-02")
    assert g.decide("FAIL", 1, 0, TODAY) == "block"


def test_warn_until_within_90_days_is_accepted(tmp_path):
    g = rollout(tmp_path, {"PR-02": {"mode": "warn-until:2027-03-15", "note": "x"}}).gate("PR-02")
    assert g.until == date(2027, 3, 15) and g.mode_text == "warn-until:2027-03-15"


@pytest.mark.parametrize("cid", sorted(P.PERMANENT_WARN_OK))
def test_permanent_warn_allowed_for_the_short_list(tmp_path, cid):
    g = rollout(tmp_path, {cid: {"mode": "warn", "note": "why"}}).gate(cid)
    assert g.kind == "warn"


@pytest.mark.parametrize("cid", ["PR-02", "PR-07-BASICAUTH", "EST-02", "HX-VERSIONS"])
def test_permanent_warn_elsewhere_is_refused_with_a_dated_window(tmp_path, cid):
    msg = refused(tmp_path, {cid: {"mode": "warn", "note": "why"}})
    cap = (TODAY + timedelta(days=90)).isoformat()
    assert "may warn for ever" in msg and f'`{cid}: {{ mode: "warn-until:{cap}" }}`' in msg


@pytest.mark.parametrize("default", ["warn-until:2099-12-31", "block-new", "warn-until:2027-01-01"])
def test_default_other_than_block_is_refused(tmp_path, default):
    msg = refused(tmp_path, {"PR-02": "block-new"}, default={"mode": default, "note": "x"} if default.startswith("warn") else default)
    assert f"default: asks {default}" in msg and "Write `default: block`" in msg


# --------------------------------------------------------------------------- WF-01 / WF-02 and PR-02-HX (3.2.x transitions ended)


def test_wf02_unlisted_runs_block_new_so_its_baseline_works(tmp_path):
    g = rollout(tmp_path, {"WF-01": "block"}).gate("WF-02")
    assert g.kind == "block-new"
    assert g.decide("FAIL", 1, 0, TODAY) == "block" and g.decide("FAIL", 0, 2, TODAY) == "warn"


@pytest.mark.parametrize("mode", ["warn-until:2027-01-30", "warn", "block-new"])
def test_wf01_warn_mode_no_longer_carries_to_wf02(tmp_path, mode):
    """3.2.x applied a relaxed WF-01 to WF-02; 3.3.0 refuses the WF-01 value and says how to set WF-02."""
    msg = refused(tmp_path, {"WF-01": {"mode": mode, "note": "old deploy workflows"}})
    assert "`WF-01: { mode: block }`" in msg and "no longer carries to WF-02" in msg
    assert "`WF-02: { mode: block-new }`" in msg and "harnesslib wf-baseline" in msg


def test_wf02_own_entry_is_used(tmp_path):
    r = rollout(tmp_path, {"WF-01": "block", "WF-02": "block"})
    assert r.gate("WF-02").kind == "block"


@pytest.mark.parametrize("gate", [{"mode": "block-new", "backlog_blocks_from": "2027-01-11"}, {"mode": "warn-until:2027-01-11", "note": "x"}])
def test_pr02hx_backlog_mode_is_refused_and_points_to_suppressions(tmp_path, gate):
    msg = refused(tmp_path, {"PR-02-HX": gate})
    assert "`PR-02-HX: { mode: block }`" in msg and "harnesslib locked-findings" in msg
    assert "no longer covers PR-02-HX" in msg
    assert rollout(tmp_path, {}).gate("PR-02-HX").kind == "block"


def test_shipped_rollout_files_are_accepted():
    for f in (HARNESS / "config" / "rollout.yml", HARNESS / "templates" / "settings" / "rollout.yml"):
        P.load_rollout(f, NOW)


# --------------------------------------------------------------------------- the verdict


def _results(tmp_path, fail=None):
    d = tmp_path / "res"
    for cid in PR_IDS:
        if cid in (fail or {}):
            R.finish(d, cid, "FAIL", "x", 0, 1, new_findings=fail[cid][0], backlog_findings=fail[cid][1])
        else:
            R.finish(d, cid, "PASS", "ok", 1, 1)
    return d


def _config(tmp_path, gates_patch: dict, default="block"):
    root = tmp_path / "repo"
    cfg = root / "harness" / "config"
    import shutil
    shutil.copytree(HARNESS / "config", cfg)
    data = yaml.safe_load((cfg / "rollout.yml").read_text())
    data["gates"].update(gates_patch)
    data["gates"] = {k: v for k, v in data["gates"].items() if v is not None}   # None: drop the entry
    data["default"] = default
    (cfg / "rollout.yml").write_text(yaml.safe_dump(data))
    for b in data.get("baselines", {}).values():
        (root / b["file"]).parent.mkdir(parents=True, exist_ok=True)
        (root / b["file"]).write_text("{}")
    return root, cfg


def test_verdict_refused_rollout_is_a_configuration_error(tmp_path):
    """A 3.1.x-style rollout.yml (relaxed PR-04, WF-01 and a far PR-02 window): the verdict is
    CONFIG_ERROR, exit 3, and names each value with its fix; nothing passes or warns."""
    root, cfg = _config(tmp_path, {"PR-04": {"mode": "warn-until:2099-12-31", "note": "x"},
                                   "WF-01": {"mode": "warn", "note": "x"}, "WF-02": None,
                                   "PR-02": {"mode": "warn-until:2030-01-01", "note": "x"}})
    d = _results(tmp_path)
    v = A.aggregate(d, cfg, "pr-gate", "pull_request", {}, now=NOW, repo_root=root)
    assert v.overall == "CONFIG_ERROR" and v.exit_code == A.EXIT_CONFIG and v.rows == []
    err = " ".join(v.errors)
    for part in ("PR-04: asks warn-until:2099-12-31", "WF-01: asks warn", "PR-02: asks warn-until:2030-01-01",
                 "`WF-02: { mode: block-new }`"):
        assert part in err, part
    assert "rollout_notes" not in v.to_json()
    from harnesslib import report
    md = report.markdown(v)
    assert "PR-04: asks warn-until:2099-12-31" in md and "forced" not in md


def test_verdict_refused_default_is_a_configuration_error(tmp_path):
    root, cfg = _config(tmp_path, {}, default="warn-until:2027-01-01")
    v = A.aggregate(_results(tmp_path), cfg, "pr-gate", "pull_request", {}, now=NOW, repo_root=root)
    assert v.overall == "CONFIG_ERROR" and "Write `default: block`" in " ".join(v.errors)


def test_verdict_wf02_backlog_only_warns(tmp_path):
    root, cfg = _config(tmp_path, {})
    d = _results(tmp_path, {"WF-02": (0, 2)})
    v = A.aggregate(d, cfg, "pr-gate", "pull_request", {}, now=NOW, repo_root=root)
    assert {r.check_id: r.outcome for r in v.rows}["WF-02"] == "WARN" and v.overall == "PASS"


def test_nightly_est01_warn_is_a_configuration_error_never_silent(tmp_path):
    root, cfg = _config(tmp_path, {"EST-01": {"mode": "warn", "note": "noisy"}, "AW-HEARTBEAT": "warn-until:2027-01-01"})
    d = tmp_path / "res"
    for cid in ["EST-01", "EST-02", "EST-06", "EST-07", "GH-BASELINE", "AW-HEARTBEAT", "HX-VERSIONS"]:
        R.finish(d, cid, "PASS", "x", 1, 1)
    v = A.aggregate(d, cfg, "repo-nightly", "schedule", {}, now=NOW, repo_root=root)
    assert v.exit_code == A.EXIT_CONFIG and v.overall == "CONFIG_ERROR"
    assert "EST-01: asks warn" in " ".join(v.errors) and "AW-HEARTBEAT: asks warn-until:2027-01-01" in " ".join(v.errors)


def test_hx_policy_listed_in_warn_mode_is_refused(tmp_path):
    root, cfg = _config(tmp_path, {"HX-POLICY": "warn-until:2027-01-01"})
    v = A.aggregate(_results(tmp_path), cfg, "pr-gate", "pull_request", {}, now=NOW, repo_root=root)
    assert v.overall == "CONFIG_ERROR" and "HX-POLICY: asks warn-until:2027-01-01" in " ".join(v.errors)


# --------------------------------------------------------------------------- PR-02-HX suppressions


def _sup(tmp_path, **over):
    e = {"id": "EX-1", "check": "PR-02-HX", "finding": "0123456789abcdef01234567", "severity": "high",
         "reason": "r", "compensating_control": "WAF rule", "owner": "[Dev lead]", "approved_by": "[Security owner]",
         "created": "2026-12-10", "expires": "2027-01-05"}
    e.update(over)
    e = {k: v for k, v in e.items() if v is not None}
    f = tmp_path / "suppressions.yml"
    f.write_text(yaml.safe_dump({"suppressions": [e]}))
    return P.load_suppressions(f, TODAY)


def test_pr02hx_suppression_valid(tmp_path):
    s = _sup(tmp_path)
    assert not s.errors and P.fingerprint_suppressions(s.active) == {"0123456789abcdef01234567": "EX-1"}


@pytest.mark.parametrize("over,msg", [
    ({"finding": "csharp-sqli"}, "fingerprint"),
    ({"severity": "medium", "expires": "2027-02-01"}, "severity high"),
    ({"compensating_control": None}, "compensating_control"),
    ({"approved_by": None}, "approved_by"),
    ({"expires": "2027-01-20"}, "at most 30 days"),
    ({"severity": "critical", "expires": "2026-12-20"}, "at most 7 days"),
    ({"approved_by": "[Dev lead]"}, "approver must not be the owner"),
])
def test_pr02hx_suppression_rules(tmp_path, over, msg):
    s = _sup(tmp_path, **over)
    assert s.errors and msg in s.errors[0], s.errors      # HX-POLICY blocks


# --------------------------------------------------------------------------- locked rules and Semgrep routing


SQLI = "csharp.lang.security.sqli.csharp-sqli.csharp-sqli"
BINF = "csharp.lang.security.insecure-deserialization.binary-formatter.insecure-binaryformatter-deserialization"
PATHC = "csharp.lang.security.filesystem.unsafe-path-combine.unsafe-path-combine"
HXRULE = "harness.github.pr-gate.PR-02-semgrep.rules.harness-efcore-raw-sql-concatenation"


def test_shipped_locked_rules_step1_and_step2():
    lr = S.load_locked_rules(HARNESS / "config" / "locked-rules.yml")
    assert lr.state("csharp-sqli", TODAY) == ("pending", date(2027, 2, 1))
    assert lr.state("csharp-sqli", date(2027, 2, 1)) == ("enforced", date(2027, 2, 1))
    for rid in ("insecure-binaryformatter-deserialization", "insecure-soapformatter-deserialization",
                "xmldocument-unsafe-parser-override", "xmltextreader-unsafe-defaults"):
        assert lr.state(rid, TODAY)[0] == "pending", rid
    assert lr.state("unsafe-path-combine", date(2030, 1, 1)) == ("", None)        # step 2: listed, not routed
    assert lr.state("razor-template-injection", date(2030, 1, 1)) == ("", None)
    assert lr.state("use_ecb_mode", date(2030, 1, 1)) == ("", None)
    data = yaml.safe_load((HARNESS / "config" / "locked-rules.yml").read_text())
    assert set(data["steps"][1]["classes"]) == {"sql-injection", "os-command-injection", "unsafe-deserialisation", "xxe"}
    assert set(data["steps"][2]["classes"]) == {"path-traversal", "xss"}


def test_product_can_add_never_remove(tmp_path):
    prod = tmp_path / "locked-rules.yml"
    prod.write_text(yaml.safe_dump({"add": [PATHC, "harness-abp-x"], "remove": [SQLI],
                                    "steps": {1: {"enforce_from": None, "classes": {"x": [SQLI]}}}}))
    lr = S.load_locked_rules(HARNESS / "config" / "locked-rules.yml", prod)
    assert lr.state("unsafe-path-combine", TODAY)[0] == "enforced"       # added: at once
    assert lr.state("csharp-sqli", TODAY) == ("pending", date(2027, 2, 1))  # not removed, date unchanged
    assert "harness-abp-x" not in lr.rules
    bad = tmp_path / "bad.yml"
    bad.write_text("add: csharp-sqli\n")
    with pytest.raises(P.PolicyError):
        S.load_locked_rules(HARNESS / "config" / "locked-rules.yml", bad)


def _report(tmp_path, results):
    f = tmp_path / "semgrep.json"
    f.write_text(json.dumps({"results": results, "errors": [], "paths": {"scanned": ["src/A.cs"]}}))
    return f


def _hit(check_id, path="src/A.cs", line=2, end=None):
    return {"check_id": check_id, "path": path, "start": {"line": line}, "end": {"line": end or line},
            "extra": {"lines": "requires login", "message": "m"}}


@pytest.fixture
def src(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.cs").write_text("class A {\n  db.ExecuteSqlRaw(\"x\" + n);\n  db.ExecuteSqlRaw(\"y\" + m);\n}\n")
    return S.read_repo_file(tmp_path)


def _locked():
    return S.load_locked_rules(HARNESS / "config" / "locked-rules.yml")


def test_before_the_date_locked_findings_stay_in_pr02_and_are_announced(tmp_path, src):
    rep = _report(tmp_path, [_hit(SQLI)])
    out = S.parse_semgrep(rep, False, set(), set(), locked=_locked(), today=TODAY, read_source=src)
    assert out["PR-02"].status == "FAIL" and out["PR-02"].new_findings == 1 and out["PR-02-HX"].status == "PASS"
    f = out["PR-02"].findings[0]
    assert f["blocks_from"] == "2027-02-01" and f["message"].startswith("(blocks as PR-02-HX from 2027-02-01)")
    # Baseline still applies before the date (3.1.x behaviour for PR-02).
    base = {S._semgrep_fp(_hit(SQLI))[1]}
    assert S.parse_semgrep(rep, False, base, set(), locked=_locked(), today=TODAY, read_source=src)["PR-02"].backlog_findings == 1


def test_from_the_date_locked_findings_report_to_pr02hx_and_ignore_the_baseline(tmp_path, src):
    rep = _report(tmp_path, [_hit(SQLI), _hit(BINF, line=3)])
    base = {S._semgrep_fp(_hit(SQLI))[1], S._semgrep_fp(_hit(BINF, line=3))[1]}
    out = S.parse_semgrep(rep, False, base, set(), locked=_locked(), today=date(2027, 2, 1), read_source=src)
    assert out["PR-02"].status == "PASS"
    hx = out["PR-02-HX"]
    assert hx.status == "FAIL" and hx.new_findings == 2 and hx.backlog_findings == 0
    assert not any("blocks_from" in f for f in hx.findings)


def test_harness_rules_are_never_backlog(tmp_path, src):
    """3.3.0 (PR-02-HX step 2): the dated Semgrep baseline no longer covers the harness's own rules."""
    rep = _report(tmp_path, [_hit(HXRULE)])
    base = {S._semgrep_fp(_hit(HXRULE))[1]}
    hx = S.parse_semgrep(rep, False, base, set(), locked=_locked(), today=date(2027, 3, 1), read_source=src)["PR-02-HX"]
    assert hx.status == "FAIL" and hx.new_findings == 1 and hx.backlog_findings == 0
    assert not any(f["message"].startswith("(backlog)") for f in hx.findings)
    # A PR-02 finding in the same baseline is still backlog.
    out = S.parse_semgrep(_report(tmp_path, [_hit(PATHC)]), False, {S._semgrep_fp(_hit(PATHC))[1]}, set(), locked=_locked(),
                          today=date(2027, 3, 1), read_source=src)
    assert out["PR-02"].backlog_findings == 1 and out["PR-02"].new_findings == 0


def test_step2_rules_are_not_routed(tmp_path, src):
    out = S.parse_semgrep(_report(tmp_path, [_hit(PATHC)]), False, set(), set(), locked=_locked(), today=date(2030, 1, 1), read_source=src)
    assert out["PR-02"].status == "FAIL" and out["PR-02-HX"].status == "PASS"
    assert "blocks_from" not in out["PR-02"].findings[0]


def test_fingerprint_reads_the_code_so_two_findings_in_one_file_differ(tmp_path, src):
    a, b = _hit(SQLI, line=2), _hit(SQLI, line=3)
    assert S._semgrep_fp(a)[1] == S._semgrep_fp(b)[1]          # Semgrep CE: "requires login" for both
    fa, fb = S.finding_fingerprint(a, src), S.finding_fingerprint(b, src)
    assert fa != fb and len(fa) == 24
    assert S.finding_fingerprint(a, src) == S.fingerprint("csharp-sqli", "src/A.cs", '  db.ExecuteSqlRaw("x" + n);')
    # The same code moved to another line keeps its fingerprint; changing the code ends it.
    (tmp_path / "src" / "A.cs").write_text('// moved\nclass A {\n  db.ExecuteSqlRaw("x" + n);\n}\n')
    assert S.finding_fingerprint(_hit(SQLI, line=3), src) == fa
    (tmp_path / "src" / "A.cs").write_text('class A {\n  db.ExecuteSqlRaw("x" + n + o);\n}\n')
    assert S.finding_fingerprint(a, src) != fa


def test_read_repo_file_stays_inside_the_repo(tmp_path):
    (tmp_path / "secret.txt").write_text("s")
    inner = tmp_path / "repo"
    inner.mkdir()
    assert S.read_repo_file(inner)("../secret.txt") == ""


def test_pr02hx_suppression_removes_one_finding(tmp_path, src):
    rep = _report(tmp_path, [_hit(SQLI, line=2), _hit(SQLI, line=3), _hit(HXRULE, line=2)])
    fa = S.finding_fingerprint(_hit(SQLI, line=2), src)
    fh = S.finding_fingerprint(_hit(HXRULE, line=2), src)
    out = S.parse_semgrep(rep, False, set(), set(), locked=_locked(), today=date(2027, 2, 1), read_source=src,
                          suppressed={fa: "EX-1", fh: "EX-2"})
    hx = out["PR-02-HX"]
    assert hx.new_findings == 1 and "EX-1" in hx.detail and "EX-2" in hx.detail
    # Before the date the suppression already takes the finding out of PR-02.
    out = S.parse_semgrep(rep, False, set(), set(), locked=_locked(), today=TODAY, read_source=src, suppressed={fa: "EX-1"})
    assert out["PR-02"].new_findings == 1


def test_diff_aware_scan_unchanged_without_locked_config(tmp_path, src):
    out = S.parse_semgrep(_report(tmp_path, [_hit(SQLI)]), True, set(), set())
    assert out["PR-02"].new_findings == 1 and out["PR-02-HX"].status == "PASS"


def test_announcement_in_the_verdict_and_comment(tmp_path):
    root, cfg = _config(tmp_path, {})
    d = _results(tmp_path, {"PR-02": (2, 0)})
    fd = tmp_path / "findings"
    R.write_findings(fd, "PR-02", [{"file": "src/A.cs", "line": 2, "rule": "csharp-sqli", "message": "x", "blocks_from": "2027-02-01"},
                                   {"file": "src/A.cs", "line": 3, "rule": "csharp-sqli", "message": "y", "blocks_from": "2027-02-01"},
                                   {"file": "src/B.cs", "line": 1, "rule": "use_ecb_mode", "message": "z"}])
    v = A.aggregate(d, cfg, "pr-gate", "pull_request", {}, now=NOW, repo_root=root, findings_dir=fd)
    ann = [u for u in v.upcoming_blocks if u["kind"] == "locked"]
    assert ann == [{"kind": "locked", "check_id": "PR-02-HX", "name": "Injection flaws (always blocks)", "date": "2027-02-01",
                    "days_left": 48, "findings": 2, "what": "findings", "owner": "[Security owner]"}]
    text = A.upcoming_text(ann[0])
    assert text.startswith("In 48 days (2027-02-01) PR-02-HX") and "2 findings" in text and "locked-findings" in text
    body = prcomment.render(json.loads(v.to_json()), prcomment.Hints.load(HARNESS / "config" / "fix-hints.yml"), prcomment.Context())
    assert "**Blocks soon:** In 48 days (2027-02-01) PR-02-HX" in body


# --------------------------------------------------------------------------- WF-01 / WF-02 split


def test_every_wf_rule_is_classified():
    # Every rule the guard can report (WF_RULES plus the dependabot sync) is in exactly one class.
    assert {r for r, _ in G.WF_RULES} | {"wf-dependabot-drift"} == G.WF_INTEGRITY_RULES | G.WF_HYGIENE_RULES
    assert not G.WF_INTEGRITY_RULES & G.WF_HYGIENE_RULES
    assert G.WF_HYGIENE_RULES == {"wf-timeout", "wf-top-permissions", "wf-persist-credentials", "wf-action-unpinned",
                                  "wf-docker-unpinned", "wf-reusable-unpinned", "wf-dependabot-drift",
                                  "wf-expression-injection"}   # 4.0.0 (G-2)
    assert {"wf-verdict-continue-on-error", "wf-verdict-template", "wf-verdict-if", "wf-verdict-needs", "wf-verdict-output",
            "wf-verdict-duplicate", "wf-verdict-placement", "wf-verdict-name-expression", "wf-pull-request-target",
            "wf-harness-ref", "wf-harness-source", "wf-harness-image", "wf-harness-missing", "wf-runner",
            "wf-secrets-on-pr", "wf-yaml", "wf-check-write", "wf-settings-dir", "wf-skip-ci-marker",
            # 4.0.0 (W1): the pin's channel and release, and the self-improvement workflow's rules.
            "wf-harness-channel", "wf-harness-release", "wf-si-switch", "wf-si-untrusted", "wf-si-ai-credential",
            "wf-si-write-secret", "wf-si-write-scope", "wf-si-prt-split",
            # 4.0.0-beta.5 (FR12-3): a harness pin older than the base commit's.
            "wf-harness-downgrade", "wf-pin-check-caller",
            # 4.0.0-beta.5: reserved check names, the integrity jobs of a product caller.
            "wf-reserved-name", "wf-companion-caller", "wf-registry"} == G.WF_INTEGRITY_RULES


DEPLOY = """name: deploy
on: { push: { branches: [main] } }
permissions: {}
jobs:
  deploy:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
"""
PRT = """name: prt
on: pull_request_target
permissions: {}
jobs:
  x:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - run: "true"
"""


def test_split_hygiene_and_integrity():
    o = G.workflow_hardening({".github/workflows/deploy.yml": DEPLOY, ".github/workflows/prt.yml": PRT})
    outs = G.split_workflow_outcome(o)
    assert outs["WF-01"].status == "FAIL" and {f["rule"] for f in outs["WF-01"].findings} == {"wf-pull-request-target"}
    assert outs["WF-02"].status == "FAIL"
    assert {f["rule"] for f in outs["WF-02"].findings} == {"wf-timeout", "wf-action-unpinned", "wf-persist-credentials"}
    assert outs["WF-02"].new_findings == 3


def test_wf02_baseline_makes_existing_findings_backlog_and_new_ones_new():
    o = G.workflow_hardening({".github/workflows/deploy.yml": DEPLOY})
    base = set(G.wf_baseline(o)["findings"])
    assert all(k.startswith(".github/workflows/deploy.yml: deploy: ") for k in base)   # file and job, no line number
    assert ".github/workflows/deploy.yml: deploy: no timeout-minutes" in base
    outs = G.split_workflow_outcome(o, base)
    assert outs["WF-02"].status == "FAIL" and outs["WF-02"].reason == "backlog_only"
    assert outs["WF-02"].new_findings == 0 and outs["WF-02"].backlog_findings == 3
    assert outs["WF-01"].status == "PASS"
    # A new problem in the same workflow is not covered.
    o2 = G.workflow_hardening({".github/workflows/deploy.yml": DEPLOY.replace("permissions: {}\n", "")})
    outs2 = G.split_workflow_outcome(o2, base)
    assert outs2["WF-02"].new_findings == 1 and outs2["WF-02"].backlog_findings == 3


def test_wf01_integrity_is_never_baselined():
    o = G.workflow_hardening({".github/workflows/prt.yml": PRT})
    base = {G.wf_baseline_key(f) for f in o.findings}
    assert G.split_workflow_outcome(o, base)["WF-01"].new_findings == 1


def test_dependabot_drift_is_wf02():
    o = G.with_dependabot_sync(G.workflow_hardening({".github/workflows/deploy.yml": DEPLOY.replace("@v4", "@" + "a" * 40)
                                                     .replace("    steps:", "    timeout-minutes: 5\n    steps:")
                                                     .replace("actions/checkout@" + "a" * 40, "actions/checkout@" + "a" * 40 + "\n        with: { persist-credentials: false }")}),
                               ["nuget: schedule.interval is weekly, updates.yml says daily"])
    outs = G.split_workflow_outcome(o)
    assert outs["WF-01"].status == "PASS"
    assert outs["WF-02"].reason == "dependabot_config_drift" and outs["WF-02"].new_findings == 1


def test_split_keeps_error_for_both():
    o = S.Outcome("ERROR", "harness_error", detail="x")
    outs = G.split_workflow_outcome(o)
    assert outs["WF-01"].status == outs["WF-02"].status == "ERROR"


def test_unknown_problem_is_integrity():
    o = S.Outcome("FAIL", "workflow_hardening", 0, 1, new_findings=1, findings=[{"file": "x", "line": None, "message": "new kind"}])
    assert G.split_workflow_outcome(o)["WF-01"].new_findings == 1


def test_registry_and_workflow_carry_wf02():
    reg = P.load_registry(HARNESS / "config" / "checks.yml")
    assert reg.owners("pr-gate")["WF-02"] == "policy"
    wf = (HARNESS.parent / ".github" / "workflows" / "pr-gate.yml").read_text()
    assert "--check WF-01 --check WF-02" in wf
    assert prcomment.CHECK_JOB["WF-02"] == prcomment.CHECK_JOB["WF-01"]
    hints = prcomment.Hints.load(HARNESS / "config" / "fix-hints.yml")
    assert hints.find("WF-02").level == "check" and hints.find("WF-02", rule="wf-timeout").level == "rule"


# --------------------------------------------------------------------------- the command line


def _cli(args, repo: Path, settings: Path):
    env = {**os.environ, "PYTHONPATH": str(HARNESS / "lib"), "HARNESS_REPO_ROOT": str(repo),
           "HARNESS_SETTINGS_DIR": str(settings), "HARNESS_HOME": str(HARNESS)}
    return subprocess.run([sys.executable, "-m", "harnesslib", *args], capture_output=True, text=True, env=env, cwd=repo)


def test_locked_findings_prints_entries_that_validate(tmp_path):
    repo = tmp_path / "app"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "A.cs").write_text("class A {\n  db.ExecuteSqlRaw(\"x\" + n);\n}\n")
    settings = repo / ".harness"
    settings.mkdir()
    (settings / "rollout.yml").write_text((HARNESS / "templates" / "settings" / "rollout.yml").read_text())
    rep = _report(repo, [_hit(SQLI), _hit("csharp.dotnet.security.use_ecb_mode.use_ecb_mode")])
    p = _cli(["locked-findings", str(rep)], repo, settings)
    assert p.returncode == 0, p.stderr
    assert "csharp-sqli" in p.stdout and "use_ecb_mode" not in p.stdout and "ExecuteSqlRaw" not in p.stdout
    entries = yaml.safe_load("suppressions:\n" + "\n".join(l for l in p.stdout.splitlines() if not l.startswith("#")))
    e = entries["suppressions"][0]
    assert e["finding"] == S.finding_fingerprint(_hit(SQLI), S.read_repo_file(repo)) and e["check"] == "PR-02-HX"
    # Filled in, the entry is valid.
    e.update(reason="internal tool, input is an enum", compensating_control="only admins reach it")
    f = tmp_path / "s.yml"
    f.write_text(yaml.safe_dump({"suppressions": [e]}))
    assert not P.load_suppressions(f, P.to_date(e["created"], "c")).errors


def test_wf_baseline_command_writes_keys(tmp_path):
    repo = tmp_path / "app"
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "deploy.yml").write_text(DEPLOY)
    settings = repo / ".harness"
    settings.mkdir()
    out = repo / ".harness" / "baselines" / "workflows.baseline.json"
    p = _cli(["wf-baseline", "--out", str(out)], repo, settings)
    assert p.returncode == 0, p.stderr
    keys = json.loads(out.read_text())["findings"]
    assert ".github/workflows/deploy.yml: deploy: no timeout-minutes" in keys


# --------------------------------------------------------------------------- review fixes


SECRET_PR = """name: x
on: pull_request
permissions: {}
jobs:
  build:
    runs-on: self-hosted
    timeout-minutes: 5
    steps:
      - run: echo ${{ secrets.TOKEN }}
"""


@pytest.mark.parametrize("name", [".github/workflows/a no timeout-minutes.yml", ".github/workflows/is not pinned to a full commit SHA.yml",
                                  ".github/workflows/top-level permissions must be.yml"])
def test_rule_id_is_not_read_from_the_message_text(name):
    """A file name holding a hygiene rule's phrase must not relabel integrity problems as WF-02."""
    o = G.workflow_hardening({name: SECRET_PR})
    outs = G.split_workflow_outcome(o)
    rules = {f["rule"] for f in outs["WF-01"].findings}
    assert {"wf-secrets-on-pr", "wf-runner"} <= rules and outs["WF-01"].status == "FAIL"
    assert not {"wf-secrets-on-pr", "wf-runner"} & {f.get("rule") for f in outs["WF-02"].findings}


def test_invalid_yaml_in_an_odd_file_name_is_integrity():
    o = G.workflow_hardening({".github/workflows/x no timeout-minutes.yml": "jobs: [\n"})
    assert {f["rule"] for f in G.split_workflow_outcome(o)["WF-01"].findings} == {"wf-yaml"}


def test_hygiene_problem_in_a_path_with_spaces_is_integrity():
    o = G.workflow_hardening({".github/workflows/my deploy.yml": DEPLOY})
    outs = G.split_workflow_outcome(o, {G.wf_baseline_key(f) for f in o.findings})
    assert outs["WF-02"].status == "PASS" and outs["WF-01"].new_findings == 3
    assert G.wf_baseline(o)["findings"] == []


def test_plain_string_problem_has_no_rule_and_is_integrity():
    o = S.Outcome("FAIL", "x", 0, 1, new_findings=1, findings=G._findings([".github/workflows/a.yml:j: no timeout-minutes"]))
    assert G.split_workflow_outcome(o)["WF-01"].new_findings == 1


@pytest.mark.parametrize("offset", [-87600, -13, 15, "x"])
def test_timezone_offset_must_be_a_real_utc_offset(tmp_path, offset):
    f = tmp_path / "rollout.yml"
    f.write_text(yaml.safe_dump({"timezone_offset_hours": offset, "default": "block", "gates": {}}))
    with pytest.raises(P.PolicyError, match="timezone_offset_hours"):
        P.load_rollout(f)


@pytest.mark.parametrize("offset", [-12, 0, 2, 14])
def test_timezone_offset_in_range(tmp_path, offset):
    f = tmp_path / "rollout.yml"
    f.write_text(yaml.safe_dump({"timezone_offset_hours": offset, "default": "block", "gates": {}}))
    assert P.load_rollout(f).offset_hours == offset


def test_workflows_baseline_expiry_at_most_90_days(tmp_path):
    (tmp_path / "w.json").write_text("{}")
    far = {"baselines": {"workflows": {"file": "w.json", "expires": "2027-06-01"}}}
    near = {"baselines": {"workflows": {"file": "w.json", "expires": "2027-03-01"}}}
    assert any("90 days" in e for e in P.check_baselines(far, TODAY, tmp_path))
    assert P.check_baselines(near, TODAY, tmp_path) == []
    # 3.3.1 (G7): the Checkov and Semgrep baselines are capped too.
    assert P.check_baselines({"baselines": {"semgrep": {"file": "w.json", "expires": "2027-06-01"}}}, TODAY, tmp_path)


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def test_wf02_baseline_is_read_from_the_base_commit(tmp_path):
    repo = tmp_path / "app"
    (repo / ".github" / "workflows").mkdir(parents=True)
    settings = repo / ".harness"
    (settings / "baselines").mkdir(parents=True)
    (settings / "rollout.yml").write_text(yaml.safe_dump({"default": "block", "gates": {}}))
    (repo / ".github" / "workflows" / "ok.yml").write_text(DEPLOY.replace("deploy", "ok").replace("    steps:", "    timeout-minutes: 5\n    steps:")
                                                          .replace("actions/checkout@v4", "actions/checkout@" + "a" * 40 + "\n        with: { persist-credentials: false }"))
    _git(repo, "init", "-q"); _git(repo, "add", "-A"); _git(repo, "-c", "user.name=t", "-c", "user.email=t@x.invalid", "commit", "-qm", "base")
    base = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    # The pull request adds a hygiene problem AND a baseline covering it.
    (repo / ".github" / "workflows" / "deploy.yml").write_text(DEPLOY)
    (settings / "baselines" / "workflows.baseline.json").write_text(json.dumps(
        {"findings": G.wf_baseline(G.workflow_hardening({".github/workflows/deploy.yml": DEPLOY}))["findings"]}))
    (settings / "rollout.yml").write_text(yaml.safe_dump({"default": "block", "gates": {}, "baselines": {
        "workflows": {"file": ".harness/baselines/workflows.baseline.json", "expires": "2027-02-01"}}}))
    _git(repo, "add", "-A"); _git(repo, "-c", "user.name=t", "-c", "user.email=t@x.invalid", "commit", "-qm", "pr")
    res = tmp_path / "res"

    def wf02(*extra):
        env = {**os.environ, "PYTHONPATH": str(HARNESS / "lib"), "HARNESS_REPO_ROOT": str(repo), "HARNESS_SETTINGS_DIR": str(settings),
               "HARNESS_HOME": str(HARNESS), "HARNESS_RESULTS_DIR": str(res), "HARNESS_FINDINGS_DIR": str(tmp_path / "f")}
        p = subprocess.run([sys.executable, "-m", "harnesslib", "wf-guard", *extra], capture_output=True, text=True, env=env, cwd=repo)
        assert p.returncode == 0, p.stderr
        return next(l for l in p.stdout.splitlines() if l.startswith("WF-02:"))
    # (plus one new finding throughout: this test repo has no .github/dependabot.yml)
    assert "new=1 backlog=3" in wf02()                        # a push reads the checkout
    assert "new=4 backlog=0" in wf02("--base-ref", base)      # a pull request cannot baseline itself


def test_suppression_created_in_the_future_is_an_error(tmp_path):
    s = _sup(tmp_path, created="2026-12-20", expires="2027-01-05")
    assert s.errors and "in the future" in s.errors[0] and not s.active
    f = tmp_path / "s2.yml"
    f.write_text(yaml.safe_dump({"suppressions": [{"id": "X", "check": "PR-07", "finding": "CKV_AZURE_1", "severity": "low",
                                                    "reason": "r", "owner": "o", "created": "2027-01-01", "expires": "2027-02-01"}]}))
    assert "in the future" in P.load_suppressions(f, TODAY).errors[0]


@pytest.mark.parametrize("approver", ["[dev lead]", "  [Dev lead]  ", "[DEV LEAD]"])
def test_approver_compared_after_strip_and_casefold(tmp_path, approver):
    s = _sup(tmp_path, approved_by=approver)
    assert any("approver must not be the owner" in e for e in s.errors)


@pytest.mark.parametrize("field", ["approved_by", "compensating_control"])
def test_whitespace_only_fields_are_missing(tmp_path, field):
    s = _sup(tmp_path, **{field: "   "})
    assert s.errors and field in s.errors[0]


def test_identical_sink_lines_get_different_fingerprints(tmp_path):
    (tmp_path / "src").mkdir()
    line = '  db.ExecuteSqlRaw("x" + n);'
    (tmp_path / "src" / "A.cs").write_text(f"class A {{\n{line}\n  other();\n{line}\n}}\n")
    rd = S.read_repo_file(tmp_path)
    f1, f2 = S.finding_fingerprint(_hit(SQLI, line=2), rd), S.finding_fingerprint(_hit(SQLI, line=4), rd)
    assert f1 != f2 and f1 == S.fingerprint("csharp-sqli", "src/A.cs", line)   # first copy keeps the plain fingerprint
    # Unrelated edits (a line inserted above both) keep both fingerprints.
    (tmp_path / "src" / "A.cs").write_text(f"// header\nclass A {{\n{line}\n  other();\n  more();\n{line}\n}}\n")
    assert S.finding_fingerprint(_hit(SQLI, line=3), rd) == f1 and S.finding_fingerprint(_hit(SQLI, line=6), rd) == f2
    # A suppression for the first copy does not cover the second.
    rep = _report(tmp_path, [_hit(SQLI, line=3), _hit(SQLI, line=6)])
    out = S.parse_semgrep(rep, False, set(), set(), locked=_locked(), today=date(2027, 2, 1), read_source=rd, suppressed={f1: "EX-1"})
    assert out["PR-02-HX"].new_findings == 1


def test_full_scan_caller_passes_wf01_and_wf02():
    tpl = HARNESS / "templates" / "caller"
    sha, src = "0123456789abcdef0123456789abcdef01234567", "example-owner/dotnet-azure-security-harness"
    files = {f".github/workflows/{f.name}": f.read_text().replace("OWNER/HARNESS", "example-owner/dotnet-azure-security-harness").replace("CHANGE-ME-40-char-commit-sha", sha)
             for f in sorted(tpl.glob("*.yml"))}
    assert ".github/workflows/full-scan.yml" in files
    verdict = yaml.safe_load((tpl / "pr-gate.yml").read_text())["jobs"]["verdict"]
    outs = G.split_workflow_outcome(G.workflow_hardening(files, harness_source=src, verdict_template=verdict))
    assert outs["WF-01"].status == "PASS" and outs["WF-02"].status == "PASS", (outs["WF-01"].detail, outs["WF-02"].detail)
    # A full-scan call to another repo or a branch is still refused.
    bad = dict(files)
    bad[".github/workflows/full-scan.yml"] = bad[".github/workflows/full-scan.yml"].replace(f"@{sha}", "@main")
    assert any(f["rule"] == "wf-harness-ref" for f in G.split_workflow_outcome(
        G.workflow_hardening(bad, harness_source=src, verdict_template=verdict))["WF-01"].findings)
    other = dict(files)
    other[".github/workflows/full-scan.yml"] = other[".github/workflows/full-scan.yml"].replace(src, "someone/fork")
    assert any(f["rule"] == "wf-harness-source" for f in G.split_workflow_outcome(
        G.workflow_hardening(other, harness_source=src, verdict_template=verdict))["WF-01"].findings)


def test_each_refused_value_fits_one_report_cell(tmp_path):
    """The report and the comment cut a line at 300 characters: every problem, fix included, fits."""
    gates = {cid: {"mode": "block-new", "backlog_blocks_from": "2027-01-11"} for cid in P.LOCKED - P.NEVER_WARN_ONLY}
    gates.update({cid: {"mode": "warn-until:2099-12-31", "note": "x"} for cid in P.NEW_ALWAYS_BLOCKS | {"PR-02", "PR-04"}})
    gates["EST-07"] = {"mode": "warn", "note": "x"}
    with pytest.raises(P.RolloutError) as exc:
        rollout(tmp_path, gates, default="block-new")
    assert len(exc.value.problems) == len(gates) + 1
    for line in exc.value.problems:
        assert len(line) <= 300, line


# --------------------------------------------------------------------------- 3.3.1 group A1 (G7, G10, R2-331-5)


@pytest.mark.parametrize("cid", ["PR-07", "PR-02", "PR-01-CA", "PR-05", "WF-02", "HX-VERSIONS", "GH-ACCESS"])
def test_backlog_blocks_from_beyond_90_days_is_refused(tmp_path, cid):
    """G7: block-new with a far backlog date is a permanent warn on backlog; capped like warn-until."""
    cap = (TODAY + timedelta(days=90)).isoformat()
    g = P.Gate(cid, "block-new", backlog_blocks_from=date(2099, 1, 1))
    assert P.gate_problem(g, TODAY)
    msg = refused(tmp_path, {cid: {"mode": "block-new", "backlog_blocks_from": "2099-01-01"}})
    assert f"{cid}: asks block-new with backlog_blocks_from 2099-01-01" in msg
    assert f"backlog_blocks_from: {cap}" in msg and "at most 90 days ahead" in msg


def test_backlog_blocks_from_exactly_90_days_or_in_the_past_is_accepted(tmp_path):
    cap = TODAY + timedelta(days=90)
    assert rollout(tmp_path, {"PR-07": {"mode": "block-new", "backlog_blocks_from": cap.isoformat()}}).gate(
        "PR-07").backlog_blocks_from == cap
    assert "PR-07" in refused(tmp_path, {"PR-07": {"mode": "block-new",
                                                   "backlog_blocks_from": (cap + timedelta(days=1)).isoformat()}})
    g = rollout(tmp_path, {"PR-07": {"mode": "block-new", "backlog_blocks_from": "2026-01-01"}}).gate("PR-07")
    assert g.decide("FAIL", 0, 3, TODAY) == "block"


@pytest.mark.parametrize("cid", ["PR-09", "WF-02", "GH-ACCESS", "HX-VERSIONS"])
def test_block_new_without_a_date_still_loads(tmp_path, cid):
    """G7 caps the date, it does not demand one: these run block-new with no date on purpose."""
    g = rollout(tmp_path, {cid: {"mode": "block-new", "note": "x"}}).gate(cid)
    assert g.kind == "block-new" and g.backlog_blocks_from is None


@pytest.mark.parametrize("name", ["checkov", "semgrep", "workflows"])
def test_every_baseline_expiry_at_most_90_days(tmp_path, name):
    (tmp_path / "b.json").write_text("{}")
    far = {"baselines": {name: {"file": "b.json", "expires": "2099-01-01"}}}
    near = {"baselines": {name: {"file": "b.json", "expires": "2027-03-01"}}}
    assert any("more than 90 days ahead" in e for e in P.check_baselines(far, TODAY, tmp_path))
    assert P.check_baselines(near, TODAY, tmp_path) == []


@pytest.mark.parametrize("cid", ["GH-ACCESS", "EST-06", "EST-07"])
@pytest.mark.parametrize("mode", ["warn-until:2027-01-10", "warn"])
def test_access_and_alert_checks_can_never_warn(tmp_path, cid, mode):
    """R2-331-5, decision 6: a WARN outcome on the nightly is never sent, so rollout.yml cannot mute these."""
    assert P.gate_problem(P.Gate(cid, mode.split(":")[0], until=date(2027, 1, 10) if ":" in mode else None,
                                 note="x"), TODAY)
    msg = refused(tmp_path, {cid: {"mode": mode, "note": "x"}})
    assert f"{cid}: asks {mode.split(' ')[0]}" in msg


@pytest.mark.parametrize("cid", ["EST-06", "EST-07"])
def test_est06_est07_are_locked(tmp_path, cid):
    assert cid in P.LOCKED
    assert f"{cid} always blocks" in refused(tmp_path, {cid: "block-new"})
    assert rollout(tmp_path, {cid: "block"}).gate(cid).kind == "block"


def test_gh_access_new_entries_always_block_and_the_fix_names_accepted_access(tmp_path):
    assert "GH-ACCESS" in P.NEW_ALWAYS_BLOCKS
    msg = refused(tmp_path, {"GH-ACCESS": {"mode": "warn-until:2027-01-10", "note": "x"}})
    assert "new findings always block for GH-ACCESS" in msg and "accepted-access.yml" in msg
    g = rollout(tmp_path, {}).gate("GH-ACCESS")
    assert g.kind == "block-new" and g.decide("FAIL", 1, 0, TODAY) == "block"


def test_owners_yml_that_is_not_a_mapping_blocks_hx_policy(tmp_path):
    """G10: an unreadable owners.yml is a settings error decided with the verdict, never PASS with errors."""
    root, cfg = _config(tmp_path, {})
    (cfg / "owners.yml").write_text(yaml.safe_dump({"owners": ["@a", "@b"]}))
    v = A.aggregate(_results(tmp_path), cfg, "pr-gate", "pull_request", {}, now=NOW, repo_root=root)
    rows = {r.check_id: r for r in v.rows}
    assert rows["HX-POLICY"].outcome == "BLOCK" and "owners.yml" in rows["HX-POLICY"].reason
    assert v.overall == "FAIL" and v.exit_code == A.EXIT_FAIL
    assert not any("owners.yml" in e for e in v.errors) and "HX-RESULTS" not in rows


def test_owners_yml_still_maps_role_names(tmp_path):
    root, cfg = _config(tmp_path, {})
    (cfg / "owners.yml").write_text(yaml.safe_dump({"owners": {"[Dev lead]": "@octo"}}))
    v = A.aggregate(_results(tmp_path), cfg, "pr-gate", "pull_request", {}, now=NOW, repo_root=root)
    assert v.overall == "PASS" and {r.check_id: r.owner for r in v.rows}["WF-02"] == "@octo"
