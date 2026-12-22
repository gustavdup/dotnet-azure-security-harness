from pathlib import Path
from datetime import date, datetime, timezone

import pytest

from harnesslib import policy as P
from harnesslib import result as R


# ---------------------------------------------------------------- result-file contract


def test_start_writes_error_check_started(tmp_path):
    p = R.start(tmp_path, "PR-06")
    r = R.read(p)
    assert (r.status, r.reason, r.passed, r.total) == ("ERROR", "check_started", 0, 0)


def test_pass_refused_unless_passed_equals_total(tmp_path):
    assert R.finish(tmp_path, "X", "PASS", "ok", 3, 4).status == "FAIL"
    assert R.finish(tmp_path, "X", "PASS", "ok", 0, 0).reason == "pass_refused_total_zero"
    assert R.finish(tmp_path, "X", "PASS", "ok", 4, 4).status == "PASS"


def test_probe_run_never_passes(tmp_path, monkeypatch):
    monkeypatch.setenv("HARNESS_PROBE", "true")
    r = R.finish(tmp_path, "X", "PASS", "ok", 1, 1)
    assert (r.status, r.label) == ("ERROR", "PROBE")


def test_not_configured_is_not_run(tmp_path):
    r = R.not_configured(tmp_path, "EST-04")
    assert r.status == "NOT_RUN" and r.not_configured
    assert R.read(R.path_for(tmp_path, "EST-04")).not_configured


def test_run_id_and_commit_from_env(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_RUN_ID", "42")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    monkeypatch.setenv("GITHUB_SHA", "abc")
    r = R.read(R.start(tmp_path, "X"))
    assert (r.run_id, r.commit) == ("42-2", "abc")


def test_parse_rejects_bad_files():
    with pytest.raises(R.ContractError):
        R.parse("STATUS=PASS\n")
    with pytest.raises(R.ContractError):
        R.parse("CHECK_ID=X\nSTATUS=GREEN\n")
    with pytest.raises(R.ContractError):
        R.parse("CHECK_ID=../etc\nSTATUS=PASS\n")


def test_newlines_in_detail_cannot_inject_keys(tmp_path):
    R.finish(tmp_path, "X", "FAIL", "bad", 0, 1, detail="a\nSTATUS=PASS")
    assert R.read(R.path_for(tmp_path, "X")).status == "FAIL"


def test_read_dir_reports_duplicates(tmp_path):
    R.finish(tmp_path / "a", "X", "PASS", "ok", 1, 1)
    R.finish(tmp_path / "b", "X", "PASS", "ok", 1, 1)
    res, errors = R.read_dir(tmp_path)
    assert "X" in res and any("duplicate" in e for e in errors)


# ---------------------------------------------------------------- rollout


def test_warn_until_flips_on_the_date_itself():
    g = P.parse_mode("PR-01-CA", "warn-until:2027-01-11")
    assert g.decide("FAIL", 1, 0, date(2027, 1, 10)) == "warn"
    assert g.decide("FAIL", 1, 0, date(2027, 1, 11)) == "block"
    assert g.days_left(date(2027, 1, 1)) == 10


def test_today_is_sast_not_utc():
    # 22:30 UTC on the 10th is 00:30 local time on the 11th: the gate already blocks.
    now = datetime(2027, 1, 10, 22, 30, tzinfo=timezone.utc)
    assert P.today_local(2, now) == date(2027, 1, 11)
    assert P.today_local(2, datetime(2027, 1, 10, 21, 59, tzinfo=timezone.utc)) == date(2027, 1, 10)


def test_block_new_semantics():
    g = P.parse_mode("PR-02", {"mode": "block-new", "backlog_blocks_from": "2027-01-11"})
    d = date(2027, 1, 1)
    assert g.decide("FAIL", 1, 5, d) == "block"      # new findings always block
    assert g.decide("FAIL", 0, 5, d) == "warn"       # backlog only warns before the date
    assert g.decide("FAIL", 0, 5, date(2027, 1, 11)) == "block"
    assert g.decide("FAIL", 0, 0, d) == "block"      # cannot attribute: block


def test_bad_mode_is_config_error():
    with pytest.raises(P.PolicyError):
        P.parse_mode("X", "warn-until:2027-02-30")
    with pytest.raises(P.PolicyError):
        P.parse_mode("X", "sometimes")
    with pytest.raises(P.PolicyError):
        P.parse_mode("X", {"mode": "block", "backlog_blocks_from": "2027-01-01"})


def test_shipped_rollout_loads(config_dir):
    r = P.load_rollout(config_dir / "rollout.yml")
    assert r.gate("PR-04").kind == "block"
    assert r.gate("UNLISTED").kind == "block"


# ---------------------------------------------------------------- suppressions


def _sup(tmp_path, body):
    p = tmp_path / "s.yml"
    p.write_text("suppressions:\n" + body)
    return p


ENTRY = """  - id: EX-1
    check: PR-01
    finding: GHSA-x
    nuget_advisory_url: https://github.com/advisories/GHSA-x
    reason: r
    owner: "[Dev lead]"
    approved_by: "[Security owner]"
    severity: medium
    created: 2026-12-01
    expires: {exp}
"""


def test_suppression_expiry_fails(tmp_path):
    p = _sup(tmp_path, ENTRY.format(exp="2027-01-13"))
    assert P.load_suppressions(p, date(2027, 1, 13)).errors == []          # last valid day
    out = P.load_suppressions(p, date(2027, 1, 14))
    assert out.errors and "expired" in out.errors[0] and not out.active


def test_suppression_expiring_soon(tmp_path):
    out = P.load_suppressions(_sup(tmp_path, ENTRY.format(exp="2027-01-13")), date(2027, 1, 1))
    assert out.expiring_soon[0]["days_left"] == 12


def test_suppression_rules(tmp_path):
    missing = P.load_suppressions(_sup(tmp_path, "  - id: EX-2\n    check: PR-01\n"), date(2027, 1, 1))
    assert "missing" in missing.errors[0]
    secret = P.load_suppressions(_sup(tmp_path, ENTRY.format(exp="2027-01-13").replace("PR-01", "PR-04")), date(2027, 1, 1))
    assert "never excepted" in secret.errors[0]
    same = P.load_suppressions(_sup(tmp_path, ENTRY.format(exp="2027-01-13").replace('"[Security owner]"', '"[Dev lead]"')), date(2027, 1, 1))
    assert "approver" in same.errors[0]
    long = ENTRY.format(exp="2027-03-31").replace("severity: medium", "severity: high")
    assert "at most 30 days" in P.load_suppressions(_sup(tmp_path, long), date(2027, 1, 1)).errors[0]


def test_suppression_caps_for_medium_and_low(tmp_path):
    """medium at most 90 days, low at most 180 (created to expires)."""
    ok_med = ENTRY.format(exp="2027-03-01")                                         # 90 days
    assert P.load_suppressions(_sup(tmp_path, ok_med), date(2027, 1, 1)).errors == []
    long_med = ENTRY.format(exp="2027-03-02")
    assert "at most 90 days" in P.load_suppressions(_sup(tmp_path, long_med), date(2027, 1, 1)).errors[0]
    ok_low = ENTRY.format(exp="2027-05-30").replace("severity: medium", "severity: low")  # 180 days
    assert P.load_suppressions(_sup(tmp_path, ok_low), date(2027, 1, 1)).errors == []
    long_low = ENTRY.format(exp="2027-05-31").replace("severity: medium", "severity: low")
    assert "at most 180 days" in P.load_suppressions(_sup(tmp_path, long_low), date(2027, 1, 1)).errors[0]


def test_approver_compare_is_by_text_not_by_person(tmp_path):
    """Documented limit (README#suppressions): role names that owners.yml maps to one person still pass."""
    assert P.load_suppressions(_sup(tmp_path, ENTRY.format(exp="2027-01-13")), date(2027, 1, 1)).errors == []


def test_suppression_needs_created_and_severity_so_the_caps_always_apply(tmp_path):
    no_dates = ENTRY.format(exp="2099-01-01").replace("    severity: medium\n", "").replace("    created: 2026-12-01\n", "")
    out = P.load_suppressions(_sup(tmp_path, no_dates), date(2027, 1, 1))
    assert out.errors and "missing severity, created" in out.errors[0] and not out.active
    odd = ENTRY.format(exp="2027-01-13").replace("severity: medium", "severity: urgent")
    assert "severity must be one of" in P.load_suppressions(_sup(tmp_path, odd), date(2027, 1, 1)).errors[0]
    crit = ENTRY.format(exp="2026-12-09").replace("severity: medium", "severity: critical")
    assert "at most 7 days" in P.load_suppressions(_sup(tmp_path, crit), date(2026, 12, 2)).errors[0]


def test_suppressions_for_checks_the_harness_never_applies_are_refused(tmp_path):
    # PR-04-KEYS takes one per allowlisted path (3.3.0 final A-07); PR-06 and PR-06-SEC one per allowed
    # test removal, with an approver (3.3.1, test_331_N_gateproof.py).
    # PR-02 takes one per finding by fingerprint since 4.0.0 (test_400_n4_policy.py).
    for check in ("WF-01", "HX-SUPPRESS", "PR-06-HX", "PR-02-XX"):
        out = P.load_suppressions(_sup(tmp_path, ENTRY.format(exp="2027-01-13").replace("check: PR-01", f"check: {check}")),
                                  date(2027, 1, 1))
        assert out.errors and "does not apply suppressions" in out.errors[0] and not out.active, check
    for check in ("PR-03", "PR-07", "EST-07"):
        out = P.load_suppressions(_sup(tmp_path, ENTRY.format(exp="2027-01-13").replace("check: PR-01", f"check: {check}")),
                                  date(2027, 1, 1))
        assert out.errors == [] and out.active, check


def test_nuget_suppression_without_the_advisory_url_is_refused(tmp_path):
    body = ENTRY.format(exp="2027-01-13").replace("    nuget_advisory_url: https://github.com/advisories/GHSA-x\n", "")
    out = P.load_suppressions(_sup(tmp_path, body), date(2027, 1, 1))
    assert out.errors and "nuget_advisory_url" in out.errors[0] and not out.active


def test_shipped_suppressions_are_empty_and_valid(config_dir):
    """The harness default and the product template ship no live exception (the 3.0.0 template
    carried three from the old sample app, which expired and blocked every product)."""
    for f in (config_dir / "suppressions.yml", Path(__file__).resolve().parents[1] / "templates" / "settings" / "suppressions.yml"):
        out = P.load_suppressions(f, date(2026, 12, 14))
        assert out.errors == [] and out.active == [], f


def test_secrets_key_files_and_the_audit_always_block_whatever_rollout_says(tmp_path):
    """3.3.0: a rollout.yml that tries to relax them is refused (a configuration error), not forced."""
    p = tmp_path / "r.yml"
    p.write_text("default: warn-until:2099-12-31\ngates:\n  PR-04: { mode: \"warn-until:2099-12-31\" }\n"
                 "  PR-04-KEYS: { mode: block-new }\n  HX-SUPPRESS: { mode: \"warn-until:2027-01-01\" }\n")
    with pytest.raises(P.PolicyError) as exc:
        P.load_rollout(p)
    for cid in ("default", "PR-04", "PR-04-KEYS", "HX-SUPPRESS"):
        assert f"{cid}: asks" in str(exc.value), cid
    p.write_text("default: block\ngates:\n  PR-02: { mode: block-new }\n")
    r = P.load_rollout(p)
    for cid in ("PR-04", "PR-04-KEYS", "HX-SUPPRESS"):
        assert r.gate(cid).decide("FAIL", 0, 3, date(2027, 1, 1)) == "block", cid


def test_registry_tiers_and_events(config_dir):
    reg = P.load_registry(config_dir / "checks.yml")
    off = {c.id for c in reg.expected("pr-gate", "pull_request", {"code_security": False})}
    on = {c.id for c in reg.expected("pr-gate", "pull_request", {"code_security": True})}
    push_on = {c.id for c in reg.expected("pr-gate", "push", {"code_security": True})}
    assert "PR-03" not in off and "PR-03" in on and "PR-03" not in push_on
    t = P.tiers_from_env({"HARNESS_CODE_SECURITY": "true"})
    assert (t["secret_protection"], t["code_security"]) == (False, True)


def test_warn_mode_never_blocks_and_needs_a_reason():
    g = P.parse_mode("PR-01-CA", {"mode": "warn", "note": "analyser noise we accept"})
    assert g.decide("FAIL", 5, 0, date(2099, 1, 1)) == "warn"
    assert g.in_warn_mode(date(2099, 1, 1)) and g.flip_date() is None and g.days_left(date(2027, 1, 1)) is None
    assert "never blocks" in g.mode_text
    try:
        P.parse_mode("PR-01-CA", "warn")
        raise AssertionError("warn without a note must be refused")
    except P.PolicyError as exc:
        assert "note" in str(exc)
    for secrets_check in ("PR-04", "PR-04-KEYS"):
        try:
            P.parse_mode(secrets_check, {"mode": "warn", "note": "x"})
            raise AssertionError("secrets checks must be able to block")
        except P.PolicyError as exc:
            assert "secrets" in str(exc)
