from datetime import date, datetime, timezone

import pytest

from harnesslib import policy as P
from harnesslib import result as R


# ---------------------------------------------------------------- result-file contract


def test_start_writes_infra_check_started(tmp_path):
    p = R.start(tmp_path, "PR-06")
    r = R.read(p)
    assert (r.status, r.reason, r.passed, r.total) == ("INFRA", "check_started", 0, 0)


def test_pass_refused_unless_passed_equals_total(tmp_path):
    assert R.finish(tmp_path, "X", "PASS", "ok", 3, 4).status == "FAIL"
    assert R.finish(tmp_path, "X", "PASS", "ok", 0, 0).reason == "pass_refused_total_zero"
    assert R.finish(tmp_path, "X", "PASS", "ok", 4, 4).status == "PASS"


def test_probe_run_never_passes(tmp_path, monkeypatch):
    monkeypatch.setenv("HARNESS_PROBE", "true")
    r = R.finish(tmp_path, "X", "PASS", "ok", 1, 1)
    assert (r.status, r.label) == ("INFRA", "PROBE")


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
    # 22:30 UTC on the 10th is 00:30 SAST on the 11th: the gate already blocks.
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
    reason: r
    owner: "[Dev lead]"
    approved_by: "[Security owner]"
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
    long = ENTRY.format(exp="2027-03-31") + "    severity: high\n    created: 2026-12-14\n"
    assert "at most 30 days" in P.load_suppressions(_sup(tmp_path, long), date(2027, 1, 1)).errors[0]


def test_shipped_suppressions_are_valid_today(config_dir):
    out = P.load_suppressions(config_dir / "suppressions.yml", date(2026, 12, 14))
    assert out.errors == []
    assert sum(1 for s in out.active if s.nuget_advisory_url) == 3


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
