"""3.3.0 fix G item 8 (owner decision): a PR-05 suppression (one method callable without a login) may
last up to 365 days, whatever its severity. Every other check keeps its severity cap."""
from datetime import date

import pytest

from harnesslib import policy as P

TODAY = date(2027, 1, 1)


def _entry(check, finding, severity, expires):
    return f"""  - id: EX-1
    check: {check}
    finding: {finding}
    nuget_advisory_url: https://github.com/advisories/GHSA-x
    reason: r
    owner: "[Dev lead]"
    approved_by: "[Security owner]"
    severity: {severity}
    created: 2026-12-01
    expires: {expires}
"""


def _load(tmp_path, body):
    p = tmp_path / "s.yml"
    p.write_text("suppressions:\n" + body)
    return P.load_suppressions(p, TODAY)


@pytest.mark.parametrize("severity", ["critical", "high", "medium", "low"])
def test_pr05_may_last_365_days_whatever_the_severity(tmp_path, severity):
    s = _load(tmp_path, _entry("PR-05", "App.Orders.OrderAppService.GetPublic", severity, "2027-12-01"))
    assert s.errors == []


@pytest.mark.parametrize("severity", ["critical", "low"])
def test_pr05_past_365_days_is_refused(tmp_path, severity):
    s = _load(tmp_path, _entry("PR-05", "App.Orders.OrderAppService.GetPublic", severity, "2027-12-02"))
    assert len(s.errors) == 1 and "a PR-05 exception may last at most 365 days" in s.errors[0]


@pytest.mark.parametrize("check,finding,severity,expires,cap", [
    ("PR-01", "GHSA-x", "critical", "2026-12-09", 7),
    ("PR-01", "GHSA-x", "high", "2027-01-01", 30),
    ("PR-03", "GHSA-x", "medium", "2027-03-02", 90),
    ("PR-01-CA", "CA3001", "low", "2027-05-31", 180),
])
def test_other_checks_keep_their_severity_cap(tmp_path, check, finding, severity, expires, cap):
    s = _load(tmp_path, _entry(check, finding, severity, expires))
    assert any(f"a {severity} exception may last at most {cap} days" in e for e in s.errors), s.errors


def test_the_cap_lookup():
    assert P.max_life_days("PR-05", "critical") == 365
    assert P.max_life_days("PR-02-HX", "critical") == 7
    assert P.max_life_days("PR-01", "high") == 30
