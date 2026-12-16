"""3.3.1 group Z: a removed unit test project reports unit_test_project_removed, not the
no_unit_tests_found that the removal itself caused."""
from harnesslib import __main__ as M
from harnesslib import scanners


def _no_tests(kind):
    return scanners.Outcome("FAIL", f"no_{kind}_tests_found", 0, 1, new_findings=1,
                            detail="the solution has no test project other than the security tests "
                                   "(app.yml require_unit_tests: true)")


def test_removed_unit_project_names_the_removal():
    o = M._with_removed(_no_tests("unit"), "unit", ["Fixture.Tests"], [])
    assert (o.status, o.reason) == ("FAIL", "unit_test_project_removed")
    assert "Fixture.Tests" in o.detail and "require_unit_tests" not in o.detail
    assert [f["rule"] for f in o.findings] == ["unit_test_project_removed"]


def test_removed_security_project_names_the_removal():
    o = M._with_removed(_no_tests("security"), "security", ["Fixture.SecurityTests"], [])
    assert (o.status, o.reason) == ("FAIL", "security_test_removed")
    assert "require_unit_tests" not in o.detail


def test_other_earlier_failure_is_kept_in_the_detail():
    failed = scanners.Outcome("FAIL", "tests_failed", 1, 2, new_findings=1, detail="1 test failed")
    o = M._with_removed(failed, "unit", ["Fixture.Tests"], [])
    assert o.reason == "unit_test_project_removed" and "1 test failed" in o.detail


def test_nothing_removed_leaves_the_outcome_alone():
    o = _no_tests("unit")
    assert M._with_removed(o, "unit", [], []) is o
