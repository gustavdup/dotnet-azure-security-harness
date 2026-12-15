"""3.3: the example security tests have plain names; fix-hints.yml keeps the old T01-T04 keys until 3.4."""
import re
from pathlib import Path

from harnesslib import prcomment as PC

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "examples" / "security-tests"
FIXTURE = ROOT / "fixture-app" / "test" / "Fixture.SecurityTests"
OLD_NEW = [
    ("T01_UnauthenticatedRejectionTests.T01_every_remote_method_requires_authorisation_unless_allowlisted",
     "UnauthenticatedRejectionTests.every_remote_method_requires_authorisation_unless_allowlisted"),
    ("T02_TenantIsolationTests.T02_tenant_A_GetAll_does_not_return_tenant_B_users",
     "TenantIsolationTests.tenant_A_GetAll_does_not_return_tenant_B_users"),
    ("T03_ConfigGuardTests.T03a_no_committed_appsettings_has_a_jwt_security_key",
     "ConfigGuardTests.no_committed_appsettings_has_a_jwt_security_key"),
    ("T04_ProductionExposureTests.T04_production_host_is_up", "ProductionExposureTests.production_host_is_up"),
    ("T04_ProductionExposureTests.T04_swagger_is_not_mapped_in_production", "ProductionExposureTests.swagger_is_not_mapped_in_production"),
]


def _hints():
    return PC.Hints.load(ROOT / "harness" / "config" / "fix-hints.yml")


def test_no_t0x_prefix_in_example_and_fixture_tests():
    for folder in (EXAMPLES, FIXTURE):
        for f in folder.glob("*.cs"):
            assert not re.match(r"T0\d", f.name), f
            assert not re.search(r"\bT0[1-4][a-z]?_\w", f.read_text()), f


def test_old_and_new_test_names_get_the_same_fix_hint():
    h = _hints()
    for old, new in OLD_NEW:
        a, b = h.find("PR-06-SEC", "tests_failed", test=old), h.find("PR-06-SEC", "tests_failed", test=new)
        assert a.fix and a.fix == b.fix, (old, new, a, b)
        assert b.key and not b.key.startswith("T0"), b.key
    assert h.find("PR-06-SEC", "tests_failed", test="ProductionExposureTests.production_host_is_up").fix.startswith(
        "The web host did not start in Production")


def test_the_gitleaks_allowlist_names_the_renamed_config_test():
    toml = (ROOT / "harness" / "github" / "pr-gate" / "PR-04-gitleaks" / "gitleaks.toml").read_text()
    assert "examples/security-tests/ConfigGuardTests\\.cs$" in toml and "T03_ConfigGuardTests" not in toml
    assert (EXAMPLES / "ConfigGuardTests.cs").exists()
