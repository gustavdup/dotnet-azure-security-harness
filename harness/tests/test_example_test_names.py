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


def _examples_allowlist():
    import tomllib
    cfg = tomllib.loads((ROOT / "harness" / "github" / "pr-gate" / "PR-04-gitleaks" / "gitleaks.toml").read_text())
    out = []
    for rule in cfg.get("rules") or []:
        for al in rule.get("allowlists") or []:
            out += [(rule["id"], p) for p in al.get("paths") or [] if "examples/" in p]
    return out


def test_new_hint_keys_do_not_catch_other_tests_of_the_same_class_name():
    """The fixture (and a product repo) may use the example class names for different tests: those
    get the generic text (their own assertion message), never an example's fix."""
    h = _hints()
    others = ["ProductionExposureTests.production_sends_strict_transport_security",
              "ProductionExposureTests.an_unknown_path_in_production_answers_404_with_an_empty_body",
              "UnauthenticatedRejectionTests.every_endpoint_not_on_the_allowlist_answers_401_without_a_login",
              "UnauthenticatedRejectionTests.every_allowlist_entry_names_an_endpoint_and_gives_a_reason",
              "ConfigGuardTests.no_committed_appsettings_holds_a_secret_value", "ConfigGuardTests.my_own_check",
              "ProductionExposureTests.anything_else", "TenantIsolationTests.invoices_are_kept_apart"]
    for t in others:
        got = h.find("PR-06-SEC", "", test=t)
        assert not got.key or got.level != "test", (t, got)
    # Theory cases with arguments still match the example method.
    got = h.find("PR-06-SEC", "", test='ProductionExposureTests.swagger_is_not_mapped_in_production(path: "/swagger")')
    assert got.fix.startswith("Map Swagger"), got


def test_every_example_method_has_a_hint():
    h = _hints()
    for f in EXAMPLES.glob("*.cs"):
        for m in re.findall(r"public (?:async Task|void) ([a-z]\w*)\(", f.read_text()):
            got = h.find("PR-06-SEC", "", test=f"{f.stem}.{m}")
            assert got.level == "test" and got.key == f"{f.stem}.{m}", (f.name, m, got)


def test_the_examples_allowlist_is_exact_paths_old_and_new():
    entries = _examples_allowlist()
    assert {p for _, p in entries} == {r"(^|/)examples/security-tests/ConfigGuardTests\.cs$",
                                       r"(^|/)examples/security-tests/T03_ConfigGuardTests\.cs$"}, entries
    for _, p in entries:
        # An exact file: anchored at a path start and the end, no wildcard, class or alternation in the name.
        body = p[len("(^|/)"):-1]
        assert p.startswith("(^|/)") and p.endswith("$") and not re.search(r"[*+?\[\]{}|()]|\.(?![a-z])", body.replace("\\.", "")), p
    assert (EXAMPLES / "ConfigGuardTests.cs").exists()


def test_a_secret_next_to_the_allowlisted_files_is_still_caught():
    """Reproducer: only the two exact files are allowlisted (Go RE2 and Python agree on these patterns)."""
    pats = [re.compile(p) for _, p in _examples_allowlist()]
    allowed = ["examples/security-tests/ConfigGuardTests.cs", "examples/security-tests/T03_ConfigGuardTests.cs",
               "product/examples/security-tests/ConfigGuardTests.cs"]
    caught = ["examples/security-tests/UnauthenticatedRejectionTests.cs", "examples/security-tests/Other.cs",
              "examples/security-tests/ConfigGuardTests.cs.bak", "examples/security-tests/XConfigGuardTests.cs",
              "examples/security-tests/ConfigGuardTestsXcs", "examples/security-tests/T03_ConfigGuardTests.json",
              "examples/security-tests/sub/ConfigGuardTests.cs", "examples/security-tests/appsettings.json",
              "src/App/ConfigGuardTests.cs"]
    for path in allowed:
        assert any(p.search(path) for p in pats), path
    for path in caught:
        assert not any(p.search(path) for p in pats), path
