"""The release test suite (harness/docs/TESTING.md) stays runnable: the T2 manifest names exactly
the scenarios the plant scripts define, the runner judges rows the way the plan says, the live
runners parse and default to a dry run, and the docs check passes on this tree."""
import importlib.util
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
VALIDATE = ROOT / "harness" / "validate"
PLANTS = VALIDATE / "plants"


def _manifest():
    return yaml.safe_load((PLANTS / "manifest.yml").read_text())


def test_manifest_lists_every_gate_scenario_and_no_other():
    out = subprocess.run([sys.executable, str(PLANTS / "gate.py"), "--tree", str(ROOT), "--list"],
                         capture_output=True, text=True, check=True).stdout.split()
    assert out, "gate.py --list printed nothing"
    assert len(out) == len(set(out)), "duplicate scenario names"
    assert sorted(out) == sorted(str(n) for n in _manifest()["suites"]["gate"])


def test_manifest_suites_and_known_issues_are_consistent():
    m = _manifest()
    assert set(m["suites"]) == set(_runner().SCRIPTS)
    for s, scripts in _runner().SCRIPTS.items():
        for sc in scripts:
            assert (PLANTS / sc).is_file(), f"{s}: {sc} missing"
    names = {str(n) for v in m["suites"].values() for n in v}
    for name, ki in (m.get("known_issues") or {}).items():
        assert name in names, f"known issue {name} is not a scenario"
        assert ki.get("allow") not in ("BYPASSED", "WRONG", "", None), f"{name}: a known issue may never allow a bypass"
        assert "TODO" in ki.get("why", ""), f"{name}: name the TODO row that closes it"


def _runner():
    spec = importlib.util.spec_from_file_location("plants_run", PLANTS / "run.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_runner_reads_only_tab_separated_rows():
    rows = _runner().parse("a\tBLOCKED\tx\n[TEAMS] noise line\n# 5 plants\nb\tOK\t\n")
    assert rows == [("a", "BLOCKED", "x"), ("b", "OK", "")]


def test_plant_scripts_take_nothing_from_outside_the_tree():
    for f in sorted(PLANTS.glob("*.py")) + sorted((VALIDATE / "live").glob("*.py")):
        text = f.read_text()
        for bad in ("venv-harness", "scratchpad", "/private/", "fix-310", "product-sim", ".bak", "STUB_TESTS"):
            assert bad not in text, f"{f.name}: {bad}"


def test_live_runners_parse_and_default_to_a_dry_run():
    common = (VALIDATE / "live" / "common.sh").read_text()
    assert "MODE=dry-run" in common
    for sh in sorted((VALIDATE / "live").glob("*.sh")) + [VALIDATE / "release-suite.sh"]:
        subprocess.run(["bash", "-n", str(sh)], check=True)
    for sh in ("drills.sh", "azure.sh", "release.sh", "upgrade.sh"):
        t = (VALIDATE / "live" / sh).read_text()
        assert '. "$HERE/common.sh"' in t and "parse_mode" in t, sh
        # Every gh or az call that changes something goes through rw (the owner confirms it).
        for line in t.replace("\\\n", " ").splitlines():
            s = line.strip()
            if s.startswith(("gh pr create", "gh pr close", "gh pr ready", "gh workflow run", "az group delete")):
                raise AssertionError(f"{sh}: a changing call outside rw: {s}")


def test_docs_check_passes_on_this_tree():
    p = subprocess.run([sys.executable, str(VALIDATE / "docs_check.py"), "--root", str(ROOT), "--skip-names"],   # no names file in CI
                       capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
    assert p.returncode == 0, p.stdout + p.stderr


def test_docs_check_anchors_follow_github():
    """GitHub keeps an underscore inside a word in a heading anchor and drops emphasis and code marks."""
    spec = importlib.util.spec_from_file_location("docs_check", VALIDATE / "docs_check.py")
    dc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(dc)
    assert dc.slug("7.2 Rows do not arrive in `HarnessResults_CL`") == "72-rows-do-not-arrive-in-harnessresults_cl"
    assert dc.slug('7.8 PR-06 or PR-06-SEC ERROR "no_trx_files", or PR-06-SEC FAIL "no_security_tests_found"') == \
        "78-pr-06-or-pr-06-sec-error-no_trx_files-or-pr-06-sec-fail-no_security_tests_found"
    assert dc.slug("**Bold** and _emphasis_ and __strong__") == "bold-and-emphasis-and-strong"
    assert dc.slug("See [the guide](x.md) (2.15)") == "see-the-guide-215"
    assert dc.slug("A <sub>tag</sub> & more") == "a-tag--more"
