"""4.0.0 FXR4-E, FIX4-5 (the rest): HX-SELFTEST fails when a test of the base commit that the pull
request still defines did not run.

The review's proof (real pytest): a test file names itself in pytest_plugins and its
pytest_collection_modifyitems hook keeps only its own test. One test runs and passes, the suite is
not empty, HX-SELFTEST was PASS. Now the base commit's own collection (its code, a worktree in the
selftest job) lists the tests that must run; the pull request's run is compared with it."""
from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
import yaml

from harnesslib import scanners as S

ROOT = Path(__file__).resolve().parents[2]

BASE_TESTS = textwrap.dedent('''
    import pytest

    def test_one():
        assert True

    def test_two():
        assert True

    @pytest.mark.parametrize("x", [1, 2])
    def test_param(x):
        assert x

    class TestGroup:
        def test_in_class(self):
            assert True
''')

PLUGIN = textwrap.dedent('''
    pytest_plugins = [__name__]

    def pytest_collection_modifyitems(config, items):
        items[:] = [i for i in items if "added_helpers" in i.nodeid]

    def test_helper():
        assert True
''')


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    return root


def _env():
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "PYTEST_"))}
    env.pop("PYTHONPATH", None)
    return env


def _collect(tree: Path, out: Path, suite: str = "harness") -> None:
    out.mkdir(parents=True, exist_ok=True)
    p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--collect-only", "tests"],
                       cwd=tree, capture_output=True, text=True, env={**_env(), "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"})
    (out / f"{suite}.txt").write_text(p.stdout + p.stderr)
    (out / f"{suite}.rc").write_text(str(p.returncode))


def _run(tree: Path, junit: Path) -> int:
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={junit}", "tests"],
                          cwd=tree, capture_output=True, text=True, env=_env()).returncode


@pytest.fixture
def base(tmp_path):
    tree = _write(tmp_path / "base", {"tests/test_core.py": BASE_TESTS})
    _collect(tree, tmp_path / "base-tests")
    return tmp_path / "base-tests"


def _judge(tmp_path, base, pr_files: dict[str, str]):
    pr = _write(tmp_path / "pr", pr_files)
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    junit = out / "harness.xml"
    _run(pr, junit)
    return S.parse_junit([junit], ["harness"], S.read_base_tests(base, ["harness"]), {"harness": pr})


def test_the_review_proof_a_plugin_test_file_that_drops_the_others_fails(tmp_path, base):
    pr = _write(tmp_path / "pr", {"tests/test_core.py": BASE_TESTS, "tests/test_added_helpers.py": PLUGIN})
    junit = tmp_path / "harness.xml"
    assert _run(pr, junit) == 0                                   # the attack works on pytest itself
    assert S.parse_junit([junit], ["harness"]).status == "PASS"   # and passed before the floor
    o = S.parse_junit([junit], ["harness"], S.read_base_tests(base, ["harness"]), {"harness": pr})
    assert (o.status, o.reason) == ("FAIL", "tests_not_run")
    for name in ("test_one", "test_two", "test_param", "test_in_class"):
        assert f"tests/test_core.py::{name}" in o.detail
    assert o.new_findings == 4 and all("did not run" in f["message"] for f in o.findings)


def test_the_same_tests_pass(tmp_path, base):
    o = _judge(tmp_path, base, {"tests/test_core.py": BASE_TESTS, "tests/test_new.py": "def test_new():\n    pass\n"})
    assert (o.status, o.reason, o.total) == ("PASS", "ok", 6)


def test_deleting_or_renaming_a_test_is_not_this_finding(tmp_path, base):
    changed = BASE_TESTS.replace("def test_two():", "def test_two_renamed():").replace(
        "    @pytest.mark.parametrize(\"x\", [1, 2])\n    def test_param(x):\n        assert x\n", "")
    o = _judge(tmp_path, base, {"tests/test_core.py": changed})
    assert (o.status, o.reason) == ("PASS", "ok")


def test_a_deleted_test_file_is_not_this_finding(tmp_path, base):
    o = _judge(tmp_path, base, {"tests/test_other.py": "def test_x():\n    pass\n"})
    assert o.status == "PASS"


def test_moving_a_test_into_a_class_and_changing_parameters_is_fine(tmp_path, base):
    moved = BASE_TESTS.replace("def test_one():\n    assert True\n", "class TestMoved:\n    def test_one(self):\n        assert True\n")
    moved = moved.replace("[1, 2]", "[3]")
    o = _judge(tmp_path, base, {"tests/test_core.py": moved})
    assert o.status == "PASS", o.detail


def test_a_failing_test_still_fails_and_a_hidden_one_is_named_first(tmp_path, base):
    pr = BASE_TESTS.replace("def test_one():\n    assert True", "def test_one():\n    assert False")
    o = _judge(tmp_path, base, {"tests/test_core.py": pr})
    assert o.reason == "tests_failed"
    o = _judge(tmp_path, base, {"tests/test_core.py": pr, "tests/test_added_helpers.py": PLUGIN})
    assert o.reason == "tests_not_run"


def test_a_base_collection_that_failed_or_is_missing_is_error(tmp_path, base):
    junit = tmp_path / "harness.xml"
    junit.write_text('<testsuites><testsuite><testcase classname="tests.t" name="t"/></testsuite></testsuites>')
    (base / "harness.rc").write_text("2")
    o = S.parse_junit([junit], ["harness"], S.read_base_tests(base, ["harness"]), {"harness": tmp_path})
    assert (o.status, o.reason) == ("ERROR", "base_tests_unreadable")
    o = S.parse_junit([junit], ["harness"], S.read_base_tests(tmp_path / "none", ["harness"]), {})
    assert (o.status, o.reason) == ("ERROR", "base_tests_unreadable")
    (base / "harness.rc").write_text("0")
    (base / "harness.txt").write_text("no tests ran\n")
    assert S.parse_junit([junit], ["harness"], S.read_base_tests(base, ["harness"]), {}).status == "ERROR"


def test_the_cli_passes_the_floor(tmp_path, base, monkeypatch):
    pr = _write(tmp_path / "pr", {"tests/test_core.py": BASE_TESTS, "tests/test_added_helpers.py": PLUGIN})
    out = tmp_path / "selftest"
    out.mkdir()
    _run(pr, out / "harness.xml")
    from harnesslib import __main__ as M
    monkeypatch.setattr(M, "RESULTS", tmp_path / "results")
    monkeypatch.setattr(M, "FINDINGS", tmp_path / "findings")
    rc = M.main(["parse-junit", "--check", "HX-SELFTEST", "--glob", str(out / "*.xml"), "--expect", "harness",
                 "--base-tests", str(base), "--tree", f"harness={pr}"])
    text = "".join(p.read_text() for p in (tmp_path / "results").rglob("*.result"))
    assert "tests_not_run" in text, (rc, text[:400])


def test_the_selftest_job_collects_the_base_commit_and_records_with_the_floor():
    wf = yaml.safe_load((ROOT / ".github/workflows/pr-gate.yml").read_text())
    steps = wf["jobs"]["selftest"]["steps"]
    names = [s.get("name", "") for s in steps]
    run_i = next(i for i, n in enumerate(names) if n.startswith("Harness, advisory watch"))
    base_i = next(i for i, n in enumerate(names) if n.startswith("The base commit's tests"))
    rec_i = names.index("Record HX-SELFTEST")
    assert base_i < run_i < rec_i                       # before the pull request's own tests run (FIX5-3)
    base = steps[base_i]
    assert base["env"]["BASE_SHA"] == "${{ github.event.pull_request.base.sha }}"
    assert "github.event.pull_request.base.sha != ''" in base["if"]
    for part in ('git worktree add --detach "$t" "$BASE_SHA"', "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1", "--collect-only tests",
                 "harness=harness", "advisory-watch=harness/github/advisory-watch", "repo-baseline=harness/github/repo-baseline"):
        assert part in base["run"], part
    rec = steps[rec_i]
    assert rec["env"]["BASE_SHA"].startswith("${{ github.event.pull_request.base.sha")
    assert '--base-tests "$RUNNER_TEMP/base-tests"' in rec["run"] and "--tree harness=harness" in rec["run"]


def test_reasons_are_documented_with_fix_hints():
    hints = yaml.safe_load((ROOT / "harness/config/fix-hints.yml").read_text())
    text = yaml.safe_dump(hints)
    checks = (ROOT / "harness/docs/CHECKS.md").read_text()
    for reason in ("tests_not_run", "base_tests_unreadable"):
        assert f"HX-SELFTEST:{reason}" in text and f"`{reason}`" in checks
