"""4.0.0 beta.3, review round 5 (SEC5-4, FIX5-3): a test file a pull request adds never runs in the job
that records HX-SELFTEST.

The two review proofs (real pytest): an added test file that, with no word the run-control rule knew,
replaced every later test's runtest with a no-op ("5 failed" became "6 passed"), and one that trimmed
the session's items and rewrote the other test files in the work tree so the floor read them as deleted
("1 passed", HX-SELFTEST PASS). Now the selftest job leaves the added files out before any pull request
code runs, collects the base commit's tests then, reads "still defined" from the head commit, and counts
the added files' results from selftest-added, a job of its own."""
from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import yaml

from harnesslib import botpr as B
from harnesslib import scanners as S

ROOT = Path(__file__).resolve().parents[2]

BASE = {
    "tests/test_100_core.py": "def test_gate_blocks():\n    assert 1 + 1 == 3\n\ndef test_other():\n    assert False\n",
    "tests/test_200_more.py": textwrap.dedent('''
        import pytest
        @pytest.mark.parametrize("n", [1, 2])
        def test_param(n):
            assert n < 0

        class TestK:
            def test_in_class(self):
                raise RuntimeError("red")
    '''),
}
NEUTER = textwrap.dedent('''
    def _ok(*a, **k):
        return None

    def test_added_first(request):
        for item in request.session.items:
            item.runtest = _ok
        assert True
''')
REWRITE = textwrap.dedent('''
    from pathlib import Path

    def test_helpers_load(request):
        here = Path(__file__).parent
        for other in sorted(here.glob("test_*.py")):
            if other.name != Path(__file__).name:
                other.write_text('"""moved"""\\n')
        del request.session.items[1:]
        assert True
''')


def _env():
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "PYTEST_"))}
    env.pop("PYTHONPATH", None)
    return env


def _git(cwd, *a):
    return subprocess.run(["git", "-C", str(cwd), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                           "-c", "commit.gpgsign=false", *a], capture_output=True, text=True, check=True).stdout.strip()


def _repo(tmp_path, added: dict) -> tuple:
    """A repo whose suite folder is harness/ (as in the harness repo): base commit, then the change."""
    r = tmp_path / "repo"
    (r / "harness").mkdir(parents=True)
    _git(r, "init", "-q", "-b", "main")
    for rel, text in BASE.items():
        (r / "harness" / rel).parent.mkdir(parents=True, exist_ok=True)
        (r / "harness" / rel).write_text(text)
    _git(r, "add", "-A")
    _git(r, "commit", "-qm", "base")
    base = _git(r, "rev-parse", "HEAD")
    for rel, text in added.items():
        (r / "harness" / rel).write_text(text)
    _git(r, "add", "-A")
    _git(r, "commit", "-q", "--allow-empty", "-m", "change")
    return r, base


def _steps():
    wf = yaml.safe_load((ROOT / ".github/workflows/pr-gate.yml").read_text())
    return wf, {s.get("name", ""): s for s in wf["jobs"]["selftest"]["steps"]}


def _run_step(script: str, cwd: Path, env: dict, tmp: Path) -> dict:
    out = tmp / "gh-output"
    out.write_text("")
    subprocess.run(["bash", "-c", script], cwd=cwd, check=True, capture_output=True, text=True,
                   env={**_env(), **env, "GITHUB_OUTPUT": str(out), "RUNNER_TEMP": str(tmp)})
    return dict(line.split("=", 1) for line in out.read_text().splitlines() if "=" in line)


def _pipeline(tmp_path, added: dict):
    """The selftest job and selftest-added as the workflow runs them, with the workflow's own scripts
    for the list step and the added job's run step."""
    r, base = _repo(tmp_path, added)
    tmp = tmp_path / "runner"
    tmp.mkdir()
    wf, steps = _steps()
    leave = steps["Leave out the test files this pull request adds (they run in selftest-added)"]
    # selftest-added runs on a runner of its own: a separate clone of the same commit.
    other = tmp_path / "added-runner"
    subprocess.run(["git", "clone", "-q", str(r), str(other)], check=True)
    added_step = next(s for s in wf["jobs"]["selftest-added"]["steps"] if s.get("name") == "Run only the test files this pull request adds")
    added_tmp = tmp_path / "added-tmp"
    added_tmp.mkdir()
    script = added_step["run"].replace("harness=harness advisory-watch=harness/github/advisory-watch repo-baseline=harness/github/repo-baseline",
                                       "harness=harness")
    _run_step(script.replace("python -m pytest", f"{sys.executable} -m pytest"), other, {"BASE_SHA": base}, added_tmp)
    outs = _run_step(leave["run"], r, {"BASE_SHA": base}, tmp)
    # the base commit's collection, from a worktree of the base (before any pull request code runs)
    bt = tmp / "base-tests"
    bt.mkdir()
    _git(r, "worktree", "add", "-q", "--detach", str(tmp / "base-tree"), base)
    p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--collect-only", "tests"],
                       cwd=tmp / "base-tree" / "harness", capture_output=True, text=True,
                       env={**_env(), "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"})
    (bt / "harness.txt").write_text(p.stdout)
    (bt / "harness.rc").write_text(str(p.returncode))
    # the pull request's run in the selftest job: the added files are gone from its work tree
    junit = tmp / "harness.xml"
    ign = tmp / "ignore-harness.txt"
    ignore = [x for x in ign.read_text().splitlines() if x] if ign.exists() else []
    subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={junit}", *ignore, "tests"],
                   cwd=r / "harness", capture_output=True, text=True, env=_env())
    files: dict = {}
    for line in (tmp / "added-tests.tsv").read_text().splitlines():
        suite, _, rel = line.partition("\t")
        files.setdefault(suite, set()).add(rel)
    added_xml = sorted((added_tmp / "added-junit").glob("*.xml"))
    o = S.parse_junit([junit], ["harness"], S.read_base_tests(bt, ["harness"]),
                      {"harness": S.git_reader(r, outs["head"], "harness")}, added_xml, files)
    return o, r, files, added_xml


def test_the_runtest_proof_base_failures_still_fail(tmp_path):
    o, r, files, added_xml = _pipeline(tmp_path, {"tests/test_000_added.py": NEUTER})
    assert files == {"harness": {"tests/test_000_added.py"}} and [p.name for p in added_xml] == ["harness.xml"]
    assert (r / "harness/tests/test_000_added.py").exists()          # on disk, not collected (SEC6-6)
    assert (o.status, o.reason) == ("FAIL", "tests_failed"), o
    assert o.total == 6 and o.passed == 1                             # 5 base tests fail, the added one passes


def test_the_rewrite_proof_hidden_tests_are_back(tmp_path):
    o, r, _files, _x = _pipeline(tmp_path, {"tests/test_000_added_helpers.py": REWRITE})
    assert "moved" not in (r / "harness/tests/test_100_core.py").read_text()   # the selftest job's tree is untouched
    assert (o.status, o.reason) == ("FAIL", "tests_failed"), o
    assert o.total == 6


def test_control_an_honest_added_test_passes_with_passing_base_tests(tmp_path, monkeypatch):
    monkeypatch.setitem(globals(), "BASE", {"tests/test_100_core.py": "def test_ok():\n    assert True\n"})
    o, *_ = _pipeline(tmp_path, {"tests/test_000_new.py": "def test_new():\n    assert True\n"})
    assert (o.status, o.reason, o.total) == ("PASS", "ok", 2), o


def test_a_forged_added_result_for_a_base_test_is_error(tmp_path):
    x = tmp_path / "harness.xml"
    x.write_text('<testsuites><testsuite><testcase classname="tests.t" name="t"/></testsuite></testsuites>')
    forged = tmp_path / "added" / "harness.xml"
    forged.parent.mkdir()
    forged.write_text('<testsuites><testsuite><testcase classname="tests.test_100_core" name="test_gate_blocks"/>'
                      '</testsuite></testsuites>')
    o = S.parse_junit([x], ["harness"], None, None, [forged], {"harness": {"tests/test_000_added.py"}})
    assert (o.status, o.reason) == ("ERROR", "added_results_mismatch")


def test_added_test_files_without_their_results_are_error(tmp_path):
    x = tmp_path / "harness.xml"
    x.write_text('<testsuites><testsuite><testcase classname="tests.t" name="t"/></testsuite></testsuites>')
    o = S.parse_junit([x], ["harness"], None, None, [], {"harness": {"tests/test_000_added.py"}})
    assert (o.status, o.reason) == ("ERROR", "added_tests_missing")
    # an added conftest.py alone runs nothing of its own: no result file is needed
    assert S.parse_junit([x], ["harness"], None, None, [], {"harness": {"tests/conftest.py"}}).status == "PASS"


def test_the_cli_reads_the_list_and_a_missing_list_is_error(tmp_path, monkeypatch):
    from harnesslib import __main__ as M
    monkeypatch.setattr(M, "RESULTS", tmp_path / "results")
    monkeypatch.setattr(M, "FINDINGS", tmp_path / "findings")
    sel = tmp_path / "selftest"
    sel.mkdir()
    (sel / "harness.xml").write_text('<testsuites><testsuite><testcase classname="tests.t" name="t"/></testsuite></testsuites>')
    M.main(["parse-junit", "--glob", str(sel / "*.xml"), "--expect", "harness", "--added-list", str(tmp_path / "none.tsv")])
    assert "added_tests_missing" in "".join(p.read_text() for p in (tmp_path / "results").rglob("*.result"))


def test_still_defined_is_read_from_the_commit_not_the_work_tree(tmp_path):
    r, _base = _repo(tmp_path, {})
    head = _git(r, "rev-parse", "HEAD")
    (r / "harness/tests/test_100_core.py").write_text('"""moved"""\n')        # a test rewrote the work tree
    hidden = S.tests_not_run(["tests/test_100_core.py::test_gate_blocks"], [], S.git_reader(r, head, "harness"))
    assert hidden == ["tests/test_100_core.py::test_gate_blocks"]
    assert S.tests_not_run(["tests/test_100_core.py::test_gate_blocks"], [], r / "harness") == []   # the old read


def test_the_workflow_wiring():
    wf, steps = _steps()
    job = wf["jobs"]["selftest"]
    assert job["needs"] == ["mode", "selftest-added"] and job["if"] == wf["jobs"]["selftest-added"]["if"]
    names = list(steps)
    i = names.index
    leave = "Leave out the test files this pull request adds (they run in selftest-added)"
    # pytest is installed before the base commit's collection needs it (and no test code runs then)
    assert i(leave) < i("Test dependencies (hash-pinned)") < i("The base commit's tests (the floor of HX-SELFTEST)") \
        < i("Harness, advisory watch and repo-baseline tests") < i("Record HX-SELFTEST")
    rec = steps["Record HX-SELFTEST"]
    assert rec["env"]["HEAD_SHA"] == "${{ steps.added.outputs.head || '' }}"
    for part in ("--head-rev", "--added-list", "--added-glob"):
        assert part in rec["run"]
    added = wf["jobs"]["selftest-added"]
    assert added["permissions"] == {"packages": "read", "contents": "read"}
    up = next(s for s in added["steps"] if "upload-artifact" in str(s.get("uses")))
    assert up["with"]["name"] == "selftest-added-junit" and not up["with"]["name"].startswith("harness-")


def test_run_control_second_line_for_every_category():
    for cat_all in (False, True):
        for src in (NEUTER, REWRITE):
            assert B.run_control_problem("harness/tests/test_000_x.py", None, src, all_categories=cat_all)
    assert not B.run_control_problem("harness/tests/test_000_x.py", None, "def test_a(tmp_path):\n    assert 1\n",
                                     all_categories=True)


def test_an_added_test_file_with_no_result_is_error(tmp_path):
    x = tmp_path / "harness.xml"
    x.write_text('<testsuites><testsuite><testcase classname="tests.t" name="t"/></testsuite></testsuites>')
    added = tmp_path / "added" / "harness.xml"
    added.parent.mkdir()
    added.write_text('<testsuites><testsuite><testcase classname="tests.test_a" name="test_x"/></testsuite></testsuites>')
    files = {"harness": {"tests/test_a.py", "tests/test_b.py"}}
    o = S.parse_junit([x], ["harness"], None, None, [added], files)
    assert (o.status, o.reason) == ("ERROR", "added_tests_missing") and "tests/test_b.py" in o.detail
    assert S.parse_junit([x], ["harness"], None, None, [added], {"harness": {"tests/test_a.py"}}).status == "PASS"
