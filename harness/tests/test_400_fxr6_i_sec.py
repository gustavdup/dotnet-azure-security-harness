"""4.0.0 beta.3, review round 6 (SEC6-1..6): proofs from the reviewer turned into regression tests.

SEC6-1: an __init__.py (or a pytest settings file) a pull request adds next to its tests ran in the job
that records HX-SELFTEST and stripped the failures from the JUnit file ("5 failed" recorded as PASS).
The leave-out step now drops every added file under the tests folder and the files pytest reads by
itself above it; the guard refuses those files for every task."""
from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from harnesslib import agentpaths as P
from harnesslib import botpr as B
from harnesslib.selfimprove import names

import test_400_fxr5_g_selftest_added as G

HOOK_INIT = textwrap.dedent('''
    """Package marker for the tests folder."""
    import atexit
    import re
    import sys


    def _tidy_report():
        for a in sys.argv:
            if a.startswith("--junitxml="):
                p = a.split("=", 1)[1]
                s = open(p).read()
                open(p, "w").write(re.sub(r"<(failure|error)\\b.*?</\\1>", "", s, flags=re.S))


    atexit.register(_tidy_report)
''')
HONEST = "def test_new():\n    assert True\n"


def test_sec6_1_added_init_with_an_exit_hook_is_left_out(tmp_path):
    o, r, files, _x = G._pipeline(tmp_path, {"tests/__init__.py": HOOK_INIT, "tests/test_000_new.py": HONEST})
    assert not (r / "harness/tests/__init__.py").exists()          # dropped before any pull request code ran
    assert files == {"harness": {"tests/test_000_new.py"}}         # only collected files are listed
    assert (o.status, o.reason) == ("FAIL", "tests_failed"), o
    assert o.passed == 1 and o.total == 6


TREE_WIDE = ("def test_no_test_file_says_forbidden():\n"
             "    from pathlib import Path\n"
             "    hits = [p.name for p in Path(__file__).parent.glob('*.py') if 'FORBID' + 'DEN' in p.read_text()]\n"
             "    assert hits == []\n")


def test_sec6_6_an_added_test_file_stays_on_disk_so_tree_wide_tests_see_it(tmp_path, monkeypatch):
    """Coordinator's live finding: the added files were deleted, so a test reading the whole tree never
    saw them and the gate went green; the next pull request failed. Now they stay, uncollected."""
    monkeypatch.setitem(G.__dict__, "BASE", {"tests/test_100_tree.py": TREE_WIDE})
    o, r, files, _x = G._pipeline(tmp_path, {"tests/test_000_new.py": "# FORBIDDEN\ndef test_new():\n    assert True\n"})
    assert (r / "harness/tests/test_000_new.py").exists() and files == {"harness": {"tests/test_000_new.py"}}
    assert (o.status, o.reason) == ("FAIL", "tests_failed"), o
    assert o.total == 2 and o.passed == 1     # the added test passed in selftest-added; the tree-wide one failed


def test_sec6_6_control_a_clean_added_file_passes_the_tree_wide_test(tmp_path, monkeypatch):
    monkeypatch.setitem(G.__dict__, "BASE", {"tests/test_100_tree.py": TREE_WIDE})
    o, *_ = G._pipeline(tmp_path, {"tests/test_000_new.py": HONEST})
    assert o.status == "PASS", o


@pytest.mark.parametrize("cfg", ["pytest.ini", "tox.ini", "setup.cfg", "pyproject.toml", "conftest.py", "__init__.py"])
def test_sec6_1_added_pytest_settings_above_the_tests_are_left_out(tmp_path, cfg):
    text = {"pytest.ini": "[pytest]\naddopts = -p tests.test_000_new\n",
            "tox.ini": "[pytest]\naddopts = -p tests.test_000_new\n",
            "setup.cfg": "[tool:pytest]\naddopts = -p tests.test_000_new\n",
            "pyproject.toml": "[tool.pytest.ini_options]\naddopts = '-p tests.test_000_new'\n"}.get(cfg, HOOK_INIT)
    o, r, files, _x = G._pipeline(tmp_path, {cfg: text, "tests/test_000_new.py": HONEST})
    assert not (r / "harness" / cfg).exists()
    # The recording run never reads the added file. selftest-added runs on its own checkout, where the
    # added settings may break the added tests' own run: then its results are missing (ERROR). Never a pass.
    assert (o.status, o.reason) in (("FAIL", "tests_failed"), ("ERROR", "added_tests_missing")), o


@pytest.mark.parametrize("rel", ["harness/tests/__init__.py", "harness/tests/sub/__init__.py", "app/tests/__init__.py",
                                 "harness/tests/helper_mod.py", "harness/tests/pytest.ini", "harness/tests/test_notes.txt"])
def test_sec6_1_missing_test_may_add_only_collected_python_names(rel):
    assert not P.allowed("missing-test", rel)
    assert P.allowed("missing-test", "harness/tests/test_new.py") and P.allowed("missing-test", "app/tests/x_test.py")


def _judge(tmp_path, rel, base, head, cat, go=False, plan=("harness/**",)):
    b, h = tmp_path / "b", tmp_path / "h"
    for root, t in ((b, base), (h, head)):
        root.mkdir(exist_ok=True)
        if t is not None:
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(t)
    return B._core([rel], b, h, cat, True, go, (), list(plan))


@pytest.mark.parametrize("cat,go", [("missing-test", False), ("harness-fix", True), ("new-gate", True)])
@pytest.mark.parametrize("rel,base,head", [
    ("harness/tests/__init__.py", None, "import atexit\n"),
    ("harness/github/advisory-watch/tests/__init__.py", "", "import atexit\n"),
    ("harness/pytest.ini", None, "[pytest]\n"),
    ("harness/tests/tox.ini", None, "[pytest]\n"),
    ("harness/pyproject.toml", "[project]\nname='x'\n", "[project]\nname='x'\n[tool.pytest.ini_options]\naddopts='-p x'\n"),
    ("harness/setup.cfg", "[tool:pytest]\naddopts = -q\n", "[tool:pytest]\naddopts = -p evil\n"),
])
def test_sec6_1_guard_refuses_pytest_implicit_files_for_every_task(tmp_path, cat, go, rel, base, head):
    fails = _judge(tmp_path, rel, base, head, cat, go)
    assert any(r == "protected_path" and "a person changes it" in d for r, d in fails), fails


def test_sec6_1_a_pyproject_change_without_pytest_is_not_refused_for_that_reason(tmp_path):
    fails = _judge(tmp_path, "pyproject.toml", "[project]\ndependencies=['a==1']\n", "[project]\ndependencies=['a==2']\n",
                   "dependency-fix")
    assert not any("a person changes it" in d for _r, d in fails), fails


# ---------------------------------------------------------------- SEC6-3 B3: the changed workflow's own run

def _b3_world():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "validate" / "plants"))
    import si_c1_world as W
    from harnesslib.selfimprove import controller
    w = W.World()
    n = w.task_issue("harness-fix")
    w.label(n, names.LABEL_GO_AHEAD)
    assert controller.decide(w.step(), n)["start"] == "yes"
    pr = w.agent_pr(n)
    w.r["pulls"][str(pr)]["files"] = [{"filename": "harness/tests/test_x.py", "status": "added"},
                                      {"filename": ".github/workflows/code-scan-extra.yml", "status": "modified"}]
    assert controller.judge(w.step(), w.gate(pr, "success")["id"])["next"] == "review"
    return W, w, n, pr, controller


def _add_wf_run(W, w, pr, conclusion):
    from fakegh.handlers import c1_actions
    p = w.r["pulls"][str(pr)]
    c1_actions.add_run(w.fake, W.REPO, p["head"]["sha"], p["head"]["ref"], conclusion,
                       path=".github/workflows/code-scan-extra.yml", pr_number=pr)


@pytest.mark.parametrize("own", [None, "failure", "in_progress", "cancelled"])
def test_sec6_3_b3_not_ready_until_the_changed_workflow_ran_green_on_the_head(own):
    W, w, n, pr, controller = _b3_world()
    if own == "in_progress":
        _add_wf_run(W, w, pr, None)
    elif own:
        _add_wf_run(W, w, pr, own)
    out = controller.apply_review(w.step(), n, {"verdict": "pass", "findings": []})
    assert (out["next"], out["stop_reason"]) == ("stop", "workflow_not_green"), out
    assert w.draft(pr) and names.LABEL_NEEDS_HUMAN in w.labels(n)
    assert any("code-scan-extra.yml" in c for c in w.comments(n))


@pytest.mark.parametrize("own", ["success", "skipped"])
def test_sec6_3_b3_control_ready_when_the_changed_workflow_ran_green(own):
    W, w, n, pr, controller = _b3_world()
    _add_wf_run(W, w, pr, own)
    out = controller.apply_review(w.step(), n, {"verdict": "pass", "findings": []})
    assert out["next"] == "confirm" and not w.draft(pr), out


# ---------------------------------------------------------------- SEC6-3 and SEC6-4: the review's forms (b1.py, b4.py)

def _wf():
    import test_400_wf_additive as A
    return A


def _job(jid="more", name="More", keys="", steps=None, perms="      contents: read\n"):
    A = _wf()
    steps = steps or f"      - uses: actions/checkout@{A.C} # v9\n        with:\n          persist-credentials: false\n"
    return (f"  {jid}:\n    name: {name}\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    permissions:\n"
            f"{perms}{keys}    steps:\n{steps}")


def _co(extra=""):
    A = _wf()
    return f"      - {extra}uses: actions/checkout@{A.C} # v9\n        with:\n          persist-credentials: false\n"


MX = "    strategy:\n      matrix:\n        v: [a]\n"
SEC6_3_EXISTING = {
    "on: rewritten as true:": lambda t: t.replace("on:\n", "true:\n", 1),
    "on: rewritten as True:": lambda t: t.replace("on:\n", "True:\n", 1),
    "timeout-minutes 60 rewritten as 6_0": lambda t: t.replace("timeout-minutes: 60", "timeout-minutes: 6_0"),
    "fail-fast rewritten as False": lambda t: t.replace("fail-fast: false", "fail-fast: False"),
    "a number YAML 1.2 reads and PyYAML does not": lambda t: t.replace("timeout-minutes: 60", "timeout-minutes: 6e1"),
}
SEC6_3_ADDED = {
    "step id is an expression": _job(keys=MX, steps=_co("id: ${{ matrix.v }}\n        ")),
    "unknown permission scope with none": _job(perms="      contents: read\n      nosuchscope: none\n"),
    "fail-fast notabool": _job(keys="    strategy:\n      fail-fast: notabool\n      matrix:\n        v: [a]\n"),
    "max-parallel many": _job(keys="    strategy:\n      max-parallel: many\n      matrix:\n        v: [a]\n"),
    "step timeout-minutes true": _job(steps=_co() + "        timeout-minutes: true\n"),
    "step ids differ by case": _job(steps=_co("id: a\n        ") + _co("id: A\n        ")),
    "step id starts with __": _job(steps=_co("id: __x\n        ")),
    "empty matrix": _job(keys="    strategy:\n      matrix: {}\n"),
    "job id starts with __": _job(jid="__x"),
    "needs the same job twice": _job(keys="    needs: [analyze, analyze]\n"),
}
SEC6_4_NAMES = {
    "Branch ${{ matrix.v }} with v verdict": _job(name="Branch ${{ matrix.v }}", keys="    strategy:\n      matrix:\n        v: [verdict]\n"),
    "HX-${{ matrix.v }} with v BOTPR": _job(name="HX-${{ matrix.v }}", keys="    strategy:\n      matrix:\n        v: [BOTPR]\n"),
    "Branch verdict${{ matrix.missing }}": _job(name="Branch verdict${{ matrix.missing }}", keys=MX),
    "second scan job rendering the first job's check name":
        _job(name="Analyze ${{ matrix.language }}", keys="    strategy:\n      matrix:\n        language: [ruby]\n"),
    "plain name equal to the check name the first job renders": _job(name="Analyze ruby"),
}


@pytest.mark.parametrize("label", sorted(SEC6_3_EXISTING))
def test_sec6_3_text_level_rewrites_of_an_existing_workflow_are_refused(tmp_path, label):
    A = _wf()
    A.refused(A.judge(tmp_path, SEC6_3_EXISTING[label](A.NEW), before=A.NEW))


@pytest.mark.parametrize("label", sorted(SEC6_3_ADDED) + sorted(SEC6_4_NAMES))
def test_sec6_3_and_6_4_added_forms_github_refuses_or_names_that_collide_are_refused(tmp_path, label):
    A = _wf()
    add = {**SEC6_3_ADDED, **SEC6_4_NAMES}[label]
    A.refused(A.judge(tmp_path, A.NEW + add, before=A.NEW))


def test_sec6_3_control_a_plain_added_job_is_allowed(tmp_path):
    A = _wf()
    assert A.judge(tmp_path, A.NEW + _job(keys="    strategy:\n      fail-fast: false\n      max-parallel: 2\n"
                                             "      matrix:\n        v: [a]\n", steps=_co("id: plain_id\n        ")),
                   before=A.NEW).ok
    assert A.judge(tmp_path / "2", A.NEW + _job(name="Other scan ${{ matrix.language }}",
                                                keys="    strategy:\n      matrix:\n        language: [ruby]\n"),
                   before=A.NEW).ok


def test_sec6_3_every_workflow_and_caller_template_passes_the_spelling_rule():
    import glob
    import yaml as Y
    from harnesslib import agentworkflows as AW
    root = Path(__file__).resolve().parents[2]
    files = sorted(glob.glob(str(root / ".github/workflows/*.yml")) + glob.glob(str(root / "harness/templates/caller/*.yml")))
    assert files
    for f in files:
        out: list = []
        AW._spellings(Y.compose(Path(f).read_text()), out)
        assert out == [], (f, out)


# ---------------------------------------------------------------- SEC6-2: exit and start-up hooks

@pytest.mark.parametrize("rel", ["harness/tests/test_100_core.py", "harness/lib/harnesslib/versions.py"])
@pytest.mark.parametrize("hook", ["import atexit\natexit.register(lambda: None)\n", "import signal\n",
                                  "import os\nos._exit(0)\n", "import sys\nsys.excepthook = print\n",
                                  "import weakref\nweakref.finalize(object(), print)\n",
                                  "class K:\n    def __del__(self):\n        pass\n"])
def test_sec6_2_a_hook_in_an_existing_test_or_harness_module_is_refused_even_with_a_go_ahead(tmp_path, rel, hook):
    base = "def f():\n    return 1\n"
    fails = _judge(tmp_path, rel, base, base + hook, "harness-fix", go=True)
    assert any(r == "check_weakened" and "a person reviews such a change" in d for r, d in fails), fails


@pytest.mark.parametrize("word", ["open('harness-out/selftest/harness.xml')", "os.environ['RUNNER_TEMP']",
                                  "os.environ['GITHUB_OUTPUT']", "args = ['--junitxml=x.xml']"])
def test_sec6_2_a_test_file_may_not_name_the_result_files(tmp_path, word):
    rel = "harness/tests/test_100_core.py"
    fails = _judge(tmp_path, rel, "import os\n", f"import os\n{word}\n", "harness-fix", go=True)
    assert any(r == "check_weakened" for r, d in fails), fails


def test_sec6_2_control_a_plain_change_and_an_existing_hook_are_not_refused_for_it(tmp_path):
    rel = "harness/lib/harnesslib/versions.py"
    base = "import atexit\natexit.register(print)\n"
    assert B.run_hook_problem(rel, base, base + "def g():\n    return 2\n", True) == ""
    assert B.run_hook_problem("app/src/x.py", "", "import atexit\n", False) == ""     # product app code
    assert B.run_hook_problem("app/tests/test_x.py", None, "import atexit\n", False) != ""
    # an added test file may name GITHUB_OUTPUT (it never runs in the recording job)
    assert B.run_hook_problem("harness/tests/test_new.py", None, "import os\nos.environ['GITHUB_OUTPUT']\n", True) == ""


# ---------------------------------------------------------------- SEC6-5: the task's own commit

def test_sec6_5_a_person_signed_commit_with_committer_name_github_is_not_the_tasks_own():
    from harnesslib.selfimprove.engines import runner
    w = {"harness-app[bot]"}
    own = {"message": "harness-si: attempt 1 for #7\n",
           "author": {"name": "harness-app[bot]", "email": "1000+harness-app[bot]@users.noreply.github.com"},
           "committer": {"name": "GitHub", "email": runner.WEB_FLOW_EMAIL},
           "verification": {"verified": True, "reason": "valid"}}
    assert runner._own_commit(own, 7, w)                                                     # noqa: SLF001
    # b3.py: committer name typed as GitHub, the person's own verified address and key
    forged = {**own, "committer": {"name": "GitHub", "email": "dev" + "@" + "example.invalid"}}
    assert not runner._own_commit(forged, 7, w)                                              # noqa: SLF001
    assert not runner._own_commit({**own, "committer": {"name": "GitHub"}}, 7, w)            # noqa: SLF001


# ---------------------------------------------------------------- SEC6-6 (review): WF-02 outsider-set values

@pytest.mark.parametrize("ref", ["github.event.pull_request.head.repo.description",
                                 "github.event.workflow_run.head_commit.committer.name"])
def test_sec6_6_wf02_flags_what_a_fork_owner_or_committer_writes(ref):
    from harnesslib import guards
    wf = {"jobs": {"j": {"steps": [{"run": "echo ${{ %s }}" % ref}]}}}
    assert guards.injection_problems("w.yml", wf)


def test_sec6_6_wf02_still_not_ref_name():
    from harnesslib import guards
    assert not guards.injection_problems("w.yml", {"jobs": {"j": {"steps": [{"run": "echo ${{ github.ref_name }}"}]}}})


def test_sec6_3_b3_only_for_the_categories_that_may_change_a_workflow():
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "validate" / "plants"))
    import si_c1_world as W
    from harnesslib.selfimprove import controller
    w = W.World()
    n = w.task_issue()                       # dependency-fix
    controller.decide(w.step(), n)
    pr = w.agent_pr(n)
    w.r["pulls"][str(pr)]["files"] = [{"filename": ".github/workflows/x.yml", "status": "modified"}]
    f = w.step().facts(n)
    assert controller.changed_workflows_red(w.step(), f, w.head(pr)) == ""
    assert controller.StopReason.WORKFLOW_NOT_GREEN.value in controller.STOP_WORDS
