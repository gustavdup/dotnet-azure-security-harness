"""FX-R4 group F: fixes from the live scenario run (round 4c). Each test names the scenario row it covers."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from harnesslib.selfimprove import ghfacts, names
from harnesslib.selfimprove.engines import runner
from harnesslib.selfimprove.engines.base import EngineRequest

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
import a2_runner_world as W  # noqa: E402

TEST_FILE = "def test_more():\n    assert True\n"
APP = "harness-app[bot]"
ENV = {names.VAR_WRITER_LOGINS: APP}


# ---------------------------------------------------------------- SI-10: attempt 2 may edit what attempt 1 added

@pytest.fixture
def world(tmp_path):
    return W.World(tmp_path)


def _branch(w):
    return names.task_branch(w.issue, "Add a test for calc")


def _req(w, attempt=1, pr=None):
    s = W.settings(w.root)
    return EngineRequest(repo=W.REPO, issue_number=w.issue, category="missing-test", spec=s.role("code"),
                         instructions="PR-06 failed: test_more" if attempt > 1 else "x", branch=_branch(w),
                         base_ref="main", attempt=attempt, pr_number=pr)


def _engine(w, edit):
    """The real guard (botpr.guard_patch): no stub, so the push guard's judgement is what is tested."""
    s = W.settings(w.root)
    return runner.RunnerEngine(checkout=w.checkout, provider=W.Coder(edit), settings=s, env=ENV), s


def _first(w):
    eng, s = _engine(w, W.write("tests/test_more.py", TEST_FILE))
    r = eng.start(w.guarded(s), _req(w))
    assert r.started and not r.refused, r.notes
    return eng, s, r


def _person_push(w, rel, text, message="Tidy the test"):
    """A person (author dev, not the App) pushes one commit to the task branch."""
    co = w.checkout(w.head(_branch(w)))
    W.write(rel, text)(co)
    W.git(co, "add", "-A")
    W.git(co, "commit", "-qm", message)
    W.git(co, "push", "-q", "origin", f"HEAD:refs/heads/{_branch(w)}")


def _second(w, eng, s, first, edit):
    eng.provider = W.Coder(edit)
    return eng.iterate(w.guarded(s), _req(w, attempt=2, pr=first.pr_number))


def test_si10_attempt_2_may_edit_the_test_file_attempt_1_added(world):
    eng, s, first = _first(world)
    more = TEST_FILE + "\n\ndef test_two():\n    assert 2\n"
    second = _second(world, eng, s, first, W.write("tests/test_more.py", more))
    assert second.started and not second.refused, second.notes
    assert world.show(_branch(world), "tests/test_more.py") == more
    assert second.pr_number == first.pr_number


def test_si10_the_own_set_is_read_from_github_and_is_only_this_tasks_files(world):
    eng, s, first = _first(world)
    head = world.head(_branch(world))
    gh = world.guarded(s)
    assert runner.task_added_files(gh, W.REPO, head, world.issue, frozenset({APP})) == {"tests/test_more.py"}
    # not by the App (writers do not list it), or for another issue: nothing is the task's own
    assert runner.task_added_files(gh, W.REPO, head, world.issue, frozenset({"github-actions[bot]"})) == frozenset()
    assert runner.task_added_files(gh, W.REPO, head, world.issue + 1, frozenset({APP})) == frozenset()


def test_si10_an_existing_file_is_still_refused_on_attempt_2(world):
    eng, s, first = _first(world)
    second = _second(world, eng, s, first, W.write("tests/test_calc.py", "def test_add():\n    assert 1\n"))
    assert not second.started and second.refused == "outside_category"
    assert any("tests/test_calc.py" in n and "new files only" in n for n in second.notes)


def test_si10_a_file_a_person_added_on_the_branch_stays_protected(world):
    eng, s, first = _first(world)
    _person_push(world, "tests/test_person.py", "def test_p():\n    assert True\n")
    second = _second(world, eng, s, first, W.write("tests/test_person.py", "def test_p():\n    assert 1 == 1\n"))
    assert not second.started and second.refused == "outside_category"
    assert any("tests/test_person.py" in n for n in second.notes)


def test_si10_a_task_file_a_person_changed_is_no_longer_the_tasks(world):
    eng, s, first = _first(world)
    _person_push(world, "tests/test_more.py", TEST_FILE + "# reviewed\n")
    second = _second(world, eng, s, first, W.write("tests/test_more.py", TEST_FILE + "\n\ndef test_two():\n    assert 2\n"))
    assert not second.started and second.refused == "outside_category"


def test_si10_a_person_commit_with_the_harness_message_is_still_foreign(world):
    eng, s, first = _first(world)
    _person_push(world, "tests/test_forged.py", "def test_f():\n    assert True\n",
                 message=f"harness-si: attempt 2 for #{world.issue}")
    second = _second(world, eng, s, first, W.write("tests/test_forged.py", "def test_f():\n    assert 1\n"))
    assert not second.started and second.refused == "outside_category"


def test_si10_unreadable_or_merge_history_counts_nothing_as_the_tasks(world):
    eng, s, first = _first(world)
    head = world.head(_branch(world))

    class Broken:
        def request(self, method, path, body=None, **kw):
            raise RuntimeError("network")
    assert runner.task_added_files(Broken(), W.REPO, head, world.issue, frozenset({APP})) == frozenset()
    # a merge commit on the branch: not provable, fail closed
    co = world.checkout(head)
    W.git(co, "fetch", "-q", "origin", "main")
    W.git(co, "commit", "-q", "--allow-empty", "-m", "side")
    side = W.git(co, "rev-parse", "HEAD")
    W.git(co, "reset", "-q", "--hard", head)
    W.git(co, "merge", "-q", "--no-ff", "-m", "merge", side)
    W.git(co, "push", "-q", "origin", f"HEAD:refs/heads/{_branch(world)}")
    gh = world.guarded(s)
    assert runner.task_added_files(gh, W.REPO, world.head(_branch(world)), world.issue, frozenset({APP})) == frozenset()


def test_si10_ghfacts_still_reads_the_records(world):
    """The task's records are unchanged by the fix (the attempt and usage records of both attempts)."""
    eng, s, first = _first(world)
    _second(world, eng, s, first, W.write("tests/test_more.py", TEST_FILE + "\n# two\n"))
    recs = ghfacts.records(world.fake, W.REPO, world.issue, writers=frozenset({APP}))
    assert [r.fields.get("attempt") for r in recs if r.kind == "usage"] == ["1", "2"]
