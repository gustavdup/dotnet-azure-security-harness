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


# ---------------------------------------------------------------- the same through the real commands (sf1 flow)

import json  # noqa: E402
import os  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402

import sf1_world as F  # noqa: E402

from harnesslib import prcomment  # noqa: E402
from harnesslib.selfimprove import controller, issues  # noqa: E402
from harnesslib.selfimprove.model import Evidence, Signal  # noqa: E402

REPO_ROOT = HARNESS.parent
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "self-improve.yml"
TEST1 = "from app.calc import add\n\n\ndef test_sub():\n    assert add(2, -1) == 2\n"
TEST2 = "from app.calc import add\n\n\ndef test_sub():\n    assert add(2, -1) == 1\n"
RUN_ENV = {"GITHUB_RUN_ID": "4242", "GITHUB_WORKFLOW": "self-improve"}


def _rows(w):
    return [json.loads(x) for x in w.rows.read_text().splitlines() if x.strip()] if w.rows.exists() else []


def _started(w, script, *signals):
    w.set_script(script)
    t = w.triage(*(signals or (F.missing_test(),)))
    n = t["tasks"][0]["issue_number"]
    assert w.roles(n) == {"create_issue": 0, "review_issue": 0, "plan": 0}
    assert w.publish(n).returncode == 0
    rc, d = w.decide(n)
    assert (rc, d["start"]) == (0, "yes"), d
    return n, d


def _push(w, n, patch, parent, branch, task=None):
    args = ["push", "--issue", n, "--patch", patch, "--workdir", w.checkout(parent), "--rows", w.rows, "--branch", branch]
    if task:
        args += ["--task", task]
    return w.cli(*args, actor=F.APP, **RUN_ENV)


def test_si10_attempt_2_edits_attempt_1s_file_through_the_real_commands(tmp_path):
    """The live failure (scenario #76): attempt 2 of a missing-test task edits the test file attempt 1
    added. Before the fix the push job refused it (outside_category: may add new files only)."""
    w = F.Flow(tmp_path / "w")
    n, d = _started(w, {"plan": "1. Add a unit test for subtraction.",
                        "code": [{"text": "added", "usd": 0.5, "edits": {"tests/test_sub.py": TEST1}},
                                 {"text": "fixed", "usd": 0.5, "edits": {"tests/test_sub.py": TEST2}}]})
    start = w.path(f"start-{n}/out.json")
    rc, patch, _ = w.code(n, w.base, 1, task=start)
    p = _push(w, n, patch, w.base, d["branch"], start)
    assert p.returncode == 0 and "pushed=true" in p.stdout, p.stdout + p.stderr
    (pr,) = [int(x["number"]) for x in w.task_pulls()]
    rc, j = w.judge(w.gate(pr, "failure")["id"], w.results("r1", **{"PR-06": ("FAIL", "tests_failed")}))
    assert j["next"] == "fix"
    head = w.head(pr)
    rc, patch, _ = w.code(n, head, 2, failure=Path(j["failure_file"]))
    p = _push(w, n, patch, head, d["branch"])
    assert p.returncode == 0 and "pushed=true" in p.stdout, p.stdout + p.stderr
    assert w.show(d["branch"], "tests/test_sub.py") == TEST2


# ---------------------------------------------------------------- SI-6: the audit rows carry the documented fields

def test_si6_engine_rows_carry_run_commit_category_key_model_prompt_and_spend(tmp_path):
    w = F.Flow(tmp_path / "w")
    n, d = _started(w, {"plan": "1. Add a test.", "code": {"text": "added", "usd": 0.5, "edits": {"tests/test_sub.py": TEST1}}})
    start = w.path(f"start-{n}/out.json")
    rc, patch, _ = w.code(n, w.base, 1, task=start)
    p = _push(w, n, patch, w.base, d["branch"], start)
    assert p.returncode == 0, p.stderr
    (row,) = [r for r in _rows(w) if r.get("actor") == "engine-runner"]
    fp = w.read_json("si/tasks.json")["tasks"][0]["fingerprint"]
    assert row["outcome"] == "ok" and row["run_id"] == "4242" and row["workflow"] == "self-improve"
    assert row["commit"] == w.head(int(w.task_pulls()[0]["number"]))          # the pushed commit
    assert row["category"] == "missing-test" and row["dedup_key"] == fp and row["attempt"] == 1
    assert row["provider"] == "fake" and row["model"] and len(row["prompt_sha256"]) == 64 and row["prompt_bytes"] > 0
    assert row["spend_usd"] == 0.5 and "spend_estimated" in row


def test_si6_text_role_rows_carry_provider_model_prompt_and_spend(tmp_path):
    w = F.Flow(tmp_path / "w")
    _started(w, {"plan": {"text": "1. Add a test.", "usd": 0.25}})
    text = [r for r in _rows(w) if r["stage"] in ("issue", "issue-review", "plan") and r.get("provider")]
    assert {r["stage"] for r in text} == {"issue", "issue-review", "plan"}
    plan = next(r for r in text if r["stage"] == "plan")
    assert plan["provider"] == "fake" and plan["model"] and len(plan["prompt_sha256"]) == 64 and plan["prompt_bytes"] > 0
    assert plan["spend_usd"] == 0.25
    assert not [r for r in _rows(w) for k in r if k in ("text", "prompt", "answer")]      # never the text


def test_si6_triage_writes_a_detect_row_per_signal_it_takes(tmp_path):
    w = F.Flow(tmp_path / "w")
    w.triage(F.missing_test())
    det = [r for r in _rows(w) if r["stage"] == "detect"]
    assert det and det[0]["outcome"] == "ok" and det[0]["dedup_key"] and det[0]["issue_number"]


def test_si6_a_guard_refusal_writes_the_stop_and_handoff_rows(tmp_path):
    w = F.Flow(tmp_path / "w")
    n, d = _started(w, {"plan": "1. Add a test.", "code": {"text": "x", "edits": {"tests/test_calc.py": TEST1}}})
    start = w.path(f"start-{n}/out.json")
    rc, patch, _ = w.code(n, w.base, 1, task=start)
    p = _push(w, n, patch, w.base, d["branch"], start)
    assert p.returncode == 1 and "refused=outside_category" in p.stdout, p.stdout + p.stderr
    got = {(r["stage"], r.get("reason")) for r in _rows(w)}
    assert {("stop", "outside_category"), ("handoff", "outside_category"), ("attempt", "outside_category")} <= got


def test_si6_the_docs_list_only_columns_the_rows_have():
    from harnesslib import collect
    doc = (REPO_ROOT / "harness" / "docs" / "SELF-IMPROVEMENT.md").read_text()
    sec = doc[doc.index("## 8. Azure rows and alerts"):doc.index("## 9.")]
    for col in ("provider", "model", "effort", "effort_honoured", "prompt_sha256", "prompt_bytes", "spend_usd", "dedup_key"):
        assert col in collect.SI_COLUMNS[collect.SI_EVENT]
        assert f"`{col}`" in sec, col


# ---------------------------------------------------------------- SI-7: issue-only signals never take an actionable one's slot

def _new_gate(i):
    return Signal(kind="coverage", category="new-gate", repo=F.REPO, identity=f"coverage:language:lang{i}",
                  title=f"Coverage: lang{i} files have no code scanning", summary="A language nothing scans.",
                  evidence=[Evidence("HX-COVERAGE:language", f"src/x{i}.l{i}", 1, "no scanner")], affected=["src/"])


def test_si7_actionable_signals_take_the_per_run_slots_first(tmp_path):
    w = F.Flow(tmp_path / "w", settings=F.SETTINGS + "limits: {issues_per_run: 2}\n")
    t = w.triage(_new_gate(1), _new_gate(2), _new_gate(3), F.missing_test("coverage:a:1"), F.missing_test("coverage:a:2"))
    assert sorted(x["category"] for x in t["tasks"]) == ["missing-test", "missing-test"]
    assert sorted(x["why"] for x in t["skipped"]) == ["issues_per_run"] * 3
    assert {x["category"] for x in t["skipped"]} == {"new-gate"}


def test_si7_a_harness_repo_category_in_a_product_repo_opens_as_a_persons_issue(tmp_path):
    w = F.Flow(tmp_path / "w")
    t = w.triage(_new_gate(1))
    (task,) = t["tasks"]
    assert task["issue_only"] is True and task["retry_roles"] is False
    n = task["issue_number"]
    body = w.issue(n)["body"]
    assert issues.is_issue_only(body) and issues.PLAN_MISSING not in body
    assert "the fix lands in the harness repo" in body
    assert names.LABEL_NEEDS_HUMAN in w.labels(n)
    assert any("| State | needs a person |" in c for c in w.comments(n))


def test_si7_an_old_new_state_issue_is_handed_to_a_person_on_the_next_scan(tmp_path):
    """An issue opened before the fix (not issue only, state new) is moved to the person's state."""
    w = F.Flow(tmp_path / "w")
    sig = _new_gate(1)
    # open it the old way: a central run treats new-gate as a normal task
    p = w.cli("triage", "--signals", w.signals(sig), "--out", w.path("si/tasks.json"), HARNESS_CENTRAL="1")
    assert p.returncode in (0, 1), p.stderr
    (task,) = w.read_json("si/tasks.json")["tasks"]
    n = task["issue_number"]
    assert not issues.is_issue_only(w.issue(n)["body"])
    w.triage(sig)                      # a product repo scan
    assert issues.is_issue_only(w.issue(n)["body"]) and names.LABEL_NEEDS_HUMAN in w.labels(n)
    assert any("| State | needs a person |" in c for c in w.comments(n))


# ---------------------------------------------------------------- SI-8: a role job that fails before any AI call

def test_si8_no_plan_with_budget_left_calls_nobody_and_blames_no_provider(tmp_path):
    w = F.Flow(tmp_path / "w")
    w.set_script({"plan": {"error": "outage"}})
    n = w.triage(F.missing_test())["tasks"][0]["issue_number"]
    w.roles(n)
    w.publish(n)
    rc, d = w.decide(n)
    assert rc == 1 and d["start"] == "no" and not d.get("stop_reason") and "no plan yet" in d["why"]
    assert names.LABEL_NEEDS_HUMAN not in w.labels(n) and not w.issue(n).get("assignees")
    assert not [c for c in w.comments(n) if "stopped this task" in c or "the AI provider failed" in c]
    assert ("plan", "waiting", "no_plan") in {(r["stage"], r.get("outcome"), r.get("reason")) for r in _rows(w)}


def test_si8_no_plan_with_the_budget_used_up_stops_for_a_person_without_blaming_the_provider(tmp_path):
    w = F.Flow(tmp_path / "w", settings=F.SETTINGS + "per_issue: {budget_usd: 1}\n")
    w.set_script({"create_issue": {"text": "x", "usd": 1.0}, "plan": {"error": "outage"}})     # the budget is used up
    n = w.triage(F.missing_test())["tasks"][0]["issue_number"]
    w.roles(n)
    w.publish(n)
    rc, d = w.decide(n)
    assert d["stop_reason"] == "no_plan" and rc == 1, d
    stop = [c for c in w.comments(n) if "has not started this task" in c]
    assert stop and "provider failed" not in stop[0] and "A person takes over" not in stop[0]
    assert names.LABEL_NEEDS_HUMAN in w.labels(n)
    assert "no_plan" in controller.RETRY_BY_GO_AHEAD


def _step(name, job="si-roles"):
    import yaml
    wf = yaml.safe_load(WORKFLOW.read_text())
    return next(s for s in wf["jobs"][job]["steps"] if s.get("name") == name)


def _shim(d: Path, name: str, script: str) -> None:
    p = d / name
    p.write_text("#!/usr/bin/env bash\n" + script)
    p.chmod(0o755)


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq is not installed")
@pytest.mark.parametrize("fails", [1, 2])
def test_si8_the_task_file_step_retries_once_and_then_writes_the_true_reason(tmp_path, fails):
    run = _step("Task file")["run"]
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    count = tmp_path / "count"
    _shim(bin_, "gh", f'n=$(cat "{count}" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "{count}"\n'
                      f'if [ "$n" -le {fails} ]; then echo "HTTP 502: Bad Gateway" >&2; exit 1; fi\n'
                      'echo \'{"title": "T", "body": "B"}\'\n')
    temp = tmp_path / "rt"
    (temp / "si").mkdir(parents=True)
    (temp / "si" / "tasks.json").write_text(json.dumps({"tasks": [{"issue_number": 70, "category": "missing-test"}]}))
    env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "RUNNER_TEMP": str(temp), "N": "70",
           "GITHUB_REPOSITORY": "acme/app", "SI_RETRY_SECONDS": "0"}
    p = subprocess.run(["bash", "-c", run], env=env, capture_output=True, text=True)
    if fails == 1:                     # the second read works: the task file is written, no record
        assert p.returncode == 0, p.stdout + p.stderr
        task = json.loads((temp / "si" / "task.json").read_text())
        assert task["issue"] == {"title": "T", "body": "B"} and task["repo"] == "acme/app"
        assert not (temp / "out" / "plan.json").exists()
        return
    assert p.returncode == 1
    assert "::error title=self-improve roles::issue #70: the task file could not be built" in p.stdout
    assert "502" in p.stdout
    for role in ("create_issue", "review_issue", "plan"):
        rec = issues.role_record(temp / "out" / f"{role}.json")
        assert rec["ok"] is False and rec["error"] == "task_file_unreadable"
        assert issues.role_failure_reason(rec) == "task_file_unreadable"
        assert "no AI provider was called" in issues.role_failure(rec)


def test_si8_publish_rows_give_the_records_reason(tmp_path):
    w = F.Flow(tmp_path / "w")
    n = w.triage(F.missing_test())["tasks"][0]["issue_number"]
    for role in ("create_issue", "review_issue", "plan"):
        w.write_json(f"roles-{n}/{role}.json", {"version": 1, "role": role, "issue_number": n, "ok": False, "refused": "",
                                                 "error": "task_file_unreadable", "detail": "no AI provider was called"})
    assert w.publish(n).returncode == 0
    errs = [r for r in _rows(w) if r.get("outcome") == "error"]
    assert len(errs) == 3 and {r["reason"] for r in errs} == {"task_file_unreadable"}
    assert any("task_file_unreadable" in c for c in w.comments(n))
    rc, d = w.decide(n)
    assert d["start"] == "no" and not d.get("stop_reason")


# ---------------------------------------------------------------- SI-9: task=report outside days 1-7

DATE_SHIM = r'''
case "$*" in
  "-u +%-d") echo "$FAKE_DAY" ;;
  "-u +%Y-%m") echo 2026-12 ;;
  "-u +%Y-%m-01") echo 2026-12-01 ;;
  "-u -d 2026-12-01 -1 day +%Y-%m") echo 2026-11 ;;
  "-u -d 2026-12-01 +1 month +%Y-%m-%d") echo 2027-01-01 ;;
  *) echo "unexpected date $*" >&2; exit 9 ;;
esac
'''


@pytest.mark.parametrize("day,route,want,notice", [
    ("3", "scan", "--month 2026-11", ""),
    ("23", "report", "--month 2026-12", "writes 2026-12 so far"),
    ("23", "scan", None, "next on 2027-01-01"),
])
def test_si9_the_report_step_says_what_it_does_outside_the_first_week(tmp_path, day, route, want, notice):
    run = _step("The monthly lessons in the first week", job="si-report")["run"]
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    log = tmp_path / "python.log"
    _shim(bin_, "date", DATE_SHIM)
    _shim(bin_, "python", f'echo "$*" >> "{log}"\n')
    env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "FAKE_DAY": day, "ROUTE": route}
    p = subprocess.run(["bash", "-c", run], env=env, capture_output=True, text=True)
    assert p.returncode == 0, p.stdout + p.stderr
    called = log.read_text() if log.exists() else ""
    if want:
        assert "self-improve lessons " + want in called
    else:
        assert not called
    if notice:
        assert "::notice title=self-improve report::" in p.stdout and notice in p.stdout
    else:
        assert "::notice" not in p.stdout


# ---------------------------------------------------------------- G-4: a licence finding is not a vulnerability

def test_g4_licence_findings_use_licence_words():
    f = {"package": "nuget:Some.Lib", "version": "1.2.0", "severity": "low", "file": None, "line": None,
         "message": "unknown licence: nuget:Some.Lib@1.2.0: no licence"}
    text = prcomment._finding_what("PR-11", f, prcomment.Hint(), "")
    assert "vulnerab" not in text and "unknown licence" in text and "Some.Lib" in text
    dep = prcomment._finding_what("PR-11", f, prcomment.Hint(), "", dependabot=True)
    assert "vulnerab" not in dep
    # a vulnerability finding keeps its words
    assert "vulnerability" in prcomment._finding_what("PR-01", dict(f, message="x"), prcomment.Hint(), "")


# ---------------------------------------------------------------- D23b: a counted attempt nobody recorded is said

def test_d23b_a_persons_push_counted_as_an_attempt_is_named_on_resume(tmp_path):
    w = F.Flow(tmp_path / "w", settings=F.SETTINGS + "per_issue: {max_attempts: 1}\n")
    n, d = _started(w, {"plan": "1. Add a test.", "code": [{"text": "a", "edits": {"tests/test_sub.py": TEST1}},
                                                           {"text": "b", "edits": {"tests/test_sub2.py": TEST2}}]})
    start = w.path(f"start-{n}/out.json")
    rc, patch, _ = w.code(n, w.base, 1, task=start)
    assert _push(w, n, patch, w.base, d["branch"], start).returncode == 0
    (pr,) = [int(x["number"]) for x in w.task_pulls()]
    rc, j = w.judge(w.gate(pr, "failure")["id"], w.results("r1", **{"PR-06": ("FAIL", "tests_failed")}))
    assert j.get("stop_reason") == "limit_attempts", j
    # a person pushes to the task branch while it is stopped; the gate runs on it, nobody judges it
    co = w.checkout(w.head(pr))
    (co / "tests" / "test_sub.py").write_text(TEST1 + "# reviewed\n")
    F.A2.git(co, "commit", "-qam", "reviewed")
    F.A2.git(co, "push", "-q", "origin", f"HEAD:refs/heads/{d['branch']}")
    g = F.fakeapi.FakeGitHub.load(w.state)
    for p_ in g.state["repos"][F.REPO]["pulls"].values():
        if p_["head"]["ref"] == d["branch"]:
            p_["head"]["sha"] = F.A2.git(co, "rev-parse", "HEAD")
    g.save()
    w.gate(pr, "success")
    w.label(n, names.LABEL_RAISE_ATTEMPTS, by="lead")
    rc, again = w.decide(n)
    assert again["start"] == "yes" and again["attempt"] == 3, again
    resume = [c for c in w.comments(n) if c.startswith("<!--") and "Work resumes" in c] or \
        [c for c in w.comments(n) if "Work resumes" in c]
    assert resume and "no attempt record names" in resume[-1] and "by `dev`" in resume[-1], resume
