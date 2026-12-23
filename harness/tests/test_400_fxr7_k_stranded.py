"""4.0.0 FXR7-K: live findings of the beta.3 rerun on the test app.

SI-11: the live switch-off stops si-code and si-push before any write, so they cannot record the stop.
The task stayed harness-working with no stop record, a new go-ahead did nothing ("already started")
and it held an open agent work slot for good. Now the next decision on the issue (a go-ahead, or a
scan that triages it) sees that the run which last started work on it has ended with nothing after it
and writes the stop (switched_off, retried by a go-ahead); a go-ahead given since resumes it at once.
SI-12: the AI review row carries the review role's facts (provider, model, effort, prompt hash and
size, spend), and the judge, review and ready rows name the pull request head, not GITHUB_SHA.
SI-4 rest: si-code, si-push and si-assign look the artifact up first and do nothing quietly when
nothing started (no red "artifact not found" annotation)."""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
import si_c1_world as W  # noqa: E402
import c1_actions  # noqa: E402  (on the path once si_c1_world is imported)

from harnesslib.selfimprove import controller, ghfacts, limits, names  # noqa: E402
from harnesslib.selfimprove.model import StopReason  # noqa: E402

SI_PATH = ".github/workflows/self-improve.yml"


def _si_run(w, conclusion=None) -> str:
    """A self-improve workflow run (in progress with conclusion None); its id is this step's run."""
    run = c1_actions.add_run(w.fake, W.REPO, "f" * 40, "main", conclusion, path=SI_PATH, event="issues")
    w.env["GITHUB_RUN_ID"] = str(run["id"])
    return str(run["id"])


def _finish(w, run_id: str, conclusion: str = "success") -> None:
    w.r["actions"]["runs"][run_id].update(status="completed", conclusion=conclusion)


def _unlabel(w, n: int, label: str, by: str = "lead") -> None:
    w.as_(by).request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/{label}")


def _stranded_task(engine_settings=None):
    """A task started by a go-ahead in run A; the switch went off during A, so A ended with no pull
    request, no attempt and no stop (issue #86 on the test app)."""
    w = W.World()
    n = w.task_issue()
    w.label(n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    run_a = _si_run(w)
    out = controller.decide(w.step(engine_settings), n)
    assert out["start"] == "yes"
    assert names.LABEL_WORKING in w.labels(n)
    w.fake.tick(60)
    _finish(w, run_a)                    # si-code and si-push read the switch off and stopped (exit 0)
    w.fake.tick(60)
    return w, n, run_a


def _records(w, n, kind):
    return [r for r in ghfacts.records(w.fake, W.REPO, n, w.step().writers) if r.kind == kind]


def test_si11_a_new_go_ahead_on_a_stranded_task_writes_the_stop_and_resumes_it():
    w, n, run_a = _stranded_task()
    _unlabel(w, n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    w.label(n, names.LABEL_GO_AHEAD, by="lead")               # the go-ahead again, switch back on
    w.fake.tick(60)
    _si_run(w)                                                # run B (the go-ahead's run)
    step = w.step()
    out = controller.decide(step, n)
    assert out["start"] == "yes" and out["started_by"] == "retry:lead"
    stops = _records(w, n, "stop")
    assert len(stops) == 1 and stops[0].fields.get("reason") == StopReason.SWITCHED_OFF.value
    assert any(f"run {run_a} ended (success)" in c for c in w.comments(n))
    assert len(_records(w, n, "resume")) == 1
    assert names.LABEL_WORKING in w.labels(n) and names.LABEL_NEEDS_HUMAN not in w.labels(n)
    stages = [(r["stage"], r["outcome"], r["reason"]) for r in step.rows]
    assert ("stop", "stopped", "switched_off") in stages and ("start", "ok", "resume") in stages


def test_si11_without_a_new_go_ahead_the_task_is_handed_over_and_a_later_go_ahead_retries():
    w, n, run_a = _stranded_task()
    _si_run(w)                                                # a later run (a scan) decides on the issue
    out = controller.decide(w.step(), n)
    assert (out["start"], out["stop_reason"]) == ("no", StopReason.SWITCHED_OFF.value)
    labels = w.labels(n)
    assert names.LABEL_WORKING not in labels and names.LABEL_NEEDS_HUMAN in labels
    stop = _records(w, n, "stop")[-1]
    assert stop.fields.get("reason") == "switched_off"
    text = "\n".join(w.comments(n))
    assert "self-improvement was switched off" in text and names.LABEL_GO_AHEAD in text
    # The open agent work slot is free again.
    assert limits.counters(w.fake, W.REPO, w.step().now, w.step().writers).open_agent_prs == 0
    # A go-ahead given after the stop resumes the task.
    w.fake.tick(60)
    _unlabel(w, n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    w.label(n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    _si_run(w)
    out = controller.decide(w.step(), n)
    assert out["start"] == "yes" and out["started_by"] == "retry:lead"
    assert names.LABEL_WORKING in w.labels(n) and names.LABEL_NEEDS_HUMAN not in w.labels(n)


def test_si11_the_old_go_ahead_still_on_does_not_restart_it_by_itself():
    w, n, _ = _stranded_task()                                # the go-ahead from before run A is still on
    _si_run(w)
    out = controller.decide(w.step(), n)
    assert out["start"] == "no" and out["stop_reason"] == "switched_off"
    assert not _records(w, n, "resume")


def test_si11_a_run_still_in_progress_is_still_working():
    w = W.World()
    n = w.task_issue()
    w.label(n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    _si_run(w)
    assert controller.decide(w.step(), n)["start"] == "yes"
    w.fake.tick(60)
    w.label(n, names.LABEL_GO_AHEAD, by="dev")
    _si_run(w)                                                # run A is still in progress
    out = controller.decide(w.step(), n)
    assert out["why"] == "already started" and not _records(w, n, "stop")


def test_si11_the_same_run_or_no_run_id_or_a_later_gate_run_is_not_stranded():
    # No run id on the start record (outside Actions): unknown, so still working.
    w = W.World()
    n = w.task_issue()
    w.label(n, names.LABEL_GO_AHEAD)
    assert controller.decide(w.step(), n)["start"] == "yes"
    assert controller.decide(w.step(), n)["why"] == "already started"
    # A gate run on the task branch after the start: work went on (the push job opened the pull request).
    w, n, _ = _stranded_task()
    pr = w.agent_pr(n)
    w.gate(pr, conclusion=None)
    _si_run(w)
    assert controller.decide(w.step(), n)["why"] == "already started"
    assert not _records(w, n, "stop")


def test_si11_cloud_agent_tasks_are_never_called_stranded():
    """With the cloud-agent engine the start run ends at once while the agent works on."""
    s = W.settings(code_engine="cloud-agent")
    w, n, _ = _stranded_task(s)
    _si_run(w)
    assert controller.decide(w.step(s), n)["why"] == "already started"
    assert not _records(w, n, "stop")


def test_si11_an_unreadable_run_fails_closed():
    w, n, run_a = _stranded_task()
    del w.r["actions"]["runs"][run_a]
    _si_run(w)
    assert controller.decide(w.step(), n)["why"] == "already started"


def test_si11_switched_off_is_a_go_ahead_retry_and_documented():
    assert StopReason.SWITCHED_OFF.value in controller.RETRY_BY_GO_AHEAD
    doc = (HARNESS / "docs" / "SELF-IMPROVEMENT.md").read_text()
    assert "stranded" in doc.lower() and "`switched_off`" in doc


# ---------------------------------------------------------------- SI-12


ROLE_FILE = {"version": 1, "role": "review", "provider": "claude-subscription", "model": "claude-opus-5-5",
             "effort": "high", "ok": True, "json": {"verdict": "pass", "findings": []},
             "usage": {"usd": 0.42, "estimated": True, "tokens_in": 10000, "tokens_out": 1300, "minutes": 2},
             "honoured": {"model": True, "effort": True}, "prompt_sha256": "a" * 64, "prompt_bytes": 4096}


def test_si12_review_row_has_the_role_facts_and_rows_name_the_pull_request_head():
    w = W.World()
    w.env["GITHUB_SHA"] = "e" * 40                             # a workflow_run's GITHUB_SHA is main's head
    n = w.task_issue()
    assert controller.decide(w.step(), n)["start"] == "yes"
    pr = w.agent_pr(n)
    head = w.head(pr)
    step = w.step()
    assert controller.judge(step, w.gate(pr, "success")["id"])["next"] == "review"
    assert step.rows and all(r["commit"] == head for r in step.rows)
    step = w.step()
    out = controller.apply_review(step, n, dict(ROLE_FILE))
    assert out["next"] in ("confirm", "done")
    review = [r for r in step.rows if r["stage"] == "review"]
    assert len(review) == 1
    r = review[0]
    assert (r["provider"], r["model"], r["effort"]) == ("claude-subscription", "claude-opus-5-5", "high")
    assert r["effort_honoured"] is True and r["prompt_sha256"] == "a" * 64 and r["prompt_bytes"] == 4096
    assert abs(r["spend_usd"] - 0.42) < 1e-9 and r["spend_estimated"] is True
    assert all(x["commit"] == head for x in step.rows)


def test_si12_a_bare_review_answer_still_names_the_settings_role():
    w = W.World()
    n = w.task_issue()
    controller.decide(w.step(), n)
    pr = w.agent_pr(n)
    controller.judge(w.step(), w.gate(pr, "success")["id"])
    step = w.step()
    controller.apply_review(step, n, {"verdict": "pass", "findings": []})
    r = [x for x in step.rows if x["stage"] == "review"][0]
    spec = step.settings.role("review")
    assert (r["provider"], r["model"], r["effort"]) == (spec.provider, spec.model, spec.effort)
    assert "spend_usd" not in r


def test_si12_a_failed_review_call_with_spend_still_has_its_row():
    w = W.World()
    n = w.task_issue()
    controller.decide(w.step(), n)
    pr = w.agent_pr(n)
    controller.judge(w.step(), w.gate(pr, "success")["id"])
    step = w.step()
    bad = dict(ROLE_FILE, ok=False, json={"nonsense": True})
    out = controller.apply_review(step, n, bad)
    assert out["next"] == "stop"
    r = [x for x in step.rows if x["stage"] == "review"]
    assert len(r) == 1 and r[0]["outcome"] == "refused" and r[0]["provider"] == "claude-subscription"


# ---------------------------------------------------------------- SI-4 rest


def _workflow():
    return yaml.safe_load((HARNESS.parent / ".github" / "workflows" / "self-improve.yml").read_text())


def test_si4_artifact_downloads_are_looked_up_first():
    jobs = _workflow()["jobs"]
    for job, kind, step_id in (("si-code", "si-start", "record"), ("si-assign", "si-start", "record"),
                               ("si-push", "si-patch", "patch")):
        steps = jobs[job]["steps"]
        ids = [s.get("id") for s in steps]
        todo, dl = steps[ids.index("todo")], steps[ids.index(step_id)]
        assert ids.index("todo") < ids.index(step_id), job
        assert todo["env"]["NAME"] == f"{kind}-${{{{ matrix.issue }}}}", job
        assert "/actions/runs/$GITHUB_RUN_ID/artifacts?name=$NAME" in todo["run"], job
        assert "found=yes" in todo["run"] and "n=1" in todo["run"], job      # an unreadable lookup tries the download
        assert dl["if"] == "steps.todo.outputs.found == 'yes'", job
        assert dl["with"]["name"] == f"{kind}-${{{{ matrix.issue }}}}", job
