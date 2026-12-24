"""4.0.0 group SF1: the self-improvement flow fixes, through the real commands where the finding is
about the hand-off between jobs. Fake GitHub, fake provider, a local git origin; nothing leaves the
machine.

F1 the ready identity (the App or the agent token marks a pull request ready, so the gate runs)
F2 a failed or refused role hands the task to a person, with a retry path; no plan, no start
F3 one scan never passes the global limits (serial decisions, open agent work counted)
F4 the per-issue AI budget is tracked across calls
F5 harness-fix scope: only the person's or detector's `May change:` line counts (D21)
F6 secret files are never sent and never readable by the provider's own tools
F7 key-less federation for claude is not built: the doctor says so
Group A of the test plan: A01, A03, A04, A05, A08, A09."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

HARNESS = Path(__file__).resolve().parents[1]
PLANTS = HARNESS / "validate" / "plants"
sys.path.insert(0, str(PLANTS))
import sf1_world as F  # noqa: E402
import si_c1_world as W  # noqa: E402

from harnesslib import botpr  # noqa: E402
from harnesslib.selfimprove import config, controller, gh as ghmod, ghfacts, health, issues, names  # noqa: E402
from harnesslib.selfimprove import providers  # noqa: E402
from harnesslib.selfimprove.model import Category, Signal, Usage  # noqa: E402
from harnesslib.selfimprove.providers.base import ProviderError, RoleCall  # noqa: E402
from harnesslib.selfimprove.providers.fake import FakeProvider  # noqa: E402

TEST1 = "from app.calc import add\n\n\ndef test_sub():\n    assert add(2, -1) == 2\n"
TEST2 = "from app.calc import add\n\n\ndef test_sub():\n    assert add(2, -1) == 1\n"
PASS = json.dumps({"verdict": "pass", "findings": []})
SETTINGS_READY = F.SETTINGS + "handoff_to: [lead]\n"


def _stop_records(w: F.Flow, n: int) -> list:
    return [c for c in w.comments(n) if ghfacts.MARK_PREFIX in c and "stop" in c.split("\n", 1)[0]]


def _start(w: F.Flow, script: dict, settings: str = F.SETTINGS) -> tuple[int, dict]:
    """triage, the three roles, publish, decide: a started missing-test task."""
    w.set_script(script)
    t = w.triage(F.missing_test())
    n = t["tasks"][0]["issue_number"]
    assert w.roles(n) == {"create_issue": 0, "review_issue": 0, "plan": 0}
    assert w.publish(n).returncode == 0
    rc, d = w.decide(n)
    assert (rc, d["start"]) == (0, "yes"), d
    return n, d


# ---------------------------------------------------------------- A01: one whole task, the real commands


def test_a01_detect_to_reviewers_asked_through_the_real_commands(tmp_path):
    w = F.Flow(tmp_path / "w", settings=SETTINGS_READY)
    n, d = _start(w, {"plan": "1. Add a unit test for subtraction.",
                      "code": [{"text": "added", "usd": 0.5, "edits": {"tests/test_sub.py": TEST1}},
                               {"text": "fixed", "usd": 0.5, "edits": {"tests/test_sub_fixed.py": TEST2}}],
                      "review": {"text": PASS, "usd": 0.2}})
    assert w.labels(n)[:2] == [names.LABEL_TASK, names.category_label("missing-test")]
    assert names.LABEL_WORKING in w.labels(n)
    # attempt 1: the fake coder's edit is pushed as a draft pull request
    start = w.path(f"start-{n}/out.json")
    rc, patch, _ = w.code(n, w.base, 1, task=start)
    assert rc == 0 and patch.stat().st_size > 0
    p = w.push(n, patch, w.base, branch=d["branch"], task=start)
    assert p.returncode == 0 and "pushed=true" in p.stdout, p.stdout + p.stderr
    (pr,) = [int(x["number"]) for x in w.task_pulls()]
    pull = w.pull(pr)
    assert pull["draft"] and pull["head"]["ref"] == d["branch"] and f"Fixes #{n}" in w.issue(pr)["body"]
    assert w.show(d["branch"], "tests/test_sub.py") == TEST1
    # red gate: the judge asks for a fix; attempt 2 (no task file, as the workflow runs a fix)
    rc, j = w.judge(w.gate(pr, "failure")["id"], w.results("r1", **{"PR-06": ("FAIL", "tests_failed")}))
    assert (rc, j["next"]) == (0, "fix") and j["category"] == "missing-test"
    head = w.head(pr)
    rc, patch, _ = w.code(n, head, 2, failure=Path(j["failure_file"]))
    assert rc == 0
    p = w.push(n, patch, head, branch=d["branch"])
    assert p.returncode == 0 and "created_pr=false" in p.stdout, p.stdout + p.stderr
    # green gate: the AI review, then marked ready by the App, then the final gate asks the reviewers
    rc, j = w.judge(w.gate(pr, "success")["id"])
    assert j["next"] == "review" and w.pull(pr)["draft"]
    rc, review = w.review(n, pr, j)
    assert rc == 0
    rc, a = w.apply_review(n, review)
    assert (rc, a["next"]) == (0, "confirm") and not w.pull(pr)["draft"]
    assert w.pull(pr).get("requested_reviewers", []) == []
    rc, j = w.judge(w.gate(pr, "success")["id"])
    assert j["next"] == "done"
    assert w.pull(pr)["requested_reviewers"] == ["lead"]
    # the ready write came from the App (F1); nothing approves or merges
    ready = [x for x in w.writes() if x[2] == "/graphql" and "markPullRequestReadyForReview" in json.dumps(x[3])]
    assert [x[0] for x in ready] == [F.APP]
    assert not [x for x in w.writes() if x[2].endswith("/merge") or x[2].endswith("/reviews")]
    stages = w.row_stages()
    for want in ("issue", "issue-review", "plan", "start", "attempt", "review", "ready", "handoff"):
        assert want in stages, (want, stages)
    assert stages.index("start") < stages.index("review") < stages.index("ready") < stages.index("handoff")
    # F4: every call's cap is what was left of the issue's budget, never the whole budget again
    caps = [(c["role"], c["max_budget_usd"]) for c in w.provider_calls()]
    assert caps == [("create_issue", 5.0), ("review_issue", 4.99), ("plan", 4.98), ("code", 5.0), ("code", 4.5),
                    ("review", 4.0)]


# ---------------------------------------------------------------- F1: the ready identity


def test_f1_ready_is_marked_by_the_app_never_the_workflow_token():
    w = W.World()
    n = w.task_issue()
    assert controller.decide(w.step(), n)["start"] == "yes"
    pr = w.agent_pr(n)
    assert controller.judge(w.step(), w.gate(pr, "success")["id"])["next"] == "review"
    assert controller.apply_review(w.step(), n, {"verdict": "pass", "findings": []})["next"] == "confirm"
    actors = [x[0] for x in w.fake.writes() if x[2] == "/graphql" and "markPullRequestReadyForReview" in json.dumps(x[3])]
    assert actors == [W.APP]


def test_f1_inside_actions_without_the_ready_identity_nothing_is_marked():
    w = W.World()
    n = w.task_issue()
    controller.decide(w.step(), n)
    pr = w.agent_pr(n)
    controller.judge(w.step(), w.gate(pr, "success")["id"])
    w.env = {k: v for k, v in w.env.items() if k != controller.READY_TOKEN_ENV}
    w.env["GITHUB_ACTIONS"] = "true"
    # FXR4-E: a clean stop (ready_refused) that says why, never exit 2 with the task left working.
    out = controller.apply_review(w.step(), n, {"verdict": "pass", "findings": []})
    assert (out["next"], out["stop_reason"]) == ("stop", "ready_refused")
    assert w.draft(pr)
    assert not [x for x in w.fake.writes() if x[2] == "/graphql"]
    assert any("HARNESS_SI_READY_TOKEN is not set" in c for c in w.comments(n))


def test_f1_ready_client_uses_the_given_token_and_nothing_else():
    assert controller.ready_client({}, object()) is None
    c = controller.ready_client({controller.READY_TOKEN_ENV: "t-ready"}, object())
    assert isinstance(c, ghmod.HttpGitHub)


# ---------------------------------------------------------------- F2 / A03: the code role fails


@pytest.mark.parametrize("answer,reason", [
    ({"error": "no answer within 1800 seconds"}, "provider_error"),
    ({"error": "spend cap reached"}, "provider_error"),
])
def test_a03_a_failed_code_call_hands_the_task_to_a_person(tmp_path, answer, reason):
    w = F.Flow(tmp_path / "w")
    n, d = _start(w, {"code": answer})
    start = w.path(f"start-{n}/out.json")
    rc, patch, pd = w.code(n, w.base, 1, task=start)
    assert rc == 2 and not patch.exists()
    facts = json.loads((pd / "change.patch.json").read_text())
    assert facts["failed"] == reason and ("1800" in facts["error"] or "spend" in facts["error"])
    before = len([x for x in w.writes() if "/git/" in x[2]])
    p = w.push(n, patch, w.base, branch=d["branch"], task=start)
    assert p.returncode == 1 and f"refused={reason}" in p.stdout and "handover=true" in p.stdout, p.stdout + p.stderr
    labels = w.labels(n)
    assert names.LABEL_NEEDS_HUMAN in labels and names.LABEL_WORKING not in labels
    assert _stop_records(w, n)
    assert any("The code role made no change" in c for c in w.comments(n))
    assert any(f"`{names.LABEL_GO_AHEAD}`" in c for c in w.comments(n))     # how to retry
    assert not w.task_pulls() and len([x for x in w.writes() if "/git/" in x[2]]) == before
    assert "handoff" in w.row_stages()


def test_a03_the_code_step_never_ran_still_hands_over(tmp_path):
    """The workflow's fallback step writes this facts file when the code step failed before it could."""
    w = F.Flow(tmp_path / "w")
    n, d = _start(w, {})
    pd = w.path("patch-x")
    pd.mkdir()
    (pd / "change.patch.json").write_text(json.dumps({"version": 1, "issue": n, "attempt": 1,
                                                      "failed": "provider_error", "error": "the code job ended"}))
    p = w.push(n, pd / "change.patch", w.base)
    assert p.returncode == 1 and names.LABEL_NEEDS_HUMAN in w.labels(n)


def test_f2_a_new_go_ahead_after_the_stop_retries_and_an_old_one_does_not(tmp_path):
    w = F.Flow(tmp_path / "w")
    n, d = _start(w, {"code": [{"error": "timed out"}, {"text": "ok", "edits": {"tests/test_sub.py": TEST1}}]})
    start = w.path(f"start-{n}/out.json")
    rc, patch, _ = w.code(n, w.base, 1, task=start)
    assert rc == 2
    assert w.push(n, patch, w.base, branch=d["branch"], task=start).returncode == 1
    rc, again = w.decide(n)
    assert rc == 1 and again["start"] != "yes" and again["stop_reason"] == "provider_error"
    w.label(n, names.LABEL_GO_AHEAD, by="lead")
    rc, again = w.decide(n)
    assert (rc, again["start"]) == (0, "yes"), again
    assert names.LABEL_WORKING in w.labels(n) and names.LABEL_NEEDS_HUMAN not in w.labels(n)
    rc, patch, _ = w.code(n, w.base, 1, task=w.path(f"start-{n}/out.json"))
    assert rc == 0


def test_f2_a_go_ahead_by_someone_who_may_not_give_it_does_not_retry(tmp_path):
    w = F.Flow(tmp_path / "w")
    n, d = _start(w, {"code": {"error": "timed out"}})
    start = w.path(f"start-{n}/out.json")
    w.code(n, w.base, 1, task=start)
    w.push(n, w.path(f"patch-{n}-1/change.patch"), w.base, branch=d["branch"], task=start)
    g = w.gh()
    g.repo(F.REPO)["collaborators"]["reader"] = "read"
    g.save()
    w.label(n, names.LABEL_GO_AHEAD, by="reader")
    rc, again = w.decide(n)
    assert again.get("start") != "yes" and names.LABEL_NEEDS_HUMAN in w.labels(n)


# ---------------------------------------------------------------- F2 / A04: a text role fails


@pytest.mark.parametrize("role", ["create_issue", "review_issue", "plan"])
def test_a04_a_failed_text_role_is_said_and_no_plan_means_no_start(tmp_path, role):
    w = F.Flow(tmp_path / "w")
    w.set_script({role: [{"error": "provider outage"}, "1. Add the test."]})
    t = w.triage(F.missing_test())
    n = t["tasks"][0]["issue_number"]
    rcs = w.roles(n)
    assert rcs[role] == 2
    rec = json.loads(w.path(f"roles-{n}/{role}.json").read_text())
    assert rec["ok"] is False and rec["error"]
    assert w.publish(n).returncode == 0
    body = w.issue(n)["body"]
    status = [c for c in w.comments(n) if f"the {role} role gave no answer" in c]
    assert status, w.comments(n)
    rc, d = w.decide(n)
    if role != "plan":
        assert d["start"] == "yes", d                         # the plan is there: work may start
        return
    assert not issues.has_plan(body)
    # no plan, no start (SI-8): the next scan retries the roles, so nobody is called and no provider is blamed
    assert (rc, d["start"], d.get("stop_reason", "")) == (1, "no", ""), d
    assert names.LABEL_NEEDS_HUMAN not in w.labels(n) and names.LABEL_WORKING not in w.labels(n)
    assert any("No plan yet, so no work started" in c for c in w.comments(n))
    assert not w.provider_calls("code")
    # the next scan sends the issue to the roles again, the plan comes back, and the stop clears
    t = w.triage(F.missing_test())
    (task,) = t["tasks"]
    assert task["retry_roles"] is True and 0 < task["budget_left_usd"] < 5
    assert w.roles(n)["plan"] == 0
    assert w.publish(n).returncode == 0 and issues.has_plan(w.issue(n)["body"])
    rc, d = w.decide(n)
    assert (rc, d["start"]) == (0, "yes"), d
    assert names.LABEL_NEEDS_HUMAN not in w.labels(n)


def test_a04_a_person_may_write_the_plan_and_an_unchanged_issue_is_not_asked_again(tmp_path):
    w = F.Flow(tmp_path / "w")
    w.set_script({"plan": {"error": "outage"}})
    n = w.triage(F.missing_test())["tasks"][0]["issue_number"]
    w.roles(n)
    w.publish(n)
    assert w.decide(n)[1]["start"] == "no"
    body = w.issue(n)["body"]
    i = body.index(issues.PLAN_SECTION)
    j = body.index("\n## ", i + 1)
    w.edit_body(n, body[:i] + issues.PLAN_SECTION + "\n\nAdd one unit test under tests/.\n" + body[j:])
    assert issues.has_plan(w.issue(n)["body"])
    rc, d = w.decide(n)
    assert d["start"] == "yes", d
    # started: the next scan does not ask the roles again
    (task,) = w.triage(F.missing_test())["tasks"]
    assert task["retry_roles"] is False


def test_has_plan_reads_the_section_only():
    assert not issues.has_plan("")
    assert not issues.has_plan(f"## {issues.PLAN_SECTION}\n\n{issues.PLAN_MISSING}: the `plan` role adds ...\n")
    assert issues.has_plan(f"## {issues.PLAN_SECTION}\n\n**Proposal (AI, `plan` role; ...)**\n\n1. x\n")
    assert not issues.has_plan("## Other\n\n1. x\n")


# ---------------------------------------------------------------- F2 / A05: no review answer


def _green_for_review(tmp_path):
    w = F.Flow(tmp_path / "w")
    n, d = _start(w, {"code": {"text": "added", "edits": {"tests/test_sub.py": TEST1}}})
    start = w.path(f"start-{n}/out.json")
    _rc, patch, _ = w.code(n, w.base, 1, task=start)
    assert w.push(n, patch, w.base, branch=d["branch"], task=start).returncode == 0
    (pr,) = [int(x["number"]) for x in w.task_pulls()]
    _rc, j = w.judge(w.gate(pr, "success")["id"])
    assert j["next"] == "review"
    return w, n, pr


@pytest.mark.parametrize("content,words", [
    (None, "no readable review answer"),
    ("", "no readable review answer"),
    ("not json", "no readable review answer"),
    (json.dumps({"verdict": "pass", "findings": [], "approve": True}), "did not match its schema"),
    (json.dumps({"role": "review", "ok": False, "error": "ProviderError", "detail": "outage", "json": None}),
     "the review call failed"),
])
def test_a05_no_usable_review_answer_never_counts_as_a_pass(tmp_path, content, words):
    w, n, pr = _green_for_review(tmp_path)
    f = w.path("review/review.json")
    if content is not None:
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(content)
    rc, a = w.apply_review(n, f)
    assert (rc, a["next"], a["stop_reason"]) == (1, "stop", "provider_error"), a
    assert words in a["why"]
    assert w.pull(pr)["draft"] and names.LABEL_NEEDS_HUMAN in w.labels(n)
    assert not [x for x in w.writes() if x[2] == "/graphql"]


def test_a05_a_refused_review_says_so(tmp_path):
    w, n, pr = _green_for_review(tmp_path)
    f = w.write_json("review/review.json", {"role": "review", "ok": False, "refused": "data_not_approved",
                                            "detail": "a secret was found in the prompt", "json": None})
    rc, a = w.apply_review(n, f)
    assert a["stop_reason"] == "data_not_approved" and "refused" in a["why"] and w.pull(pr)["draft"]


# ---------------------------------------------------------------- F4 / A08: the per-issue budget across calls


def test_a08_the_next_call_gets_what_is_left_and_nothing_once_it_is_used(tmp_path):
    w = F.Flow(tmp_path / "w")
    n, d = _start(w, {"code": [{"text": "a", "usd": 4.9, "edits": {"tests/test_sub.py": TEST1}},
                               {"text": "b", "usd": 0.1, "edits": {"tests/test_sub_fixed.py": TEST2}}]})
    start = w.path(f"start-{n}/out.json")
    _rc, patch, _ = w.code(n, w.base, 1, task=start)
    assert w.push(n, patch, w.base, branch=d["branch"], task=start).returncode == 0
    (pr,) = [int(x["number"]) for x in w.task_pulls()]
    _rc, j = w.judge(w.gate(pr, "failure")["id"], w.results("r1", **{"PR-06": ("FAIL", "tests_failed")}))
    assert j["next"] == "fix" and j["budget_left_usd"] == pytest.approx(0.1)
    head = w.head(pr)
    rc, patch, _ = w.code(n, head, 2, failure=Path(j["failure_file"]))
    assert rc == 0 and w.provider_calls("code")[-1]["max_budget_usd"] == pytest.approx(0.1)
    assert w.push(n, patch, head, branch=d["branch"]).returncode == 0
    # USD 5.00 used: the judge stops the task, and a code call made anyway is refused before the call
    _rc, j = w.judge(w.gate(pr, "failure")["id"], w.results("r2", **{"PR-06": ("FAIL", "tests_failed_again")}))
    assert j["next"] == "stop" and j["stop_reason"] == "limit_budget"
    calls = len(w.provider_calls("code"))
    rc, patch, pd = w.code(n, w.head(pr), 3, failure=w.write_json("f.md", "x"))
    assert rc == 1 and len(w.provider_calls("code")) == calls
    # Refused as a stopped task (FR12-4): no patch and no hand-over (the push job refuses a stopped task too).
    assert not (pd / "change.patch").exists() and not (pd / "change.patch.json").exists()


def test_a08_a_task_file_can_only_lower_the_budget(tmp_path):
    w = F.Flow(tmp_path / "w")
    n, d = _start(w, {"code": {"text": "a", "edits": {"tests/test_sub.py": TEST1}}})
    task = w.write_json("task.json", {**w.read_json(f"start-{n}/out.json"), "budget_left_usd": 1000})
    w.code(n, w.base, 1, task=task)
    assert w.provider_calls("code")[-1]["max_budget_usd"] == pytest.approx(5.0)
    task = w.write_json("task2.json", {**w.read_json(f"start-{n}/out.json"), "budget_left_usd": 0.25})
    w.code(n, w.base, 1, task=task)
    assert w.provider_calls("code")[-1]["max_budget_usd"] == pytest.approx(0.25)


def test_f4_the_text_roles_share_one_budget_and_publish_records_their_use(tmp_path):
    w = F.Flow(tmp_path / "w")
    w.set_script({"create_issue": {"text": "x", "usd": 2.0}, "review_issue": {"text": "{\"ok\": true, \"concerns\": [], "
                  "\"risk\": \"low\"}", "usd": 2.0}, "plan": {"text": "1. y", "usd": 0.5}})
    n = w.triage(F.missing_test())["tasks"][0]["issue_number"]
    w.roles(n)
    assert [c["max_budget_usd"] for c in w.provider_calls()] == [5.0, 3.0, 1.0]
    w.publish(n)
    recs = ghfacts.records(w.gh(), F.REPO, n, ghfacts.writer_logins({}))
    assert ghfacts.usage_of(recs).usd == pytest.approx(4.5)


def test_f4_a_used_up_budget_file_makes_no_call(tmp_path):
    w = F.Flow(tmp_path / "w")
    n = w.triage(F.missing_test())["tasks"][0]["issue_number"]
    w.write_json(f"roles-{n}/budget.json", {"left_usd": 0})
    task = w.write_json("t.json", {**w.read_json("si/tasks.json")["tasks"][0], "repo": F.REPO})
    p = w.cli("role", "--role", "plan", "--task", task, "--out", w.path("plan.json"),
              "--budget-file", w.path(f"roles-{n}/budget.json"))
    assert p.returncode == 2 and "budget is used up" in p.stderr and not w.provider_calls()


# ---------------------------------------------------------------- F3 / A09: one scan, the global limits


def test_a09_three_low_risk_issues_in_one_scan_never_pass_open_agent_prs(tmp_path):
    w = F.Flow(tmp_path / "w", settings=F.SETTINGS + "limits: {open_agent_prs: 2, auto_starts_per_day: 3}\n")
    t = w.triage(*[F.missing_test(f"coverage:critical-path:calc{i}:test") for i in range(3)])
    ns = [x["issue_number"] for x in t["tasks"]]
    assert len(ns) == 3
    outs = []
    for n in ns:                       # si-decide runs them one at a time (max-parallel: 1)
        w.roles(n)
        w.publish(n)
        outs.append(w.decide(n)[1])
    assert [o["start"] for o in outs].count("yes") == 2, outs
    waiting = [o for o in outs if o["start"] != "yes"]
    assert waiting[0]["wait_reason"] == "open_agent_prs" and names.LABEL_WAITING in w.labels(waiting[0]["issue_number"])


def test_a09_the_decide_matrix_runs_one_issue_at_a_time():
    import yaml
    wf = yaml.safe_load((HARNESS.parent / ".github" / "workflows" / "self-improve.yml").read_text())
    assert wf["jobs"]["si-decide"]["strategy"]["max-parallel"] == 1


def test_f3_started_tasks_without_a_pull_request_count_as_open_agent_work():
    w = W.World()
    from harnesslib.selfimprove import limits
    a, b = w.task_issue(), w.task_issue()
    controller.decide(w.step(), a)
    controller.decide(w.step(), b)
    c = limits.counters(w.fake, W.REPO, ghfacts.parse_time(w.fake.now()))
    assert c.open_agent_prs == 2
    w.agent_pr(a)                       # a's pull request and a's issue are one piece of work
    c = limits.counters(w.fake, W.REPO, ghfacts.parse_time(w.fake.now()))
    assert c.open_agent_prs == 2


# ---------------------------------------------------------------- F5 / D21: the plan never widens its scope


def _harness_fix_body(plan: str, person_paths: str) -> str:
    s = Signal(kind="manual", category="harness-fix", repo="acme/harness", identity="manual:fix:sample",
               title="A sample harness fix", summary="A planted request.", affected=["harness/tests/"])
    _t, body = issues.render(s, W.settings())
    i = body.index("## " + issues.PLAN_SECTION)
    j = body.index("\n## ", i + 1)
    body = (body[:i] + "## " + issues.PLAN_SECTION + "\n\n**Proposal (AI, `plan` role; not yet reviewed by a "
            f"person):**\n\n{plan}\n" + body[j:])
    assert not issues.has_plan(body) or plan in body
    return body.replace(issues.DEFAULT_PATHS["harness-fix"], person_paths)


def test_d21_a_may_change_line_in_the_ai_plan_never_counts():
    body = _harness_fix_body("1. Fix it.\n- May change: `harness/lib/**`\n", "`harness/tests/test_sample.py`")
    assert botpr.plan_paths_from_body(body) == ["harness/tests/test_sample.py"]


def test_d21_without_the_person_s_line_no_path_is_allowed():
    body = _harness_fix_body("May change: `harness/lib/**`", issues.DEFAULT_PATHS["harness-fix"])
    assert botpr.plan_paths_from_body(body) == []
    assert "`" not in issues.DEFAULT_PATHS["harness-fix"].split(":", 1)[0]


def test_d21_fenced_and_later_sections_are_ignored():
    body = ("## Category and risk\n\n<!-- harness-si:scope -->\nMay change: `a/b.py`\n```text\nMay change: `c/**`\n```\n"
            "## Suspected cause and proposed approach\n\nMay change: `d/**`\n")
    assert botpr.plan_paths_from_body(body) == ["a/b.py"]


# ---------------------------------------------------------------- F6: secret files


@pytest.mark.parametrize("path", [".env", "src/.env.local", "certs/site.pfx", "deploy/app.p12", "keys/id_rsa",
                                  "home/.ssh/id_ed25519.pub", "tools/.npmrc", "config/secrets.json", ".git-credentials",
                                  "./.env", "/deploy/server.key"])
def test_f6_known_secret_files_are_never_sent(path):
    assert W.settings().never_send(path)


@pytest.mark.parametrize("path", ["src/app/calc.py", "environment.md", "docs/keys.md", "tests/test_env.py"])
def test_f6_ordinary_files_still_go(path):
    assert not W.settings().never_send(path)


def test_f6_the_claude_tools_deny_reading_secret_files():
    s = W.settings()
    p = providers.get("claude", never_send=s.never_send_globs())
    read = p.tool_args("read")
    code = p.tool_args("code")
    for glob in ("**/.env", "**/*.pfx", "**/id_rsa*"):
        assert f"Read({glob})" in read and f"Grep({glob})" in read
        assert f"Read({glob})" in code
    assert set(config.SECRET_FILES) <= set(s.never_send_globs())


def test_f6_the_roles_and_the_runner_hand_the_secret_globs_to_the_provider():
    roles_src = (HARNESS / "lib" / "harnesslib" / "selfimprove" / "roles.py").read_text()
    runner_src = (HARNESS / "lib" / "harnesslib" / "selfimprove" / "engines" / "runner.py").read_text()
    assert "never_send=settings.never_send_globs()" in roles_src
    assert "never_send=settings.never_send_globs()" in runner_src


def test_f6_secret_files_are_deleted_from_a_throwaway_checkout(tmp_path):
    from harnesslib.selfimprove import roles
    wd = tmp_path / "co"
    (wd / "src").mkdir(parents=True)
    (wd / "src" / "a.py").write_text("x")
    (wd / ".env").write_text("NAME=value")
    (wd / "src" / "site.pfx").write_text("x")
    found = roles.never_send_files(W.settings(), wd)
    assert sorted(found) == [".env", "src/site.pfx"]


def test_f6_the_data_section_documents_the_limit():
    doc = (HARNESS / "docs" / "SELF-IMPROVEMENT.md").read_text()
    assert "SECRET_FILES" in doc or "known secret files" in doc


# ---------------------------------------------------------------- F7: key-less federation is not built


def test_f7_doctor_says_federation_is_not_built():
    s = W.settings()
    assert health.not_built_problems(s, {}) == []
    probs = health.not_built_problems(s, {names.VAR_ANTHROPIC_FEDERATION_RULE_ID: "x"})
    assert probs and "not built" in probs[0] and names.VAR_ANTHROPIC_FEDERATION_RULE_ID in probs[0]


# ---------------------------------------------------------------- the fake provider from the command line


def test_fake_code_answer_edits_the_checkout_only_inside_it(tmp_path):
    from harnesslib.selfimprove.model import RoleSpec
    spec = RoleSpec(role="code", provider="fake", model="auto", effort="high")
    wd = tmp_path / "wd"
    wd.mkdir()
    (wd / "old.txt").write_text("x")
    p = FakeProvider({"code": [{"text": "a", "edits": {"new/a.txt": "A", "old.txt": None}},
                               {"text": "b", "edits": {"../escape.txt": "E"}}]})
    call = RoleCall(role="code", instructions="i", data={}, tools="code", workdir=str(wd), max_budget_usd=1.0)
    p.run(spec, call)
    assert (wd / "new" / "a.txt").read_text() == "A" and not (wd / "old.txt").exists()
    with pytest.raises(ProviderError, match="outside the working tree"):
        p.run(spec, call)
    assert not (tmp_path / "escape.txt").exists()
    # a text role never edits, whatever its answer says
    (wd / "t.txt").write_text("t")
    FakeProvider({"plan": {"text": "p", "edits": {"t.txt": None}}}).run(
        spec, RoleCall(role="plan", instructions="i", data={}, tools="read", workdir=str(wd), max_budget_usd=1.0))
    assert (wd / "t.txt").exists()


def test_fake_script_advances_between_runs_only_when_asked(tmp_path, monkeypatch):
    from harnesslib.selfimprove.model import RoleSpec
    spec = RoleSpec(role="code", provider="fake", model="auto", effort="high")
    f = tmp_path / "s.json"
    call = RoleCall(role="plan", instructions="i", data={}, tools="none", workdir="", max_budget_usd=1.0)
    monkeypatch.setenv("HARNESS_SI_FAKE_PROVIDER", str(f))
    f.write_text(json.dumps({"plan": ["one", "two"]}))
    assert FakeProvider().run(spec, call).text == "one" and FakeProvider().run(spec, call).text == "one"
    f.write_text(json.dumps({"_advance": True, "plan": ["one", "two"]}))
    assert [FakeProvider().run(spec, call).text for _ in range(3)] == ["one", "two", "two"]


def test_category_from_github_on_a_fix_attempt(tmp_path):
    """si-code passes no task file on a fix: the category and budget come from GitHub, read-only."""
    w = F.Flow(tmp_path / "w")
    n, _d = _start(w, {"code": {"text": "a", "edits": {"tests/test_sub.py": TEST1}}})
    rc, _patch, _ = w.code(n, w.base, 2, failure=w.write_json("f.md", "fix it"))
    assert rc == 0 and w.provider_calls("code")[-1]["max_budget_usd"] == pytest.approx(5.0)
    assert Category("missing-test")


# ---------------------------------------------------------------- A02 (part): the job glue of the hand-over


def _wf_jobs() -> dict:
    import yaml
    return yaml.safe_load((HARNESS.parent / ".github" / "workflows" / "self-improve.yml").read_text())["jobs"]


def test_a02_the_push_job_runs_after_a_red_code_job_and_hands_over():
    push = _wf_jobs()["si-push"]
    assert "needs.si-code.result != 'skipped'" in push["if"] and "== 'success'" not in push["if"]
    steps = {s.get("name", ""): s for s in push["steps"]}
    has = next(s for s in push["steps"] if s.get("id") == "has")
    assert '-f "$p/change.patch"' in has["run"] and "handover=yes" in has["run"]
    hand = steps["Hand the task to a person (the code job made no change; nothing is pushed)"]
    # FXR4-E (SI-5): and only when the switch, read now, is on.
    assert hand["if"] == "steps.has.outputs.handover == 'yes' && steps.live.outputs.enabled == 'on'"
    assert "self-improve push" in hand["run"]
    assert "steps.app.outputs.token" in hand["env"]["GH_API_TOKEN"]


def test_a02_the_code_job_writes_hand_over_facts_when_its_code_step_never_ran(tmp_path):
    import shutil
    import subprocess
    code = _wf_jobs()["si-code"]
    step = next(s for s in code["steps"] if s.get("name") == "Hand-over facts (no change was made)")
    assert step["if"].startswith("always() && steps.record.outcome == 'success'")
    upload = next(s for s in code["steps"] if str(s.get("uses", "")).startswith("actions/upload-artifact@"))
    assert upload["if"].startswith("always()")
    (tmp_path / "patch").mkdir()
    (tmp_path / "patch" / "change.patch").write_text("partial")
    p = subprocess.run([shutil.which("bash"), "-c", step["run"]], env={"PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
                       "RUNNER_TEMP": str(tmp_path), "N": "7", "CODE": "failure"}, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    facts = json.loads((tmp_path / "patch" / "change.patch.json").read_text())
    assert facts["issue"] == 7 and facts["failed"] == "provider_error" and "failure" in facts["error"]
    assert not (tmp_path / "patch" / "change.patch").exists()
    # a facts file the code command wrote is kept
    (tmp_path / "patch" / "change.patch.json").write_text(json.dumps({"refused": "limit_budget"}))
    subprocess.run([shutil.which("bash"), "-c", step["run"]], env={"PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
                   "RUNNER_TEMP": str(tmp_path), "N": "7", "CODE": "failure"}, check=True)
    assert json.loads((tmp_path / "patch" / "change.patch.json").read_text()) == {"refused": "limit_budget"}


def test_a02_a_missing_review_answer_still_reaches_apply_review():
    pub = _wf_jobs()["si-publish"]
    dl = next(s for s in pub["steps"] if s.get("name") == "AI review answer")
    assert dl["continue-on-error"] is True
    review = next(s for s in pub["steps"] if s.get("id") == "review")
    assert "steps." not in review["if"]


def test_a02_the_triage_job_sends_retry_issues_to_the_roles_and_the_roles_share_a_budget():
    triage = "\n".join(s.get("run", "") for s in _wf_jobs()["si-triage"]["steps"])
    assert ".new or .retry_roles" in triage
    roles = "\n".join(s.get("run", "") for s in _wf_jobs()["si-roles"]["steps"])
    assert "SI_BUDGET_FILE" in roles
    assert "--budget-file" in (HARNESS / "bin" / "ai-role.sh").read_text()
    judge = "\n".join(s.get("run", "") for s in _wf_jobs()["si-judge"]["steps"])
    assert "budget_left_usd: $left" in judge and "category: $cat" in judge
