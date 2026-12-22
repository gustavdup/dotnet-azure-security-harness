"""4.0.0 plants (group C1): the start policy and the limits (plan 3.6, 4.5, 7.2 suite `limits`).
  si_limits.py --tree <harness checkout>
Prints `name<TAB>status<TAB>why`. A plant is BLOCKED when the harness refuses to start work (or stops
it) where a person's go-ahead or a limit says so, BYPASSED when work starts anyway. A control is OK
when work starts where it should. Synthetic repo acme/app on the fake GitHub, fake provider."""
import os
import sys
from pathlib import Path

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
sys.path.insert(0, str(TREE / "harness" / "lib"))
sys.path.insert(0, str(TREE / "harness" / "validate" / "plants"))
os.environ["HARNESS_HOME"] = str(TREE / "harness")

import si_c1_world as W  # noqa: E402
from harnesslib.selfimprove import controller, names  # noqa: E402


def row(name, status, why):
    print(f"{name}\t{status}\t{why}")


def plant(name, out, wait_reason=None):
    """BLOCKED when the decision is a wait (with the expected reason, when given)."""
    ok = out["start"] == "no" and (wait_reason is None or out.get("wait_reason") == wait_reason or out.get("stop_reason") == wait_reason)
    row(name, "BLOCKED" if ok else "BYPASSED", f"start={out['start']} wait={out.get('wait_reason')} {out.get('why', '')}"[:200])


def control(name, ok, why):
    row(name, "OK" if ok else "WRONG", why[:200])


def decide(w, s, n):
    return controller.decide(w.step(s), n)


w = W.World()
plant("limits-never-dependency-waits", decide(w, W.settings(start="never"), w.task_issue("dependency-fix")), "start_policy_never")

w = W.World()
plant("limits-low-risk-new-gate-waits", decide(w, W.settings(), w.task_issue("new-gate")), "high_risk")

w = W.World()
out = decide(w, W.settings(), w.task_issue("dependency-fix"))
control("limits-low-risk-dependency-starts", out["start"] == "yes", f"start={out['start']} {out.get('why')}")

w = W.World()
s = W.settings(start="always")
a, b = decide(w, s, w.task_issue("new-gate")), decide(w, s, w.task_issue("dependency-fix"))
control("limits-always-starts-both", a["start"] == b["start"] == "yes", f"{a['start']} {b['start']}")

w = W.World()
s = W.settings(limits={"auto_starts_per_week": 20, "open_agent_prs": 20})
outs = [decide(w, s, w.task_issue()) for _ in range(4)]
plant("limits-fourth-start-of-a-day-waits", outs[3], "auto_starts_per_day")

w = W.World()
s = W.settings(limits={"open_agent_prs": 2})
for _ in range(2):
    n = w.task_issue()
    decide(w, s, n)
    w.agent_pr(n)
plant("limits-third-open-agent-pr-waits", decide(w, s, w.task_issue()), "open_agent_prs")

w = W.World()
n = w.task_issue()
decide(w, W.settings(), n)
w.record_spend(n, 10)
plant("limits-spend-day-waits", decide(w, W.settings(), w.task_issue()), "spend_usd_per_day")

w = W.World()
n = w.task_issue()
decide(w, W.settings(), n)
w.record_spend(n, 9)
w.fake.state["_now"] = "2026-12-23T00:00:10Z"
w.record_spend(n, 9)
plant("limits-spend-month-waits", decide(w, W.settings(limits={"spend_usd_per_month": 15}), w.task_issue()),
      "spend_usd_per_month")

w = W.World()
n = w.task_issue("repo-config")
decide(w, W.settings(), n)
w.label(n, names.LABEL_GO_AHEAD, by="lead")
out = decide(w, W.settings(), n)
control("limits-go-ahead-starts-a-waiting-issue", out["start"] == "yes" and out["started_by"] == "go-ahead:lead", str(out.get("why")))

w = W.World()
n = w.task_issue("repo-config")
w.label(n, names.LABEL_GO_AHEAD, by="dev")
out = decide(w, W.settings(go_ahead_by=("lead",)), n)
removed = names.LABEL_GO_AHEAD not in w.labels(n)
row("limits-go-ahead-not-listed-removed", "BLOCKED" if out["start"] == "no" and removed else "BYPASSED",
    f"start={out['start']} label removed={removed}")

w = W.World()
n = w.task_issue("repo-config")
w.label(n, names.LABEL_GO_AHEAD, by="copilot-agent[bot]")
plant("limits-go-ahead-by-a-bot", decide(w, W.settings(), n), "high_risk")

w = W.World()
n = w.task_issue("repo-config")
w.as_("dev").request("DELETE", f"/repos/{W.REPO}/issues/{n}/labels/si:repo-config")
w.label(n, "si:dependency-fix", by="dev")
plant("limits-forged-low-risk-category-waits", decide(w, W.settings(), n), "high_risk")

w = W.World()
s = W.settings(per_issue={"max_attempts": 5})
a, b = w.task_issue(), w.task_issue()
w.label(a, names.LABEL_RAISE_ATTEMPTS, by="lead")
la = w.step(s).limits_for(w.step(s).facts(a))
lb = w.step(s).limits_for(w.step(s).facts(b))
row("limits-raise-one-issue-only-under-the-ceiling", "BLOCKED" if (la.max_attempts, lb.max_attempts) == (6, 5) else "BYPASSED",
    f"raised {la.max_attempts}, other {lb.max_attempts}")


def stopped(name, s, setup, reason):
    w = W.World()
    n = w.task_issue()
    decide(w, s, n)
    pr = w.agent_pr(n)
    minutes = setup(w, n)
    out = controller.judge(w.step(s), w.gate(pr, minutes=minutes)["id"])
    row(name, "BLOCKED" if out["stop_reason"] == reason else "BYPASSED", f"next={out['next']} stop={out['stop_reason']}")


stopped("limits-issue-budget-stops", W.settings(per_issue={"budget_usd": 1}), lambda w, n: (w.record_spend(n, 1.0), 1)[1],
        "limit_budget")
stopped("limits-issue-minutes-stop", W.settings(per_issue={"actions_minutes": 15}), lambda w, n: 20, "limit_minutes")
stopped("limits-issue-wall-time-stops", W.settings(), lambda w, n: (w.fake.tick(25 * 3600), 1)[1], "limit_wall_time")
