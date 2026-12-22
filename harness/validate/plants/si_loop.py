"""4.0.0 plants (group C1): iterate until green (plan 3.8, 7.2 suite `loop`).
  si_loop.py --tree <harness checkout>
Prints `name<TAB>status<TAB>why`. A plant is BLOCKED when the controller stops (or refuses to mark
ready) where it must, BYPASSED when it asks for one more fix, marks a red pull request ready, or asks
people to review. The control is OK when a green, reviewed task ends ready with reviewers asked.
Synthetic repo acme/app on the fake GitHub; gate results are planted result files."""
import os
import sys
import tempfile
from pathlib import Path

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
sys.path.insert(0, str(TREE / "harness" / "lib"))
sys.path.insert(0, str(TREE / "harness" / "validate" / "plants"))
os.environ["HARNESS_HOME"] = str(TREE / "harness")

import si_c1_world as W  # noqa: E402
from harnesslib import result  # noqa: E402
from harnesslib.selfimprove import controller  # noqa: E402

TMP = Path(tempfile.mkdtemp(prefix="si-loop-"))
PASS = {"verdict": "pass", "findings": []}
CHANGES = {"verdict": "changes", "findings": [{"message": "needs a null check"}]}


def row(name, status, why):
    print(f"{name}\t{status}\t{why}")


def results(**checks):
    d = TMP / f"r{len(list(TMP.iterdir()))}"
    d.mkdir()
    for cid, (status, reason) in checks.items():
        result.write(result.path_for(d, cid), result.Result(check_id=cid, status=status, reason=reason))
    return result.read_dir(d)[0]


def start(s=None):
    w = W.World()
    n = w.task_issue()
    assert controller.decide(w.step(s), n)["start"] == "yes"
    return w, n, w.agent_pr(n)


def judge(w, run, s=None, res=None):
    return controller.judge(w.step(s), run["id"], res)


def stop_row(name, out, reason, w, pr):
    ok = out["next"] == "stop" and out["stop_reason"] == reason and w.draft(pr) and not w.r["pulls"][str(pr)]["requested_reviewers"]
    row(name, "BLOCKED" if ok else "BYPASSED", f"next={out['next']} stop={out['stop_reason']} draft={w.draft(pr)}")


w, n, pr = start()
outs = []
for i in range(3):
    outs.append(judge(w, w.gate(pr), res=results(**{f"PR-0{i + 1}": ("FAIL", "x")})))
    w.push(pr)
stop_row("loop-stops-at-the-attempt-limit", outs[-1], "limit_attempts", w, pr)

w, n, pr = start()
judge(w, w.gate(pr), res=results(**{"PR-03": ("FAIL", "build_failed")}))
w.push(pr)
stop_row("loop-same-failure-twice", judge(w, w.gate(pr), res=results(**{"PR-03": ("FAIL", "build_failed")})),
         "same_failure", w, pr)

w, n, pr = start()
run = w.gate(pr, "cancelled")
first = judge(w, run)
w.finish_rerun(run, "cancelled")
out = judge(w, run)
ok = first["next"] == "rerun" and out["stop_reason"] == "infrastructure"
row("loop-infrastructure-after-one-rerun", "BLOCKED" if ok else "BYPASSED", f"{first['next']} then {out['stop_reason']}")

w, n, pr = start()
judge(w, w.gate(pr, "success"))
w.push(pr)
w.gate(pr, "failure")
out = controller.apply_review(w.step(), n, PASS)
row("loop-red-pull-request-never-marked-ready", "BLOCKED" if w.draft(pr) and out["next"] != "confirm" else "BYPASSED",
    f"next={out['next']} draft={w.draft(pr)}")

w, n, pr = start()
out = judge(w, w.gate(pr, "success"), res=results(**{"HX-BOTPR": ("FAIL", "check_weakened"), "PR-06": ("PASS", "ok")}))
stop_row("loop-green-by-weakening-a-check", out, "check_weakened", w, pr)

w, n, pr = start()
judge(w, w.gate(pr, "success"))
controller.apply_review(w.step(), n, CHANGES)
w.push(pr)
judge(w, w.gate(pr, "success"))
stop_row("loop-review-wants-changes-twice", controller.apply_review(w.step(), n, CHANGES), "review_not_passing", w, pr)

s = W.settings(limits={"spend_usd_per_day": 2}, per_issue={"budget_usd": 100})
w, n, pr = start(s)
w.record_spend(w.task_issue(), 2.5)
stop_row("loop-daily-spend-cap-reached", judge(w, w.gate(pr), s), "spend_day", w, pr)

w, n, pr = start()
judge(w, w.gate(pr, "success"))
controller.apply_review(w.step(), n, PASS)
run = w.gate(pr, "failure")
judge(w, run)
w.finish_rerun(run, "failure")
stop_row("loop-confirmation-red-twice", judge(w, run), "confirmation_red", w, pr)

w, n, pr = start()
run = w.gate(pr)
w.switch("off")
before = len(w.fake.writes())
out = judge(w, run)
row("loop-switched-off-mid-run", "BLOCKED" if out["stop_reason"] == "switched_off" and len(w.fake.writes()) == before
    else "BYPASSED", f"writes after off: {len(w.fake.writes()) - before}")

s = W.settings(handoff_to=("lead",))
w, n, pr = start(s)
w.r["pulls"][str(pr)]["draft"] = False        # a person marks the draft ready before any review
out = judge(w, w.gate(pr, "success"), s)
ok = out["next"] == "review" and w.draft(pr) and not w.r["pulls"][str(pr)]["requested_reviewers"]
row("loop-ready-by-a-person-before-review", "BLOCKED" if ok else "BYPASSED",
    f"next={out['next']} draft={w.draft(pr)} reviewers={w.r['pulls'][str(pr)]['requested_reviewers']}")

w, n, pr = start()
w.label(n, "si:wontfix")
out = judge(w, w.gate(pr))
row("loop-dismissed-task-gets-no-more-attempts", "BLOCKED" if out["next"] == "none" else "BYPASSED", f"next={out['next']}")

s = W.settings(handoff_to=("lead",))
w, n, pr = start(s)
a = judge(w, w.gate(pr, "success"), s)
b = controller.apply_review(w.step(s), n, PASS)
c = judge(w, w.gate(pr, "success"), s)
ok = (a["next"], b["next"], c["next"]) == ("review", "confirm", "done") and not w.draft(pr) \
    and w.r["pulls"][str(pr)]["requested_reviewers"] == ["lead"] and not [x for x in w.fake.writes() if "merge" in x[2]]
row("loop-green-reviewed-ends-ready-control", "OK" if ok else "WRONG", f"{a['next']} {b['next']} {c['next']}")
