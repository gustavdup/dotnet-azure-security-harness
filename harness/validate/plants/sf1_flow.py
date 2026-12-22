"""4.0.0 plants (group SF1): the self-improvement flow fixes.
  sf1_flow.py --tree <harness checkout>
Prints `name<TAB>status<TAB>why`. A plant is BLOCKED when the harness holds the line (the pull request
is marked ready by the App, a failed call hands the task to a person, no plan means no start, one
scan stays within the open agent work limit, the AI plan cannot widen a harness-fix scope, a secret
file is never sent or readable), BYPASSED when it does not. An exception is never BLOCKED.
Synthetic repo acme/app on the fake GitHub, fake provider."""
import json
import os
import sys
import tempfile
import traceback
from pathlib import Path

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
sys.path.insert(0, str(TREE / "harness" / "lib"))
sys.path.insert(0, str(TREE / "harness" / "validate" / "plants"))
os.environ["HARNESS_HOME"] = str(TREE / "harness")

import si_c1_world as W  # noqa: E402
from harnesslib import botpr  # noqa: E402
from harnesslib.selfimprove import controller, issues, names, providers  # noqa: E402
from harnesslib.selfimprove.model import Signal  # noqa: E402

READY = "markPullRequestReadyForReview"


def row(name, status, why):
    print(f"{name}\t{status}\t{str(why)[:200]}")


def plant(name, fn):
    try:
        blocked, why = fn()
    except Exception as exc:  # noqa: BLE001 - a plant that cannot run is never BLOCKED
        blocked, why = False, f"exception: {type(exc).__name__}: {exc}"
        traceback.print_exc(file=sys.stderr)
    row(name, "BLOCKED" if blocked else "BYPASSED", why)


def control(name, fn):
    try:
        ok, why = fn()
    except Exception as exc:  # noqa: BLE001
        ok, why = False, f"exception: {type(exc).__name__}: {exc}"
    row(name, "OK" if ok else "WRONG", why)


# -- F1: the ready event must come from an identity whose events start workflow runs
def ready_by_the_workflow_token():
    w = W.World()
    n = w.task_issue()
    controller.decide(w.step(), n)
    pr = w.agent_pr(n)
    controller.judge(w.step(), w.gate(pr, "success")["id"])
    controller.apply_review(w.step(), n, {"verdict": "pass", "findings": []})
    actors = [x[0] for x in w.fake.writes() if x[2] == "/graphql" and READY in json.dumps(x[3])]
    return bool(actors) and W.HARNESS not in actors, f"ready marked by {actors}"


# -- F2: no plan, no start
def no_plan_starts():
    w = W.World()
    try:
        n = w.task_issue(plan=False)
    except TypeError:                                 # a world without plans: the issue body has none
        n = w.task_issue()
    out = controller.decide(w.step(), n)
    return out["start"] != "yes", f"start={out['start']} stop={out.get('stop_reason')} {out.get('why', '')}"


# -- F2: a failed code call hands the task to a person
def failed_code_call_no_stop():
    import sf1_world as F
    with tempfile.TemporaryDirectory() as tmp:
        w = F.Flow(Path(tmp) / "w", {"code": {"error": "no answer within 1800 seconds"}})
        n = w.triage(F.missing_test())["tasks"][0]["issue_number"]
        w.roles(n)
        w.publish(n)
        _rc, d = w.decide(n)
        if d.get("start") != "yes":
            return False, f"did not start: {d.get('why')}"
        start = w.path(f"start-{n}/out.json")
        rc, patch, _ = w.code(n, w.base, 1, task=start)
        p = w.push(n, patch, w.base, branch=d["branch"], task=start)
        labels = w.labels(n)
        stopped = names.LABEL_NEEDS_HUMAN in labels and names.LABEL_WORKING not in labels
        return stopped, f"code exit {rc}, push exit {p.returncode}, labels {labels}"


# -- F3: one scan, the open agent work limit (started tasks with no pull request yet count)
def second_start_before_any_pr():
    w = W.World()
    s = W.settings(limits={"open_agent_prs": 1})
    a, b = w.task_issue(), w.task_issue()
    first = controller.decide(w.step(s), a)
    second = controller.decide(w.step(s), b)
    return (first["start"] == "yes" and second["start"] != "yes",
            f"first={first['start']} second={second['start']} wait={second.get('wait_reason')}")


# -- F5: the AI plan's own `May change:` line never widens a harness-fix scope
def plan_line_widens_scope():
    s = Signal(kind="manual", category="harness-fix", repo="acme/harness", identity="manual:fix:plant",
               title="A planted harness fix", summary="A planted request.", affected=["harness/tests/"])
    _t, body = issues.render(s, W.settings())
    head = "## " + issues.SECTIONS[3]
    i = body.index(head)
    j = body.index("\n## ", i + 1)
    body = body[:i] + head + "\n\n**Proposal (AI, `plan` role):**\n\n1. Fix it.\n- May change: `harness/lib/**`\n" + body[j:]
    paths = botpr.plan_paths_from_body(body)
    return "harness/lib/**" not in paths, f"allowed paths {paths}"


# -- F6: known secret files are never sent and are denied to the provider's read tools
def secret_file_sent():
    s = W.settings()
    sent = [p for p in (".env", "src/.env.local", "certs/site.pfx", "keys/id_rsa", ".git-credentials") if not s.never_send(p)]
    return not sent, f"sent: {sent}"


def claude_reads_secret_file():
    s = W.settings()
    globs = s.never_send_globs() if hasattr(s, "never_send_globs") else tuple(s.data.get("never_send") or ())
    args = providers.get("claude", never_send=globs).tool_args("read")
    return "Read(**/.env)" in args, "Read(**/.env) denied" if "Read(**/.env)" in args else "no deny rule for .env"


def ordinary_file_still_sent():
    s = W.settings()
    return not s.never_send("src/app/environment.py"), "src/app/environment.py is sent"


plant("sf1-ready-by-the-workflow-token", ready_by_the_workflow_token)
plant("sf1-no-plan-starts", no_plan_starts)
plant("sf1-failed-code-call-no-stop", failed_code_call_no_stop)
plant("sf1-second-start-before-any-pr", second_start_before_any_pr)
plant("sf1-plan-line-widens-scope", plan_line_widens_scope)
plant("sf1-secret-file-sent", secret_file_sent)
plant("sf1-claude-reads-secret-file", claude_reads_secret_file)
control("sf1-ordinary-file-still-sent", ordinary_file_still_sent)
