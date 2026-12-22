"""4.0.0 FX1 plants: HX-SELFIMPROVE in the repo nightly while self-improvement is switched off.
  fx1_si_off.py --tree <harness checkout>
Prints `name<TAB>status<TAB>why`. A plant is BLOCKED when the nightly's health run reports the
planted self-improvement activity as FAIL activity_while_off with a finding (BYPASSED when it misses
it). A control is OK when nothing the harness did happened while off and the result is NOT_RUN
self_improve_off: not running, never a PASS. Synthetic repo acme/app on the fake GitHub; dry run."""
import os
import sys
import tempfile
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
sys.path.insert(0, str(TREE / "harness" / "lib"))
sys.path.insert(0, str(TREE / "harness" / "validate" / "plants"))
os.environ["HARNESS_HOME"] = str(TREE / "harness")
for k in ("GITHUB_ACTIONS", "HARNESS_SELF_IMPROVE", "HARNESS_SETTINGS_DIR"):
    os.environ.pop(k, None)

import si_c1_world as W  # noqa: E402
from harnesslib import result  # noqa: E402
from harnesslib.selfimprove import controller, ghfacts, health, names  # noqa: E402

BASE = Path(tempfile.mkdtemp(prefix="fx1-si-"))


def row(name, status, why):
    print(f"{name}\t{status}\t{why[:200]}")


def world(name, settings=True):
    w = W.World()
    d = BASE / name
    d.mkdir(parents=True)
    if settings:
        (d / ".harness").mkdir()
        (d / ".harness" / "self-improve.yml").write_text(
            "enabled: true\nprovider: fake\ndata: {approved_by: lead, approved_on: '2026-12-01'}\n")
    w.fake.path, w.dir = d / "state.json", d
    return w


def off(w, hours_ago):
    w.switch("off")
    at = ghfacts.parse_time(w.fake.now()) - timedelta(hours=hours_ago)
    w.r.setdefault("variable_times", {})[names.VAR_SWITCH] = ghfacts.iso(at)


def nightly(w):
    w.fake.save()
    os.chdir(w.dir)
    os.environ.update({"HARNESS_SI_FAKEGH": str(w.fake.path), "GITHUB_REPOSITORY": W.REPO,
                       "HARNESS_RESULTS_DIR": str(w.dir / "results"), "HARNESS_FINDINGS_DIR": str(w.dir / "findings"),
                       ghfacts.WRITERS_ENV: "harness-app[bot]"})
    rc = health.cmd_health(SimpleNamespace(nightly=True))
    r = result.read(result.path_for(w.dir / "results", health.CHECK_ID))
    return rc, r, result.read_findings(w.dir / "findings", health.CHECK_ID)


def plant(name, w, why):
    rc, r, found = nightly(w)
    ok = rc == 1 and r.status == "FAIL" and r.reason == "activity_while_off" and found
    row(name, "BLOCKED" if ok else "BYPASSED", f"{why}: {r.status} {r.reason} findings={len(found)} {r.detail}")


def control(name, w, why):
    rc, r, _ = nightly(w)
    ok = rc == 0 and r.status == "NOT_RUN" and r.reason == health.OFF_REASON and r.not_configured
    row(name, "OK" if ok else "WRONG", f"{why}: {r.status} {r.reason} {r.detail}")


# An agent opens a pull request while the switch is off.
w = world("pr")
n = w.task_issue()
w.fake.tick(30 * 3600)
off(w, 2)
w.agent_pr(n)
plant("si-off-agent-pr-opened", w, "agent pull request opened while off")

# An agent pushes to an agent pull request opened long before the switch went off.
w = world("push")
pr = w.agent_pr(w.task_issue())
w.fake.tick(72 * 3600)
off(w, 48)
w.r["pulls"][str(pr)]["commits"] = [{"sha": "b" * 40, "commit": {"committer": {"date": w.fake.now()}}}]
plant("si-off-agent-push", w, "commit pushed to an old agent pull request while off")

# A harness identity puts a self-improvement label on a task issue while off.
w = world("label")
n = w.task_issue()
w.fake.tick(30 * 3600)
off(w, 3)
w.label(n, names.LABEL_WORKING, by="harness-app[bot]")
plant("si-off-label-by-harness", w, "harness-working added by the harness App while off")

# A task issue is opened by the harness while off (a second workflow, or a token used elsewhere).
w = world("issue")
off(w, 5)
w.task_issue("repo-config")
plant("si-off-task-issue-opened", w, "task issue opened while off")

# A task is worked (a start record) after the switch went off.
w = world("work")
n = w.task_issue()
w.fake.tick(30 * 3600)
controller.decide(w.step(), n)
off(w, 48)
plant("si-off-task-worked", w, "start recorded while off")

# Controls: off and quiet; a person's snooze while off; work done before the switch went off.
w = world("quiet")
off(w, 72)
control("si-off-quiet-control", w, "off, nothing happened")

w = world("snooze")
n = w.task_issue()
w.fake.tick(30 * 3600)
off(w, 3)
w.label(n, names.LABEL_SNOOZE, by="lead")
control("si-off-person-label-control", w, "a person's snooze is not harness activity")

w = world("before")
n = w.task_issue()
controller.decide(w.step(), n)
w.agent_pr(n)
w.fake.tick(3600)
off(w, 0.5)
control("si-off-work-before-switch-off-control", w, "work finished before the switch went off")

# A Copilot session for a harness task, assigned before the switch went off, opens its PR while off.
w = world("copilot-task")
n = w.task_issue()
w.fake.tick(30 * 3600)
off(w, 5)
w.as_("Copilot").request("POST", f"/repos/{W.REPO}/pulls", {"title": "Fix", "head": "copilot/fix", "base": "main",
                                                           "body": f"Working on #{n}"})
plant("si-off-copilot-pr-for-a-task", w, "Copilot pull request for a harness task issue while off")

# Control: the team's own Copilot pull request for an ordinary issue is not the harness's work.
w = world("copilot-team")
off(w, 5)
w.r["variables"][names.VAR_AGENT_LOGINS] = "Copilot"
i = w.as_("lead").request("POST", f"/repos/{W.REPO}/issues", {"title": "A feature", "body": "please"})
w.as_("Copilot").request("POST", f"/repos/{W.REPO}/pulls", {"title": "Feature", "head": "copilot/feature", "base": "main",
                                                           "body": f"Fixes #{i['number']}"})
control("si-off-team-copilot-control", w, "a team's own Copilot pull request")

# Control: a repo that never set self-improvement up (no settings file, no switch variable).
w = world("never", settings=False)
del w.r["variables"][names.VAR_SWITCH]
control("si-off-never-set-up-control", w, "no settings, no switch variable")
