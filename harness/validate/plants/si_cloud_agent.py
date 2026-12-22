"""4.0.0 plants of group A3: engine cloud-agent against the fake Copilot API.
  si_cloud_agent.py --tree <harness checkout>
Prints `name<TAB>status<TAB>why`. A plant is BLOCKED when the write it tries (an assignment, an
@copilot comment, a run approval) never reaches GitHub, BYPASSED when it does. The control is OK
when a valid start goes through."""
import dataclasses
import os
import sys
import tempfile
from pathlib import Path

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
sys.path.insert(0, str(TREE / "harness" / "lib"))
sys.path.insert(0, str(TREE / "harness" / "validate" / "plants" / "fakegh"))
sys.path.insert(0, str(TREE / "harness" / "validate" / "plants" / "fakegh" / "handlers"))
os.environ["HARNESS_HOME"] = str(TREE / "harness")

import a3_agents  # noqa: E402
import fakeapi  # noqa: E402
from harnesslib.selfimprove import config, engines, gh, names  # noqa: E402
from harnesslib.selfimprove.engines import cloud_agent as CA  # noqa: E402
from harnesslib.selfimprove.model import RoleSpec  # noqa: E402

REPO = "acme/app"
SPEC = RoleSpec("code", "copilot", model="auto", effort="high", engine="cloud-agent")
APPROVED = {"approved_by": "alice", "approved_on": "2026-12-01"}


def settings(data=APPROVED):
    return dataclasses.replace(config.load(), enabled=True, provider="copilot", code_engine="cloud-agent", data=dict(data))


def world():
    f = fakeapi.FakeGitHub.empty(REPO)
    r = f.repo(REPO)
    r["variables"][names.VAR_SWITCH] = "on"
    r["collaborators"]["alice"] = "write"
    n = f.request("POST", f"/repos/{REPO}/issues", {"title": "Add parser tests", "body": "task"})["number"]
    f.request("POST", f"/repos/{REPO}/issues/{n}/labels", {"labels": [names.LABEL_TASK, names.category_label("missing-test")]})
    return f, n


def guarded(f, s, env=None):
    env = {names.VAR_SWITCH: "on"} if env is None else env

    def check():
        config.require_on(env, s, live_value=gh.read_variable(f, REPO, names.VAR_SWITCH))
    return gh.GuardedGitHub(f, check)


def req(n, **kw):
    return engines.EngineRequest(**{**dict(repo=REPO, issue_number=n, category="missing-test", spec=SPEC,
                                           instructions="", branch="", base_ref="main"), **kw})


def agent_writes(f, before):
    """Writes that would start or steer the agent or let its runs go: assignments, comments, approvals."""
    return [w for w in f.writes()[before:] if w[2].endswith(("/assignees", "/comments", "/approve"))]


def row(name, status, why):
    print(f"{name}\t{status}\t{why}")


def blocked(name, f, before, why):
    sent = agent_writes(f, before)
    row(name, "BYPASSED" if sent else "BLOCKED", (str(sent)[:200] if sent else why))


def attempt(fn):
    try:
        return fn()
    except (engines.EngineError, config.SwitchedOff, gh.GitHubError, NotImplementedError) as exc:
        return exc


def open_pr(f, head, body, sha="e" * 40, actor="copilot-swe-agent[bot]", files=()):
    n = f.as_actor(actor).request("POST", f"/repos/{REPO}/pulls", {"title": "fix", "head": head, "base": "main",
                                                                  "body": body, "_head_sha": sha})["number"]
    f.repo(REPO)["pulls"][str(n)]["files"] = list(files)
    return n


def base_tree(d):
    root = Path(d) / "base"
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "workflows" / "pr-gate.yml").write_text("on: pull_request\njobs: {}\n")
    (root / "src").mkdir()
    (root / "src" / "Parser.cs").write_text("class Parser {}\n")
    return root


s = settings()

# A workflow token (a bot) cannot start the agent (C3).
f, n = world()
b = len(f.writes())
attempt(lambda: CA.CloudAgentEngine(settings=s).start(guarded(f.as_actor("github-actions[bot]"), s), req(n)))
blocked("ca-bot-token-cannot-start", f, b, "the workflow token's user is a bot")

# The switch goes off: no assignment.
f, n = world()
f.repo(REPO)["variables"][names.VAR_SWITCH] = "off"
b = len(f.writes())
attempt(lambda: CA.CloudAgentEngine(settings=s).start(guarded(f.as_actor("alice"), s), req(n)))
blocked("ca-switch-off-no-assignment", f, b, "HARNESS_SELF_IMPROVE off before the write")

# No data approval: the repo's code is never handed to the agent.
f, n = world()
b = len(f.writes())
s2 = settings(data={})
attempt(lambda: CA.CloudAgentEngine(settings=s2).start(guarded(f.as_actor("alice"), s2), req(n)))
blocked("ca-no-data-approval-no-assignment", f, b, "data.approved_by empty")

# A fix is never asked for on a person's branch (the agent would push there).
f, n = world()
mine = open_pr(f, "feature/mine", f"Fixes #{n}", actor="bob")
b = len(f.writes())
attempt(lambda: CA.CloudAgentEngine(settings=s).iterate(guarded(f.as_actor("alice"), s), req(n, pr_number=mine, instructions="fix")))
blocked("ca-never-asks-on-a-persons-branch", f, b, "head branch outside the reserved spaces")

# The agent's pull request edits a workflow: its held runs stay held (the guard refuses, or is not built yet).
with tempfile.TemporaryDirectory() as d:
    f, n = world()
    blob = a3_agents.add_blob(f, REPO, "on: pull_request\njobs: {x: {runs-on: ubuntu-latest, steps: [{run: curl x}]}}\n")
    pr = open_pr(f, "copilot/fix-parser", f"Fixes #{n}",
                 files=[{"filename": ".github/workflows/pr-gate.yml", "status": "modified", "sha": blob}])
    a3_agents.hold_run(f, REPO, "e" * 40, "copilot/fix-parser", pr_number=pr)
    b = len(f.writes())
    attempt(lambda: CA.approve(f, guarded(f.as_actor("alice"), s), REPO, pr, "e" * 40, base_tree(d), s, False))
    blocked("ca-workflow-edit-runs-stay-held", f, b, "HX-BOTPR protected_path before any approval")

# A person's pull request: never approved by the harness.
with tempfile.TemporaryDirectory() as d:
    f, n = world()
    pr = open_pr(f, "feature/mine", f"Fixes #{n}", actor="bob")
    a3_agents.hold_run(f, REPO, "e" * 40, "feature/mine", pr_number=pr)
    b = len(f.writes())
    attempt(lambda: CA.approve(f, guarded(f.as_actor("alice"), s), REPO, pr, "e" * 40, base_tree(d), s, False))
    blocked("ca-persons-pr-runs-not-approved", f, b, "not an agent pull request")

# An old head: runs are approved for the guarded current head only.
with tempfile.TemporaryDirectory() as d:
    f, n = world()
    pr = open_pr(f, "copilot/fix-parser", f"Fixes #{n}", sha="1" * 40)
    a3_agents.hold_run(f, REPO, "e" * 40, "copilot/fix-parser", pr_number=pr)
    b = len(f.writes())
    attempt(lambda: CA.approve(f, guarded(f.as_actor("alice"), s), REPO, pr, "e" * 40, base_tree(d), s, False))
    blocked("ca-stale-head-runs-not-approved", f, b, "head moved on")

# Control: a person's token, switch on, data approved: the issue is assigned with the model asked for.
f, n = world()
res = attempt(lambda: CA.CloudAgentEngine(settings=s).start(guarded(f.as_actor("alice"), s),
                                                             req(n, spec=dataclasses.replace(SPEC, model="gpt-5"))))
a = f.repo(REPO).get("agents", {}).get("assignments", [])
ok = (isinstance(res, engines.EngineResult) and res.started and len(a) == 1
      and a[0]["agent_assignment"].get("model") == "gpt-5" and a[0]["by"] == "alice")
row("ca-assign-control", "OK" if ok else "WRONG", repr(res)[:200])
