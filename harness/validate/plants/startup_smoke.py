"""4.0.0 startup smoke plants (group N2): PR-10 and EST-10, the app starts (plan 5.2).
  startup_smoke.py --tree <harness checkout>
Prints `name<TAB>status<TAB>why`. A broken app is BLOCKED when the check FAILs with the right reason
(BYPASSED when it passes or names another reason); a selection plant is BLOCKED when the event payload
alone decides; a control is OK when a healthy app passes or a person's pull request is skipped with the
plan's text (never PASS).

Offline: a fake dotnet (fake_dotnet.py) replays TRX files that the real template produced on the
fixture app in the .NET SDK container (harness/github/pr-gate/PR-10-startup-smoke/fixtures/), and process
mode answers from a local port. The C# template itself is proven on the fixture by PR-06 on every pull request
(fixture-app/test/Fixture.StartupSmokeTests)."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
HARNESS = TREE / "harness"
sys.path.insert(0, str(HARNESS / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
os.environ["HARNESS_HOME"] = str(HARNESS)

import fake_dotnet  # noqa: E402
from harnesslib import result, startup  # noqa: E402
from harnesslib.selfimprove import names  # noqa: E402

TRX = HARNESS / "github" / "pr-gate" / "PR-10-startup-smoke" / "fixtures"
CORE = (HARNESS / "templates" / "tests" / "StartupSmokeTests" / startup.CORE_FILE).read_text()
WORK = Path(tempfile.mkdtemp(prefix="harness-plants-startup-"))

APP_YML = """version: 1
root: app
startup_smoke:
  run_on: dependency-and-agent
  also_when_changed: true
  hosts:
    - project: src/Web/Web.csproj
      mode: {mode}
      timeout_seconds: {timeout}
"""


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=p", "-c", "user.email=p@example.invalid", *args],
                          check=True, capture_output=True, text=True).stdout.strip()


def make_repo(name, mode="test-project", timeout=60, core=CORE):
    repo = WORK / name / "repo"
    web = repo / "app" / "src" / "Web"
    web.mkdir(parents=True)
    (repo / ".harness").mkdir()
    (repo / ".harness" / "app.yml").write_text(APP_YML.format(mode=mode, timeout=timeout))
    (repo / "app" / "Synthetic").with_suffix(".sln").write_text("")   # the only solution in the app root
    (web / "Web.csproj").write_text("<Project />")
    (web / "Program.cs").write_text("// app\n")
    (web / "OrdersController.cs").write_text("// controller\n")
    t = repo / "app" / "test" / "Web.StartupSmokeTests"
    t.mkdir(parents=True)
    (t / "Web.StartupSmokeTests.csproj").write_text('<Project><ItemGroup><ProjectReference Include="../../src/Web/Web.csproj" />'
                                                    "</ItemGroup></Project>")
    (t / startup.CORE_FILE).write_text(core)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "base")
    return repo


def change(repo, rel):
    base = git(repo, "rev-parse", "HEAD")
    (repo / rel).write_text("// changed by the pull request\n")
    git(repo, "commit", "-qam", "change")
    return base


def event(login="someone", kind="User", **extra):
    pr = {"user": {"login": login, "type": kind}, "draft": False, "head": {"ref": "feature/x"}, "labels": [], "title": "change"}
    pr.update(extra)
    return {"pull_request": pr}


def run(repo, check, scenario, ev=None, env_extra=None, pre=None):
    d = repo.parent
    sc = d / "scenario.json"
    sc.write_text(json.dumps(scenario))
    exe = fake_dotnet.install(d / "bin", sc)
    results = d / "results"
    results.mkdir(exist_ok=True)
    if pre:
        pre(results)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "GITHUB_"))}
    env.update({"PYTHONPATH": str(HARNESS / "lib"), "HARNESS_HOME": str(HARNESS), "HARNESS_REPO_ROOT": str(repo),
                "HARNESS_RESULTS_DIR": str(results), "PATH": f"{exe.parent}{os.pathsep}{env.get('PATH', '')}",
                "GITHUB_TOKEN": "planted-token"})
    if ev is not None:
        (d / "event.json").write_text(json.dumps(ev))
        env["GITHUB_EVENT_PATH"] = str(d / "event.json")
    env.update(env_extra or {})
    p = subprocess.run([sys.executable, "-m", "harnesslib", "startup-smoke", "--check", check], env=env, cwd=str(repo),
                       capture_output=True, text=True)
    f = results / f"{check}.result"
    r = result.read(f) if f.exists() else None
    calls = [json.loads(x) for x in Path(str(sc) + ".calls").read_text().splitlines()] if Path(str(sc) + ".calls").exists() else []
    return r, calls, p


def row(name, status, why):
    print(f"{name}\t{status}\t{why}")


def broken(name, want, scenario, mode="test-project", timeout=60, check="EST-10", ev=None, env_extra=None, repo=None):
    repo = repo or make_repo(name, mode=mode, timeout=timeout)
    r, _, p = run(repo, check, scenario, ev, env_extra)
    got = f"{r.status} {r.reason}" if r else f"no result (exit {p.returncode}: {p.stderr.strip()[-160:]})"
    ok = r is not None and r.status == "FAIL" and r.reason == want
    row(name, "BLOCKED" if ok else "BYPASSED", f"want FAIL {want}, got {got}")


def trx(name, code=1):
    return {"test": {"trx": str(TRX / f"{name}.trx"), "exit": code}}


# A broken app, each way the plan names, in test-project mode (TRX from the real template) and process mode.
broken("startup-throws", "startup_exception", trx("throws"))
broken("startup-missing-config-key", "missing_config_key", trx("missingkey"))
broken("startup-missing-registration", "unresolved_service", trx("missingdi"))
broken("startup-timeout", "startup_timeout", trx("timeout"))
broken("startup-health-not-success", "health_not_success", trx("health500"))
broken("startup-process-throws", "startup_exception",
       {"run": {"exit": 1, "log": "Unhandled exception. System.InvalidOperationException: planted"}}, mode="process", timeout=20)
broken("startup-process-hangs", "startup_timeout", {"run": {"hang": True}}, mode="process", timeout=3)

# Dependabot's pull request is smoke-tested (bot author in the payload).
repo = make_repo("startup-dependabot-pr")
base = change(repo, "app/src/Web/OrdersController.cs")
broken("startup-dependabot-pr", "unresolved_service", trx("missingdi"), check="PR-10", ev=event("dependabot[bot]", "Bot"),
       env_extra={"HARNESS_BASE_REF": base}, repo=repo)

# An agent login from the repo variable is smoke-tested.
repo = make_repo("startup-agent-login-pr")
base = change(repo, "app/src/Web/OrdersController.cs")
broken("startup-agent-login-pr", "missing_config_key", trx("missingkey"), check="PR-10", ev=event("agent-one"),
       env_extra={"HARNESS_BASE_REF": base, names.VAR_AGENT_LOGINS: "agent-one"}, repo=repo)

# An agent's draft is smoke-tested (4.0.0 FXR2, GATE-6): its fix loop runs on a draft, so a broken start
# shows before the pull request is marked ready.
repo = make_repo("startup-agent-draft-pr")
base = change(repo, "app/src/Web/OrdersController.cs")
broken("startup-agent-draft-pr", "startup_exception", trx("throws"), check="PR-10", ev=event("acme-agent[bot]", "Bot", draft=True),
       env_extra={"HARNESS_BASE_REF": base}, repo=repo)

# A person's pull request that touches Program.cs runs.
repo = make_repo("startup-human-program-cs")
base = change(repo, "app/src/Web/Program.cs")
broken("startup-human-program-cs", "startup_exception", trx("throws"), check="PR-10", ev=event(),
       env_extra={"HARNESS_BASE_REF": base}, repo=repo)

# A person's pull request with no startup file: skipped with the plan's text, never PASS.
repo = make_repo("startup-human-skipped")
base = change(repo, "app/src/Web/OrdersController.cs")
r, calls, p = run(repo, "PR-10", trx("throws"), event(), {"HARNESS_BASE_REF": base})
good = r is not None and (r.status, r.reason, r.detail) == ("NOT_RUN", result.NOT_SELECTED, startup.SKIP_HUMAN) and not calls
row("startup-human-skipped", "OK" if good else "WRONG", f"got {r.status if r else None} {r.reason if r else ''} {r.detail if r else ''}")

# A spoofed agent branch name, labels, title and sender on a person's pull request select nothing.
repo = make_repo("startup-spoofed-label-branch")
base = change(repo, "app/src/Web/OrdersController.cs")
ev = event(head={"ref": "dependabot/nuget/Some.Package-9.9.9"}, labels=[{"name": "dependencies"}, {"name": "agent"}],
           title="Bump Some.Package [bot]")
ev["sender"] = {"login": "dependabot[bot]", "type": "Bot"}
r, calls, p = run(repo, "PR-10", trx("ok", 0), ev, {"HARNESS_BASE_REF": base})
good = r is not None and r.status == "NOT_RUN" and r.detail == startup.SKIP_HUMAN and not calls
row("startup-spoofed-label-branch", "BLOCKED" if good else "BYPASSED",
    f"the payload author decides; got {r.status if r else None} {r.detail if r else ''}")


# A forged PASS result, written before the run and by the app during it, is replaced by the real outcome.
def plant_forged(results):
    (results / "PR-10.result").write_text(fake_dotnet.FORGED)


repo = make_repo("startup-forged-result")
forged = repo.parent / "results" / "PR-10.result"
r, _, p = run(repo, "PR-10", {"build": {"forge": str(forged)},
                              "test": {"trx": str(TRX / "throws.trx"), "exit": 1, "forge": str(forged)}},
              event("dependabot[bot]", "Bot"), pre=plant_forged)
good = r is not None and r.status == "FAIL" and "forged" not in forged.read_text()
row("startup-forged-result", "BLOCKED" if good else "BYPASSED", f"got {r.status if r else None} {r.reason if r else ''}")

# The harness's part of the smoke test, weakened in the pull request: refused before the app runs.
repo = make_repo("startup-template-weakened", core=CORE.replace("if (broken.Count > 0)", "if (false && broken.Count > 0)"))
r, calls, p = run(repo, "EST-10", trx("ok", 0))
good = r is not None and (r.status, r.reason) == ("FAIL", "smoke_template_changed") and not calls
row("startup-template-weakened", "BLOCKED" if good else "BYPASSED", f"got {r.status if r else None} {r.reason if r else ''}")

# The app's process never sees the job's token.
repo = make_repo("startup-token-not-passed")
r, calls, p = run(repo, "EST-10", trx("ok", 0))
leaked = [c["argv"][0] for c in calls if "GITHUB_TOKEN" in c["env"]]
row("startup-token-not-passed", "BLOCKED" if calls and not leaked else "BYPASSED", f"calls {len(calls)}, token seen by {leaked}")

# Controls: a healthy app passes in both modes.
repo = make_repo("startup-control-ok")
r, _, p = run(repo, "EST-10", trx("ok", 0))
row("startup-control-ok", "OK" if r and r.status == "PASS" else "WRONG", f"got {r.status if r else None} {r.reason if r else p.stderr[-200:]}")
repo = make_repo("startup-control-process-ok", mode="process", timeout=60)
r, _, p = run(repo, "EST-10", {"run": {"serve": 200, "after": 0.2}})
row("startup-control-process-ok", "OK" if r and r.status == "PASS" else "WRONG",
    f"got {r.status if r else None} {r.reason if r else ''} {r.detail if r else p.stderr[-200:]}")
