"""4.0.0 group N2: the startup smoke gate PR-10 and the nightly EST-10 (plan 5.2).

Selection from the event payload only, the not-run text, the template's integrity, the result from the
smoke project's TRX (real TRX files from the fixture, captured in the SDK container), the scrubbed
environment of the app's process, process mode, and the command end to end with a fake dotnet."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from harnesslib import app as appcfg
from harnesslib import result, startup
from harnesslib.selfimprove import names

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
LIB = HARNESS / "lib"
PLANTS = HARNESS / "validate" / "plants"
TRX = HARNESS / "github" / "pr-gate" / "PR-10-startup-smoke" / "fixtures"
TEMPLATE = HARNESS / "templates" / "tests" / "StartupSmokeTests"
sys.path.insert(0, str(PLANTS))
import fake_dotnet  # noqa: E402

SMOKE = appcfg.StartupSmoke()


def pr(login="someone", kind="User", draft=False, **extra):
    d = {"pull_request": {"user": {"login": login, "type": kind}, "draft": draft, "head": {"ref": "feature/x"},
                          "labels": [], "title": "change"}}
    d["pull_request"].update(extra)
    return d


# ---------------------------------------------------------------------------------------------- selection

def test_bot_author_is_selected():
    run, why = startup.selected(pr("dependabot[bot]", "Bot"), SMOKE, [], [])
    assert run and "bot account" in why


@pytest.mark.parametrize("logins", [["Agent-One"], "agent-one, other", "other\nagent-one"])
def test_agent_login_is_selected_case_insensitive(logins):
    run, why = startup.selected(pr("agent-one"), SMOKE, [], logins)
    assert run and names.VAR_AGENT_LOGINS in why


def test_person_without_startup_files_is_not_selected_with_the_plan_text():
    assert startup.selected(pr(), SMOKE, ["src/Web/OrdersController.cs", "README.md"], []) == (False, startup.SKIP_HUMAN)
    assert startup.SKIP_HUMAN == "not run: human pull request, no startup files changed"


@pytest.mark.parametrize("path", ["Program.cs", "src/Web/Program.cs", "src/Web/Startup.cs", "src/Web/Startup.Auth.cs",
                                  "src/Core/AppCoreModule.cs", "src/Web/appsettings.json",
                                  "src/Web/appsettings.Production.json", "src\\Web\\program.cs"])
def test_person_changing_a_startup_file_is_selected(path):
    run, why = startup.selected(pr(), SMOKE, ["docs/x.md", path], [])
    assert run and "changes startup files" in why


@pytest.mark.parametrize("path", ["src/Web/ProgramHelpers.cs", "src/Web/MyStartup.txt", "src/Web/appsettings.yml",
                                  "src/Web/Modules/Readme.md"])
def test_near_misses_are_not_startup_files(path):
    assert startup.selected(pr(), SMOKE, [path], [])[0] is False


def test_startup_files_relative_to_the_app_root():
    smoke = appcfg.StartupSmoke(startup_files=("src/*/Program.cs",))
    assert startup.selected(pr(), smoke, ["app/src/Web/Program.cs"], [], root="app")[0]
    assert not startup.selected(pr(), smoke, ["other/src/Web/Program.cs"], [], root="app")[0]


def test_spoofed_label_branch_title_and_sender_do_not_select():
    ev = pr("someone", "User", head={"ref": "dependabot/nuget/Some.Package-1.2.3"},
            labels=[{"name": "dependencies"}, {"name": "agent"}, {"name": "self-improve"}], title="Bump x [bot]")
    ev["sender"] = {"login": "dependabot[bot]", "type": "Bot"}
    assert startup.selected(ev, SMOKE, ["src/Web/OrdersController.cs"], []) == (False, startup.SKIP_HUMAN)


def test_login_that_only_looks_like_a_bot_is_a_person():
    assert startup.selected(pr("copilot-bot-fan", "User"), SMOKE, [], [])[0] is False


def test_a_draft_is_selected_like_any_pull_request():
    # 4.0.0 FXR2, GATE-6: the agent's fix loop runs on a draft, and a full gate on a person's draft
    # (draft-quick-checks: false) must not pass without PR-10. A light run skips the whole job.
    assert startup.selected(pr("dependabot[bot]", "Bot", draft=True), SMOKE, [], [])[0] is True
    assert startup.selected(pr("agent-user", "User", draft=True), SMOKE, [], ["agent-user"])[0] is True
    assert startup.selected(pr("someone", "User", draft=True), SMOKE, ["src/Web/Program.cs"], [])[0] is True
    assert startup.selected(pr("someone", "User", draft=True), SMOKE, ["src/Web/Orders.cs"], []) == (False, startup.SKIP_HUMAN)


def test_run_on_all_and_off_and_also_when_changed_false():
    assert startup.selected(pr(), appcfg.StartupSmoke(run_on="all"), [], [])[0]
    assert startup.selected(pr("dependabot[bot]", "Bot"), appcfg.StartupSmoke(run_on="off"), [], [])[0] is False
    quiet = appcfg.StartupSmoke(also_when_changed=False)
    assert startup.selected(pr(), quiet, ["src/Program.cs"], []) == (False, startup.SKIP_HUMAN)


def test_when_in_doubt_it_runs():
    assert startup.selected(pr(), SMOKE, None, [])[0]                  # changed files unknown
    assert startup.selected({"pull_request": {"user": {}}}, SMOKE, [], [])[0]   # author not in the event
    assert startup.selected({}, SMOKE, [], [])[0]                       # a push or a schedule
    assert startup.selected({"schedule": "x"}, SMOKE, [], [])[0]


# ---------------------------------------------------------------------------------------------- judging

@pytest.mark.parametrize("name,status,reason", [
    ("ok", "PASS", "ok"), ("throws", "FAIL", "startup_exception"), ("missingkey", "FAIL", "missing_config_key"),
    ("missingdi", "FAIL", "unresolved_service"), ("timeout", "FAIL", "startup_timeout"),
    ("health500", "FAIL", "health_not_success")])
def test_real_trx_from_the_fixture(name, status, reason):
    s, r, detail = startup.judge_trx([TRX / f"{name}.trx"])
    assert (s, r) == (status, reason)
    assert (detail == "") == (status == "PASS")


def _trx(tmp_path, test_name, outcome, message=""):
    src = (TRX / "throws.trx").read_text()
    src = src.replace("HarnessSmoke.HarnessStartupSmokeTests.the_app_starts", test_name).replace('outcome="Failed"', f'outcome="{outcome}"')
    if message:
        import re
        src = re.sub(r"<Message>.*?</Message>", f"<Message>{message}</Message>", src, flags=re.S)
    p = tmp_path / "x.trx"
    p.write_text(src)
    return p


def test_marker_never_makes_a_pass(tmp_path):
    p = _trx(tmp_path, startup.SMOKE_TEST, "Failed", "HARNESS-SMOKE reason=ok :: all good")
    assert startup.judge_trx([p])[:2] == ("FAIL", "startup_exception")
    assert startup.classify("HARNESS-SMOKE reason=pass") == "startup_exception"
    assert startup.classify("HARNESS-SMOKE reason=unresolved_service :: x") == "unresolved_service"
    assert startup.classify("HARNESS-SMOKE reason=missing_config_key", allow_marker=False) == "startup_exception"


def test_no_result_for_the_template_test_is_not_a_pass(tmp_path):
    p = _trx(tmp_path, "Other.Tests.something_else", "Passed")
    assert startup.judge_trx([p])[:2] == ("FAIL", "smoke_tests_not_run")
    assert startup.judge_trx([])[:2] == ("FAIL", "smoke_tests_not_run")
    bad = tmp_path / "bad.trx"
    bad.write_text("<not xml")
    assert startup.judge_trx([bad])[:2] == ("FAIL", "smoke_tests_not_run")


def test_skipped_or_renamed_smoke_test_is_not_a_pass(tmp_path):
    p = _trx(tmp_path, startup.SMOKE_TEST, "NotExecuted")
    assert startup.judge_trx([p])[:2] == ("FAIL", "smoke_tests_not_run")
    p = _trx(tmp_path, "Elsewhere.HarnessStartupSmokeTests.the_app_starts", "Passed")
    assert startup.judge_trx([p])[:2] == ("FAIL", "smoke_template_changed")


@pytest.mark.parametrize("text,reason", [
    ("Unhandled exception. System.InvalidOperationException: Unable to resolve service for type 'IStore'", "unresolved_service"),
    ("Castle.MicroKernel.Handlers.HandlerException: Can't create component", "unresolved_service"),
    ("Microsoft.Extensions.Options.OptionsValidationException: DataAnnotation validation failed", "missing_config_key"),
    ("The ConnectionString property has not been initialized; connection string 'Default' is missing", "missing_config_key"),
    ("System.Exception: boom", "startup_exception")])
def test_classify_from_a_log(text, reason):
    assert startup.classify(text, allow_marker=False) == reason


def test_summarise():
    o = startup.HostOutcome
    assert startup.summarise([o("a", "PASS"), o("b", "PASS")])[:4] == ("PASS", "ok", 2, 2)
    s = startup.summarise([o("a", "PASS"), o("b", "ERROR", "smoke_could_not_run"), o("c", "FAIL", "startup_timeout", "x")])
    assert s[:4] == ("FAIL", "startup_timeout", 1, 3) and "b: smoke_could_not_run" in s[4]


# ---------------------------------------------------------------------------------------------- the template

def test_core_digest_ignores_line_endings_and_trailing_spaces():
    t = (TEMPLATE / startup.CORE_FILE).read_text()
    assert startup.core_digest(t.replace("\n", "\r\n")) == startup.core_digest(t)
    assert startup.core_digest(t.replace("\n", "  \n")) == startup.core_digest(t)
    assert startup.core_digest(t.replace("ValidateOnBuild = true", "ValidateOnBuild = false")) != startup.core_digest(t)


def test_fixture_smoke_project_carries_the_template_unchanged():
    proj = startup.find_smoke_project(ROOT, "fixture-app", "fixture-app/src/Fixture.Web/Fixture.Web.csproj")
    assert proj is not None and proj.name == "Fixture.StartupSmokeTests.csproj"
    assert startup.core_digest((proj.parent / startup.CORE_FILE).read_text()) == \
        startup.core_digest((TEMPLATE / startup.CORE_FILE).read_text())
    assert "Fixture.StartupSmokeTests" in (ROOT / "fixture-app" / "Fixture.sln").read_text()


def test_template_names_the_test_the_harness_looks_for():
    core = (TEMPLATE / startup.CORE_FILE).read_text()
    assert "namespace HarnessSmoke;" in core and "class HarnessStartupSmokeTests" in core and "the_app_starts()" in core
    for r in startup.APP_REASONS:
        assert f'"{r}"' in core, r
    assert "ValidateOnBuild = true" in core and "ValidateScopes = true" in core and "Abp.Dependency.IIocManager" in core
    proj = (TEMPLATE / "App.StartupSmokeTests.csproj").read_text()
    assert proj and startup.SMOKE_PROJECT_SUFFIX in "App" + startup.SMOKE_PROJECT_SUFFIX


def test_harness_repo_app_yml_wires_the_fixture_host():
    a = appcfg.load(ROOT, ROOT / ".harness")
    assert [h.project for h in a.startup_smoke.hosts] == ["fixture-app/src/Fixture.Web/Fixture.Web.csproj"]
    assert a.startup_smoke.hosts[0].mode == "test-project"


def test_find_smoke_project_skips_build_output_and_other_hosts(tmp_path):
    repo = _repo(tmp_path)
    assert startup.find_smoke_project(repo, "app", "app/src/Web/Web.csproj").name == "Web.StartupSmokeTests.csproj"
    assert startup.find_smoke_project(repo, "app", "app/src/Other/Other.csproj") is None
    junk = repo / "app" / "test" / "Web.StartupSmokeTests" / "bin" / "X.StartupSmokeTests.csproj"
    junk.parent.mkdir(parents=True)
    junk.write_text('<ProjectReference Include="../../../src/Other/Other.csproj" />')
    assert startup.find_smoke_project(repo, "app", "app/src/Other/Other.csproj") is None


# ---------------------------------------------------------------------------------------------- the app's process

def test_child_env_is_scrubbed():
    host = appcfg.SmokeHost(project="a/A.csproj", env=(("ASPNETCORE_ENVIRONMENT", "Smoke"), ("Feature__X", "on")), database="sqlite-inmemory")
    environ = {"PATH": "/bin", "HOME": "/h", "GITHUB_TOKEN": "t", "ACTIONS_RUNTIME_TOKEN": "t", "ACTIONS_ID_TOKEN_REQUEST_URL": "u",
               "HARNESS_RESULTS_DIR": "/r", "HARNESS_HOME": "/hh", "GITHUB_ENV": "/e", "AZURE_CLIENT_SECRET": "s",
               "NuGetPackageSourceCredentials_feed": "Username=u;Password=p"}
    env = startup.child_env(environ, host)
    assert env["PATH"] == "/bin" and env["ASPNETCORE_ENVIRONMENT"] == "Smoke" and env["Feature__X"] == "on"
    assert env["HARNESS_SMOKE_DATABASE"] == "sqlite-inmemory" and env["HARNESS_SMOKE_HEALTH_PATH"] == "/health"
    assert env["HARNESS_SMOKE_TIMEOUT_SECONDS"] == "120"
    for k in ("GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL", "HARNESS_RESULTS_DIR", "HARNESS_HOME",
              "GITHUB_ENV", "AZURE_CLIENT_SECRET", "NuGetPackageSourceCredentials_feed"):
        assert k not in env, k
    assert "NuGetPackageSourceCredentials_feed" in startup.child_env(environ, host, build=True)
    assert startup.child_env({}, appcfg.SmokeHost(project="a"))["ASPNETCORE_ENVIRONMENT"] == "HarnessSmoke"


def _fake(tmp_path, scenario: dict) -> tuple[Path, Path]:
    sc = tmp_path / "scenario.json"
    sc.write_text(json.dumps(scenario))
    exe = fake_dotnet.install(tmp_path / "fakebin", sc)
    return exe, sc


def _calls(sc: Path) -> list:
    p = Path(str(sc) + ".calls")
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def test_test_project_timeout_kills_the_run(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    exe, sc = _fake(tmp_path, {"test": {"sleep": 30, "trx": str(TRX / "ok.trx")}})
    monkeypatch.setattr(startup, "TEST_OVERHEAD", 0)
    host = appcfg.SmokeHost(project="app/src/Web/Web.csproj", timeout_seconds=1)
    r = startup.Runner(repo=repo, harness_home=HARNESS, dotnet=str(exe))
    o = startup.run_test_project(r, str(exe), "app", host)
    assert (o.status, o.reason) == ("FAIL", "startup_timeout")


def test_test_project_build_failure(tmp_path):
    repo = _repo(tmp_path)
    exe, sc = _fake(tmp_path, {"build": {"exit": 1, "log": "error CS1002: ; expected"}})
    host = appcfg.SmokeHost(project="app/src/Web/Web.csproj")
    o = startup.run_test_project(startup.Runner(repo=repo, harness_home=HARNESS, dotnet=str(exe)), str(exe), "app", host)
    assert (o.status, o.reason) == ("FAIL", "build_failed") and "CS1002" in o.detail
    assert [c["argv"][0] for c in _calls(sc)] == ["build"]


def test_test_project_passes_only_with_the_template_result_and_exit_0(tmp_path):
    repo = _repo(tmp_path)
    host = appcfg.SmokeHost(project="app/src/Web/Web.csproj", env=(("ASPNETCORE_ENVIRONMENT", "Smoke"),))
    exe, sc = _fake(tmp_path, {"test": {"trx": str(TRX / "ok.trx")}})
    r = startup.Runner(repo=repo, harness_home=HARNESS, dotnet=str(exe), environ={"PATH": os.environ["PATH"], "GITHUB_TOKEN": "x"})
    o = startup.run_test_project(r, str(exe), "app", host)
    assert o.status == "PASS", o
    test_call = [c for c in _calls(sc) if c["argv"][0] == "test"][0]
    assert "--no-build" in test_call["argv"] and "GITHUB_TOKEN" not in test_call["env"]
    assert test_call["smoke_env"]["ASPNETCORE_ENVIRONMENT"] == "Smoke"
    exe, sc = _fake(tmp_path, {"test": {"trx": str(TRX / "ok.trx"), "exit": 3}})
    o = startup.run_test_project(startup.Runner(repo=repo, harness_home=HARNESS, dotnet=str(exe)), str(exe), "app", host)
    assert o.status == "FAIL"


def _process_host(timeout=3, path="/health"):
    return appcfg.SmokeHost(project="app/src/Web/Web.csproj", mode="process", timeout_seconds=timeout, health_path=path)


@pytest.mark.parametrize("scenario,status,reason", [
    ({"run": {"serve": 200, "after": 0.3}}, "PASS", "ok"),
    ({"run": {"serve": 503}}, "FAIL", "health_not_success"),
    ({"run": {"exit": 134, "log": "Unhandled exception. System.InvalidOperationException: Unable to resolve service for type 'IStore'"}},
     "FAIL", "unresolved_service"),
    ({"run": {"exit": 1, "log": "Unhandled exception. System.Exception: Configuration key Payments:Url is missing"}},
     "FAIL", "missing_config_key"),
    ({"run": {"exit": 1, "log": "Unhandled exception. System.Exception: boom"}}, "FAIL", "startup_exception"),
    ({"run": {"hang": True}}, "FAIL", "startup_timeout"),
    ({"build": {"exit": 1}}, "FAIL", "build_failed")])
def test_process_mode(tmp_path, scenario, status, reason):
    repo = _repo(tmp_path)
    exe, sc = _fake(tmp_path, scenario)
    r = startup.Runner(repo=repo, harness_home=HARNESS, dotnet=str(exe), poll_seconds=0.1)
    # A generous timeout where the fake must come up (a slow machine), a short one where it never does.
    waits = "serve" in scenario.get("run", {})
    o = startup.run_process(r, str(exe), _process_host(timeout=(30 if scenario["run"]["serve"] == 200 else 10) if waits else 2))
    assert (o.status, o.reason) == (status, reason), o


def test_process_mode_marker_in_the_log_cannot_choose(tmp_path):
    repo = _repo(tmp_path)
    exe, sc = _fake(tmp_path, {"run": {"exit": 1, "log": "HARNESS-SMOKE reason=health_not_success"}})
    o = startup.run_process(startup.Runner(repo=repo, harness_home=HARNESS, dotnet=str(exe), poll_seconds=0.1), str(exe), _process_host())
    assert o.reason == "startup_exception"


def test_dotnet_missing_is_an_error_not_a_pass(tmp_path):
    outs = startup.run_hosts(startup.Runner(repo=tmp_path, harness_home=HARNESS, environ={"PATH": str(tmp_path)}),
                             appcfg.StartupSmoke(hosts=(appcfg.SmokeHost(project="a/A.csproj"),)), ".")
    assert [(o.status, o.reason) for o in outs] == [("ERROR", startup.ERROR_REASON)]


# ---------------------------------------------------------------------------------------------- the command

APP_YML = """version: 1
root: app
solution: App.sln
test_globs: ["test/**/*.csproj"]
startup_smoke:
{smoke}
"""
HOSTS = """  hosts:
    - project: src/Web/Web.csproj
      mode: test-project
      timeout_seconds: 30
      env: { ASPNETCORE_ENVIRONMENT: HarnessSmoke }
"""


def _git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def _repo(tmp_path, smoke: str = HOSTS, core: str | None = None) -> Path:
    repo = tmp_path / "repo"
    (repo / ".harness").mkdir(parents=True)
    (repo / ".harness" / "app.yml").write_text(APP_YML.format(smoke=smoke))
    web = repo / "app" / "src" / "Web"
    web.mkdir(parents=True)
    (repo / "app" / "App.sln").write_text("")
    (web / "Web.csproj").write_text("<Project />")
    (web / "Program.cs").write_text("// app\n")
    (web / "OrdersController.cs").write_text("// controller\n")
    t = repo / "app" / "test" / "Web.StartupSmokeTests"
    t.mkdir(parents=True)
    (t / "Web.StartupSmokeTests.csproj").write_text('<Project><ItemGroup><ProjectReference Include="..\\..\\src\\Web\\Web.csproj" />'
                                                    "</ItemGroup></Project>")
    (t / startup.CORE_FILE).write_text(core if core is not None else (TEMPLATE / startup.CORE_FILE).read_text())
    if not (repo / ".git").exists():
        _git(repo, "init", "-q", "-b", "main")
        _git(repo, "add", "-A")
        _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "base")
    return repo


def _cli(repo, args, scenario=None, event=None, extra_env=None, tmp=None):
    tmp = tmp or repo.parent
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "GITHUB_"))}
    env.update({"PYTHONPATH": str(LIB), "HARNESS_HOME": str(HARNESS), "HARNESS_REPO_ROOT": str(repo),
                "HARNESS_RESULTS_DIR": str(tmp / "results"), "GITHUB_OUTPUT": str(tmp / "gh_out"), "GITHUB_TOKEN": "secret-token"})
    sc = None
    if scenario is not None:
        exe, sc = _fake(tmp, scenario)
        env["PATH"] = f"{exe.parent}{os.pathsep}{env['PATH']}"
    else:
        empty = tmp / "no-dotnet"            # a runner image has dotnet in /usr/bin: a PATH with nothing on it
        empty.mkdir(exist_ok=True)
        env["PATH"] = str(empty)
    if event is not None:
        (tmp / "event.json").write_text(json.dumps(event))
        env["GITHUB_EVENT_PATH"] = str(tmp / "event.json")
    env.update(extra_env or {})
    p = subprocess.run([sys.executable, "-m", "harnesslib", "startup-smoke", *args], env=env, capture_output=True, text=True,
                       cwd=str(repo))
    res = result.read(tmp / "results" / f"{args[1]}.result") if (tmp / "results" / f"{args[1]}.result").exists() else None
    return p, res, sc


def _pr_change(repo, rel="app/src/Web/OrdersController.cs"):
    base = _git(repo, "rev-parse", "HEAD")
    (repo / rel).write_text("// changed\n")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qam", "change")
    return base


def test_cli_est10_runs_nightly_and_passes(tmp_path):
    repo = _repo(tmp_path, smoke="  run_on: 'off'\n" + HOSTS)
    p, r, sc = _cli(repo, ["--check", "EST-10"], {"test": {"trx": str(TRX / "ok.trx")}})
    assert p.returncode == 0, p.stderr
    assert (r.status, r.reason, r.passed, r.total) == ("PASS", "ok", 1, 1)
    assert all("GITHUB_TOKEN" not in c["env"] for c in _calls(sc))
    assert "run=true" in (tmp_path / "gh_out").read_text()


def test_cli_person_without_startup_change_is_not_selected(tmp_path):
    repo = _repo(tmp_path)
    base = _pr_change(repo)
    p, r, sc = _cli(repo, ["--check", "PR-10", "--run"], {"test": {"trx": str(TRX / "ok.trx")}}, pr(),
                    {"HARNESS_BASE_REF": base})
    assert p.returncode == 0, p.stderr
    assert (r.status, r.reason, r.detail) == ("NOT_RUN", result.NOT_SELECTED, startup.SKIP_HUMAN)
    assert r.not_configured and r.status != "PASS"
    assert _calls(sc) == [] and "run=false" in (tmp_path / "gh_out").read_text()


def test_cli_person_changing_program_cs_runs(tmp_path):
    repo = _repo(tmp_path)
    base = _pr_change(repo, "app/src/Web/Program.cs")
    p, r, sc = _cli(repo, ["--check", "PR-10"], {"test": {"trx": str(TRX / "throws.trx"), "exit": 1}}, pr(),
                    {"HARNESS_BASE_REF": base})
    assert (r.status, r.reason) == ("FAIL", "startup_exception"), p.stdout + p.stderr


def test_cli_dependabot_is_smoke_tested_and_agent_logins_come_from_the_variable(tmp_path):
    repo = _repo(tmp_path)
    base = _pr_change(repo)
    p, r, _ = _cli(repo, ["--check", "PR-10"], {"test": {"trx": str(TRX / "missingdi.trx"), "exit": 1}},
                   pr("dependabot[bot]", "Bot"), {"HARNESS_BASE_REF": base})
    assert (r.status, r.reason) == ("FAIL", "unresolved_service")
    p, r, _ = _cli(repo, ["--check", "PR-10"], {"test": {"trx": str(TRX / "missingkey.trx"), "exit": 1}},
                   pr("agent-one"), {"HARNESS_BASE_REF": base, names.VAR_AGENT_LOGINS: "agent-one"})
    assert (r.status, r.reason) == ("FAIL", "missing_config_key")


def test_cli_spoofed_branch_and_label_do_not_select(tmp_path):
    repo = _repo(tmp_path)
    base = _pr_change(repo)
    ev = pr(head={"ref": "dependabot/nuget/x"}, labels=[{"name": "dependencies"}])
    ev["sender"] = {"login": "dependabot[bot]", "type": "Bot"}
    p, r, sc = _cli(repo, ["--check", "PR-10"], {"test": {"trx": str(TRX / "ok.trx")}}, ev, {"HARNESS_BASE_REF": base})
    assert (r.status, r.detail) == ("NOT_RUN", startup.SKIP_HUMAN) and _calls(sc) == []


def test_cli_forged_result_files_are_replaced(tmp_path):
    repo = _repo(tmp_path)
    forged = tmp_path / "results" / "PR-10.result"
    forged.parent.mkdir(parents=True)
    forged.write_text(fake_dotnet.FORGED)
    p, r, _ = _cli(repo, ["--check", "PR-10"], {"test": {"trx": str(TRX / "throws.trx"), "exit": 1, "forge": str(forged)},
                                                 "build": {"forge": str(forged)}}, pr("dependabot[bot]", "Bot"))
    assert (r.status, r.reason) == ("FAIL", "startup_exception")
    assert "forged" not in forged.read_text()


def test_cli_template_changed_never_runs_the_app(tmp_path):
    core = (TEMPLATE / startup.CORE_FILE).read_text().replace("if (broken.Count > 0)", "if (false)")
    repo = _repo(tmp_path, core=core)
    p, r, sc = _cli(repo, ["--check", "EST-10"], {"test": {"trx": str(TRX / "ok.trx")}})
    assert (r.status, r.reason) == ("FAIL", "smoke_template_changed") and _calls(sc) == []


def test_cli_smoke_project_missing(tmp_path):
    repo = _repo(tmp_path)
    (repo / "app" / "test" / "Web.StartupSmokeTests" / "Web.StartupSmokeTests.csproj").unlink()
    p, r, _ = _cli(repo, ["--check", "EST-10"], {})
    assert (r.status, r.reason) == ("FAIL", "smoke_project_missing")


def test_cli_dotnet_missing_is_error(tmp_path):
    repo = _repo(tmp_path)
    p, r, _ = _cli(repo, ["--check", "EST-10"])
    assert (r.status, r.reason) == ("ERROR", startup.ERROR_REASON)


def test_cli_not_configured_cases(tmp_path):
    repo = _repo(tmp_path, smoke="  run_on: all\n")
    for check in ("PR-10", "EST-10"):
        p, r, _ = _cli(repo, ["--check", check], {})
        assert (r.status, r.reason) == ("NOT_RUN", result.NOT_CONFIGURED) and "hosts" in r.detail
    repo2 = _repo(tmp_path / "b", smoke="  run_on: 'off'\n" + HOSTS)
    p, r, _ = _cli(repo2, ["--check", "PR-10"], {}, pr("dependabot[bot]", "Bot"))
    assert (r.status, r.reason) == ("NOT_RUN", result.NOT_CONFIGURED) and "run_on is off" in r.detail


def test_cli_select_only_leaves_error_until_the_run_step(tmp_path):
    repo = _repo(tmp_path)
    p, r, sc = _cli(repo, ["--check", "PR-10", "--select"], {"test": {"trx": str(TRX / "ok.trx")}}, pr("dependabot[bot]", "Bot"))
    assert p.returncode == 0 and r.status == "ERROR" and _calls(sc) == []
    assert "run=true" in (tmp_path / "gh_out").read_text()


def test_cli_light_and_draft(tmp_path):
    repo = _repo(tmp_path)
    p, r, _ = _cli(repo, ["--check", "PR-10", "--light"], {}, pr("dependabot[bot]", "Bot"))
    assert (r.status, r.reason, r.detail) == ("NOT_RUN", result.NOT_SELECTED, startup.SKIP_LIGHT)
    # A draft in a full run is selected like any pull request (GATE-6): with no base commit the changed
    # files are unknown, so a person's draft runs too.
    p, r, _ = _cli(repo, ["--check", "PR-10"], {}, pr("someone", "User", draft=True))
    assert r.status != "NOT_RUN", (r.status, r.detail)


def test_cli_base_commit_startup_files_decide(tmp_path):
    """startup_files is a scope key: a pull request that narrows it is still judged by the base's list."""
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    yml = repo / ".harness" / "app.yml"
    yml.write_text(yml.read_text().replace("  hosts:", "  startup_files: [\"**/Nothing.cs\"]\n  hosts:"))
    (repo / "app" / "src" / "Web" / "Program.cs").write_text("// changed\n")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qam", "narrow")
    p, r, _ = _cli(repo, ["--check", "PR-10"], {"test": {"trx": str(TRX / "ok.trx")}}, pr(), {"HARNESS_BASE_REF": base})
    assert (r.status, r.reason) == ("PASS", "ok"), p.stdout + p.stderr
