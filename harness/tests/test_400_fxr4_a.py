"""4.0.0 FX-R4 group A: the self-improvement workflow's tokens, permissions and setup.

- LIVE4-1: the ready identity (the App's token) carries Contents and Pull requests write, because
  GitHub refuses the ready and draft GraphQL calls without Contents write; the same identity puts a
  pull request back to draft; a refused draft call never leaves a half-written stop.
- LIVE4-2: every API path the code job reads with its own token is covered by its permissions
  (a private repo answers 403 otherwise).
- LIVE4-6: the code role's build and test commands never see the AI credential
  (CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1 in the Claude child of the code call).
- LIVE4-7, LIVE4-8, LIVE4-10, LIVE4-11, H-1, H-2: time limits, client-id, why a manual request was
  not taken, the .NET SDK and build by-products in the code job, health without credentials, labels.
Offline: the fake GitHub (acme/app), the providers with an injected command runner."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
import si_c1_world as W  # noqa: E402

from harnesslib import install, result  # noqa: E402
from harnesslib.selfimprove import controller, detect, detect_manual, ghfacts, health, names, providers  # noqa: E402
from harnesslib.selfimprove import gh as ghmod  # noqa: E402
from harnesslib.selfimprove.model import RoleSpec  # noqa: E402
from harnesslib.selfimprove.providers import RoleCall  # noqa: E402
from harnesslib.selfimprove.providers.base import RoleCall as BaseCall  # noqa: E402

WF = ROOT / ".github" / "workflows" / "self-improve.yml"
PR_WF = ROOT / ".github" / "workflows" / "self-improve-pr.yml"
CALLERS = [HARNESS / "templates" / "caller" / "self-improve.yml", HARNESS / "templates" / "caller" / "self-improve-pr.yml", PR_WF]


def _jobs() -> dict:
    return yaml.safe_load(WF.read_text())["jobs"]


def _steps(job: str) -> list:
    return [s for s in _jobs()[job]["steps"] if isinstance(s, dict)]


# ------------------------------------------------------------------ LIVE4-1: ready and draft


def test_every_app_token_step_that_marks_ready_or_draft_holds_contents_write_and_the_job_token_never():
    for job in ("si-judge", "si-publish"):
        app = {s.get("id"): s for s in _steps(job)}["ready-app"]
        assert app["with"]["permission-contents"] == "write" and app["with"]["permission-pull-requests"] == "write"
        assert _jobs()[job]["permissions"]["contents"] == "read"     # WF-01 wf-si-write-scope, unchanged
    from harnesslib import guards
    assert guards.self_improve_problems(str(WF), yaml.safe_load(WF.read_text())) == []


def _stop_world(ready_raises: bool = False):
    w = W.World()
    n = w.task_issue("repo-config")
    pr = w.agent_pr(n, draft=False)
    w.label(n, names.LABEL_WORKING, by=W.HARNESS)
    step = w.step()
    if ready_raises:
        class Refusing:
            def graphql(self, query, variables=None, headers=None):
                raise ghmod.GitHubError(403, "Resource not accessible by integration", "/graphql")
        step.ready_gh = Refusing()
    return w, n, pr, step


def test_a_stop_puts_a_ready_pull_request_back_to_draft_with_the_ready_identity():
    w, n, pr, step = _stop_world()
    f = step.facts(n)
    controller.handoff(step, f, "provider_error")
    assert w.draft(pr)
    events = [e for e in w.r["timeline"][str(pr)] if e["event"] == "convert_to_draft"]
    assert [e["actor"]["login"] for e in events] == [W.APP]          # the App, never the workflow token


def test_to_draft_falls_back_to_the_job_client_without_a_ready_identity():
    # The push and rollback jobs: their client is the App's token already (Contents write).
    w, n, pr, step = _stop_world()
    step.ready_gh = None
    controller.to_draft(step, pr)
    assert w.draft(pr)


def test_a_refused_draft_call_still_writes_the_whole_stop_and_says_so():
    w, n, pr, step = _stop_world(ready_raises=True)
    controller.handoff(step, step.facts(n), "provider_error")
    assert names.LABEL_NEEDS_HUMAN in w.labels(n) and names.LABEL_WORKING not in w.labels(n)
    assert any("GitHub refused to put the pull request back to draft" in c and "403" in c for c in w.comments(pr))
    assert ghfacts.last(ghfacts.records(w.fake, W.REPO, n, step.writers), "stop") is not None


# ------------------------------------------------------------------ LIVE4-2: the code job's read scopes

# REST path (after /repos/OWNER/NAME) -> the job token permission GitHub asks for in a private repo.
SCOPES = [
    (r"^/(issues|labels)\b", "issues"),
    (r"^/pulls\b", "pull-requests"),
    (r"^/actions/runs\b", "actions"),
    (r"^/actions/variables\b", None),     # never readable with a job token: job_variable reads the env first
    (r"^/collaborators/[^/]+/permission$", None),   # metadata (every token)
    (r"^/(git|commits|branches|contents|compare)\b", "contents"),
    (r"^$", None),                         # the repo itself: metadata
]


def _scope(rest: str, query: str = "") -> str | None:
    if rest == "/graphql":
        return "issues" if ("userContentEdits" in query or "IssueComment" in query) else "pull-requests"
    for rx, scope in SCOPES:
        if re.search(rx, rest):
            return scope
    raise AssertionError(f"no scope known for {rest}: add it to SCOPES")


def _record(fake, seen: list):
    orig = fake.request

    def request(method, path, body=None, params=None, headers=None):
        p = path.split("?", 1)[0]
        rest = p[len(f"/repos/{W.REPO}"):] if p.startswith(f"/repos/{W.REPO}") else p
        seen.append((method.upper(), rest, str((body or {}).get("query", "")) if p == "/graphql" else ""))
        return orig(method, path, body, params, headers)
    fake.request = request
    return fake


def _granted(job: str) -> set:
    perms = _jobs()[job]["permissions"]
    return {k for k, v in perms.items() if v in ("read", "write")}


def test_the_code_job_token_covers_every_api_path_the_code_command_reads(monkeypatch):
    from harnesslib.selfimprove.engines import runner
    w = W.World()
    n = w.task_issue("repo-config")
    pr = w.agent_pr(n)
    w.gate(pr, "failure")
    ghfacts.record(w.as_(W.HARNESS), W.REPO, n, "start", "started", by="lead")
    seen: list = []
    monkeypatch.setattr(ghmod, "client", lambda env=None, read_only=False: _record(w.fake, seen))
    runner.code_facts_from_github({}, n, W.settings(), env=dict(w.env))
    assert seen and all(m == "GET" or r == "/graphql" for m, r, _q in seen)
    need = {s for _m, r, q in seen if (s := _scope(r, q))}
    assert {"issues", "pull-requests", "actions"} <= need       # the facts read all three
    assert need <= _granted("si-code"), need - _granted("si-code")


def test_si_parent_reads_only_what_the_code_job_may_read():
    text = (HARNESS / "bin" / "si-parent.sh").read_text()
    paths = re.findall(r'gh api "repos/\$repo([^"]*)"', text)
    assert paths
    need = {s for p in paths if (s := _scope(re.sub(r"\$\w+", "X", p)))}
    assert need == {"pull-requests", "contents"} and need <= _granted("si-code")


def test_the_callers_grant_what_si_code_asks_for():
    rank = {"none": 0, "read": 1, "write": 2}
    for caller in CALLERS:
        granted = yaml.safe_load(caller.read_text())["jobs"]["harness"]["permissions"]
        for k, v in _jobs()["si-code"]["permissions"].items():
            assert rank[granted.get(k, "none")] >= rank[v], (caller.name, k)


# ------------------------------------------------------------------ LIVE4-6: the AI credential and the build


def _captured(name: str, tools: str, tmp_path) -> tuple[dict, list]:
    seen = {}

    def run(argv, **kw):
        seen["env"], seen["argv"] = dict(kw.get("env") or {}), list(argv)
        out = json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "done",
                          "usage": {"input_tokens": 1, "output_tokens": 1}})
        return subprocess.CompletedProcess(argv, 0, out, "")
    env = {names.SECRET_CLAUDE_OAUTH_TOKEN: "t", names.SECRET_ANTHROPIC_API_KEY: "k",
           names.VAR_FOUNDRY_RESOURCE: "res", "PATH": os.environ.get("PATH", "")}
    p = providers.get(name, runner=run, which=lambda b: "/x", env=env)
    p.run(RoleSpec("code" if tools == "code" else "plan", name), RoleCall(
        role="code" if tools == "code" else "plan", instructions="Do it.", data={}, output_schema=None, tools=tools,
        workdir=str(tmp_path)))
    return seen["env"], seen["argv"]


@pytest.mark.parametrize("name", ["claude", "claude-subscription", "foundry"])
def test_the_code_role_scrubs_the_credential_from_its_build_and_test_commands(name, tmp_path):
    env, argv = _captured(name, "code", tmp_path)
    assert env.get("CLAUDE_CODE_SUBPROCESS_ENV_SCRUB") == "1"
    # The scrub forces permission mode default: the edits and the build commands must be allowed by name.
    allowed = argv[argv.index("--allowedTools") + 1: argv.index("--disallowedTools")]
    assert {"Edit", "Write", "Bash(dotnet build:*)", "Bash(dotnet test:*)"} <= set(allowed)


@pytest.mark.parametrize("name", ["claude", "claude-subscription"])
def test_the_text_roles_keep_the_cli_default(name, tmp_path):
    env, _argv = _captured(name, "none", tmp_path)
    assert "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB" not in env


def test_the_docs_name_the_remaining_risk_of_the_harness_process():
    doc = (HARNESS / "docs" / "SELF-IMPROVEMENT.md").read_text()
    assert "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1" in doc and "/proc/<pid>/environ" in doc


# ------------------------------------------------------------------ H-1: health without the credentials


@pytest.fixture
def world(monkeypatch, tmp_path):
    w = W.World()
    w.fake.path = tmp_path / "state.json"
    (tmp_path / ".harness").mkdir()
    (tmp_path / ".harness" / "self-improve.yml").write_text(
        "enabled: true\nprovider: fake\ndata: {approved_by: lead, approved_on: '2026-12-01'}\n")
    monkeypatch.chdir(tmp_path)
    for k, v in {"HARNESS_SI_FAKEGH": str(w.fake.path), "GITHUB_REPOSITORY": W.REPO, names.VAR_SWITCH: "on",
                 "HARNESS_RESULTS_DIR": str(tmp_path / "results"), "HARNESS_FINDINGS_DIR": str(tmp_path / "findings")}.items():
        monkeypatch.setenv(k, v)
    for k in ("GITHUB_ACTIONS", names.VAR_APP_ID, names.SECRET_APP_PRIVATE_KEY, "GITHUB_STEP_SUMMARY"):
        monkeypatch.delenv(k, raising=False)
    from harnesslib import agentsmd, paths
    agentsmd.write(paths.home(), tmp_path)
    w.tmp = tmp_path
    return w


def _health(w, **kw):
    w.fake.save()
    rc = health.cmd_health(SimpleNamespace(nightly=False, **kw))
    return rc, result.read(result.path_for(w.tmp / "results", health.CHECK_ID))


def test_health_in_a_job_without_the_credentials_says_not_checked_never_missing(world):
    rc, r = _health(world, no_credentials=True)
    assert rc == 0 and r.status == "PASS" and r.reason == "ok"
    assert "not checked in this job" in r.detail and names.SECRET_APP_PRIVATE_KEY in r.detail
    assert "MISSING" not in r.detail and "switched on without" not in r.detail
    rc, r = _health(world)                      # a job that holds them, or a person's shell: still checked
    assert rc == 1 and r.reason == "credentials_missing"


def test_status_in_that_job_reports_the_names_as_not_checked(world, capsys):
    world.fake.save()
    assert health.cmd_status(SimpleNamespace(json=False, out=str(world.tmp / "s.json"), no_credentials=True)) == 0
    out = capsys.readouterr().out
    assert "not checked in this job" in out and "MISSING" not in out
    s = json.loads((world.tmp / "s.json").read_text())
    assert s["credentials_checked"] is False and set(s["credentials"]) == {names.VAR_APP_ID, names.SECRET_APP_PRIVATE_KEY}


def test_the_health_job_passes_no_credentials_to_health_and_status():
    run = next(s["run"] for s in _steps("si-health") if "self-improve health" in str(s.get("run", "")))
    assert "self-improve health --no-credentials" in run and "self-improve status --no-credentials" in run
    assert "environment" not in _jobs()["si-health"]


def test_the_cli_takes_no_credentials_on_health_and_status():
    import argparse
    from harnesslib.selfimprove import cli
    ap = argparse.ArgumentParser()
    cli.register_self_improve(ap.add_subparsers(dest="cmd"))
    assert ap.parse_args(["self-improve", "health", "--no-credentials"]).no_credentials is True
    assert ap.parse_args(["self-improve", "status", "--no-credentials"]).no_credentials is True
    assert ap.parse_args(["self-improve", "health"]).no_credentials is False


def test_a_missing_agent_instructions_block_says_how_to_write_it(tmp_path):
    msg = health.stale_instructions(HARNESS, tmp_path)
    assert msg.startswith("AGENTS.md has no generated agent instructions block") and "agents-md --write" in msg


def test_install_callers_with_self_improvement_names_the_agents_md_step(tmp_path):
    from harnesslib.agentsmd import BEGIN
    repo = tmp_path / "app"
    assert install._agents_next(repo, HARNESS) and "agents-md --write" in install._agents_next(repo, HARNESS)[0]
    repo.mkdir()
    (repo / "AGENTS.md").write_text(f"x\n{BEGIN}\nblock\n")
    assert install._agents_next(repo, HARNESS) == []


# ------------------------------------------------------------------ H-2: the labels a person adds


PERSON_LABELS = (names.LABEL_GO_AHEAD, names.LABEL_RAISE_ATTEMPTS, names.LABEL_RAISE_BUDGET, names.LABEL_IMPROVE,
                 names.LABEL_SNOOZE, names.LABEL_WONTFIX, names.LABEL_ROLLBACK)


def _signal():
    from harnesslib.selfimprove.model import Evidence, Signal
    return Signal(kind="manual", category="missing-test", repo=W.REPO, identity="manual:request:abc", title="Add a test",
                  summary="A maintainer asked.", evidence=[Evidence(code="manual", message="add a test")]).validate()


def test_triage_creates_every_self_improvement_label_once(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    w = W.World()
    assert not set(PERSON_LABELS) & set(w.r["labels"])
    out = controller.triage(w.step(), [_signal()], ignores=None)
    assert out["opened"] == 1
    assert set(names.LABELS) <= set(w.r["labels"])
    assert w.r["labels"][names.LABEL_GO_AHEAD]["color"] == names.LABELS[names.LABEL_GO_AHEAD][0]
    posts = len(w.fake.writes("POST"))
    controller.triage(w.step(), [_signal()], ignores=None)         # idempotent: nothing new to create
    assert not [x for x in w.fake.writes("POST")[posts:] if x[2].endswith("/labels") and "/issues/" not in x[2]]


def test_triage_without_signals_writes_nothing(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    w = W.World()
    controller.triage(w.step(), [], ignores=None)
    assert not w.fake.writes()


def test_doctor_and_health_name_the_missing_labels(world):
    world.fake.save()
    s = health.gather()
    assert not s.get("github_error")
    assert names.LABEL_GO_AHEAD in s["labels_missing"] and names.LABEL_FINDING not in s["labels_missing"]
    found = health.problems(s, health._settings(dict(os.environ)), dict(os.environ))
    line = next(p for p in found if "self-improvement label(s) missing" in p)
    assert names.LABEL_GO_AHEAD in line and "repo-baseline plan --apply" in line
    rc, r = _health(world, no_credentials=True)
    assert rc == 0 and "label(s) missing" in r.detail
    for name in names.LABELS:
        world.r["labels"][name] = {"color": "ededed", "description": ""}
    world.fake.save()
    assert health.gather()["labels_missing"] == []


# ------------------------------------------------------------------ LIVE4-7: time limits that fit


def test_the_job_time_limits_fit_the_ai_calls_they_hold():
    from harnesslib.selfimprove.engines import runner
    call_min = BaseCall.__dataclass_fields__["timeout_s"].default / 60
    jobs = _jobs()
    roles = next(s["run"] for s in _steps("si-roles") if "ai-role.sh" in str(s.get("run", "")))
    n_roles = len(re.search(r"for role in ([a-z_ ]+);", roles).group(1).split())
    assert jobs["si-roles"]["timeout-minutes"] >= n_roles * call_min + 5
    assert jobs["si-review"]["timeout-minutes"] >= call_min + 5
    code_min = runner.CODE_TIMEOUT_S / 60
    assert code_min > call_min                               # the code role gets more than a text role
    assert jobs["si-code"]["timeout-minutes"] >= code_min + 15   # checkout, the CLI, the SDK, the patch


# ------------------------------------------------------------------ LIVE4-8: client-id


def test_app_tokens_use_client_id_never_the_deprecated_app_id():
    n = 0
    for job in _jobs().values():
        for s in job.get("steps") or []:
            if str(s.get("uses", "")).startswith("actions/create-github-app-token@"):
                n += 1
                assert "app-id" not in s["with"] and s["with"]["client-id"] == "${{ vars.HARNESS_SI_APP_ID }}"
    assert n == 6     # + si-secret-alerts (group L: Secret scanning alerts read only)


# ------------------------------------------------------------------ LIVE4-10: why a manual request was not taken


def _ctx(w, event, s=None):
    return detect.DetectContext(repo=W.REPO, repo_root=Path("."), harness_home=HARNESS, settings=s or W.settings(),
                                harness_repo="acme/harness", gh=w.fake, event=event)


@pytest.mark.parametrize("inputs,sender,why", [
    ({"task": "manual", "category": "docs", "text": "x"}, "lead", "category 'docs' is not one of"),
    ({"task": "manual", "category": "missing-test"}, "lead", "text and issue are both empty"),
    ({"task": "manual", "text": "x"}, "dev", "dev is not a repo admin"),
    ({"task": "manual", "text": "x"}, "helper[bot]", "is a bot"),
])
def test_a_manual_request_not_taken_says_why(inputs, sender, why):
    w = W.World()
    ctx = _ctx(w, {"inputs": inputs, "sender": {"login": sender}})
    assert detect_manual.detect(ctx) == []
    assert len(ctx.notes) == 1 and ctx.notes[0].startswith("manual request not taken:") and why in ctx.notes[0]


def test_go_ahead_by_names_the_list():
    w = W.World()
    ctx = _ctx(w, {"inputs": {"task": "manual", "text": "x"}, "sender": {"login": "dev"}}, W.settings(go_ahead_by=("lead",)))
    assert detect_manual.detect(ctx) == [] and "not in go_ahead_by" in ctx.notes[0]


def test_another_dispatch_task_says_nothing():
    w = W.World()
    ctx = _ctx(w, {"inputs": {"task": "scan"}, "sender": {"login": "dev"}})
    assert detect_manual.detect(ctx) == [] and ctx.notes == []


def test_the_reason_reaches_the_signals_file_the_log_and_the_run_summary(monkeypatch, tmp_path, capsys):
    from harnesslib.selfimprove import cli
    w = W.World()
    w.fake.path = tmp_path / "state.json"
    w.fake.save()
    ev = tmp_path / "event.json"
    ev.write_text(json.dumps({"inputs": {"task": "manual", "category": "docs", "text": "x"}, "sender": {"login": "lead"}}))
    summary = tmp_path / "summary.md"
    (tmp_path / ".harness").mkdir()
    (tmp_path / ".harness" / "self-improve.yml").write_text(
        "enabled: true\nprovider: fake\ndata: {approved_by: lead, approved_on: '2026-12-01'}\n")
    monkeypatch.chdir(tmp_path)
    for k, v in {"HARNESS_SI_FAKEGH": str(w.fake.path), "GITHUB_REPOSITORY": W.REPO, names.VAR_SWITCH: "on",
                 "GITHUB_STEP_SUMMARY": str(summary)}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)     # the fake GitHub is refused inside Actions
    out = tmp_path / "signals.json"
    rc = cli.cmd_detect(SimpleNamespace(event=str(ev), results="", only="manual", out=str(out)))
    assert rc == 0
    data = json.loads(out.read_text())
    assert data["signals"] == [] and any("category 'docs' is not one of" in x for x in data["no_input"])
    assert "category 'docs' is not one of" in capsys.readouterr().err
    assert "category 'docs' is not one of" in summary.read_text()


# ------------------------------------------------------------------ LIVE4-11: the SDK and build by-products


def test_the_code_job_sets_up_the_repos_dotnet_sdk_before_the_ai_runs():
    steps = _steps("si-code")
    names_ = [s.get("name") or s.get("uses", "") for s in steps]
    sdk = next(i for i, s in enumerate(steps) if s.get("id") == "sdk")
    code = next(i for i, s in enumerate(steps) if s.get("id") == "code")
    setups = [i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith("actions/setup-dotnet@")]
    assert len(setups) == 2 and sdk < min(setups) and max(setups) < code, names_
    assert "app-env" in steps[sdk]["run"] and "|| {" in steps[sdk]["run"]      # a repo without .NET: no SDK, no failure
    pinned = steps[max(setups)]
    assert pinned["with"]["global-json-file"] == "${{ steps.sdk.outputs.file }}" and pinned["continue-on-error"] is True
    assert "si-exclude.sh" in steps[code]["run"]


def _git(d, *a):
    return subprocess.run(["git", "-C", str(d), *a], check=True, capture_output=True, text=True).stdout


def test_build_by_products_stay_out_of_the_patch(tmp_path):
    from harnesslib.selfimprove.engines import runner
    d = tmp_path / "work"
    d.mkdir()
    _git(d, "init", "-q")
    _git(d, "config", "user.email", "t@example.invalid")
    _git(d, "config", "user.name", "t")
    (d / "src").mkdir()
    (d / "src" / "A.cs").write_text("class A {}\n")
    (d / "tools" / "bin").mkdir(parents=True)
    (d / "tools" / "bin" / "tracked.txt").write_text("v1\n")
    _git(d, "add", "-A")
    _git(d, "commit", "-q", "-m", "base")
    base = _git(d, "rev-parse", "HEAD").strip()
    subprocess.run(["bash", str(HARNESS / "bin" / "si-exclude.sh"), str(d)], check=True, capture_output=True)
    # What the AI changed, then what dotnet build and test left behind.
    (d / "tests").mkdir()
    (d / "tests" / "ATests.cs").write_text("class ATests {}\n")
    (d / "tools" / "bin" / "tracked.txt").write_text("v2\n")
    for junk in ("src/bin/Debug/A.dll", "src/obj/project.assets.json", "tests/TestResults/x.trx", "x.binlog"):
        (d / junk).parent.mkdir(parents=True, exist_ok=True)
        (d / junk).write_bytes(b"\x00\x01")
    meta = runner.extract_patch(d, base, tmp_path / "change.patch")
    assert sorted(meta["files"]) == ["tests/ATests.cs", "tools/bin/tracked.txt"]


def test_si_exclude_refuses_a_folder_that_is_not_a_checkout(tmp_path):
    r = subprocess.run(["bash", str(HARNESS / "bin" / "si-exclude.sh"), str(tmp_path)], capture_output=True, text=True)
    assert r.returncode == 2 and "not a git checkout" in r.stderr
