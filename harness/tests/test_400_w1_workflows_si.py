"""4.0.0 group W1: the self-improvement workflow (.github/workflows/self-improve.yml), its caller
template, the step scripts it runs (bin/si-route.sh, si-start-record.sh, si-parent.sh) and the
WF-01 rules that guard it (guards.py: the caller's pull_request_target, the self-improvement rules,
a beta pin on the stable channel, TODO row 2: the pin is a published release).

Plan sections 3.1, 3.4, 3.8, 3.9, 4.1, 4.3, 4.4; naming-400 sections 2 and 9."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

from harnesslib import guards as G
from harnesslib import versions as V
from harnesslib.selfimprove import cli, names

ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github" / "workflows" / "self-improve.yml"
CALLER = ROOT / "harness" / "templates" / "caller" / "self-improve.yml"
# pull_request_target lives alone in its own caller and harness-repo file (GitHub blocks it in public
# repositories by default; a blocked run fails to start whole).
CALLER_PR = ROOT / "harness" / "templates" / "caller" / "self-improve-pr.yml"
WF_PR = ROOT / ".github" / "workflows" / "self-improve-pr.yml"
BIN = ROOT / "harness" / "bin"
BASH = shutil.which("bash")
JQ = shutil.which("jq")
SRC = "acme/dotnet-azure-security-harness"
SHA = "a" * 40
OTHER = "b" * 40
AI_JOBS = ("si-roles", "si-code", "si-review")
WRITE_SECRET_JOBS = {"si-push": "HARNESS_SI_APP_PRIVATE_KEY", "si-assign": "HARNESS_SI_AGENT_TOKEN",
                     "si-approve-runs": "HARNESS_SI_AGENT_TOKEN", "si-rollback": "HARNESS_SI_APP_PRIVATE_KEY",
                     # the ready identity (controller.ready_client): the App, scoped to pull requests, or the agent token
                     "si-judge": "HARNESS_SI_APP_PRIVATE_KEY", "si-publish": "HARNESS_SI_APP_PRIVATE_KEY",
                     # the missed-secret detector's input: the App, scoped to Secret scanning alerts: read (group L)
                     "si-secret-alerts": "HARNESS_SI_APP_PRIVATE_KEY"}
READY_JOBS = ("si-judge", "si-publish")


def _doc(path: Path = WF) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _on(doc: dict) -> dict:
    return doc.get("on", doc.get(True))


def _jobs() -> dict:
    return _doc()["jobs"]


def _runs(job: dict) -> list[str]:
    return [str(s["run"]) for s in job.get("steps") or [] if "run" in s]


# --------------------------------------------------------------------------- layout and triggers


def test_jobs_are_the_job_ids_naming_fixed():
    from harnesslib.versions import JOB_IMAGES
    si = {j for j in JOB_IMAGES if j.startswith("si-")}
    assert set(_jobs()) == si


def test_triggers_cover_the_plan():
    on = _on(_doc())
    assert set(on) == {"schedule", "workflow_dispatch", "workflow_run", "issues", "issue_comment", "workflow_call"}
    assert set(_on(_doc(WF_PR))) == {"pull_request_target"} == set(_on(_doc(CALLER_PR)))
    assert len(on["schedule"]) == 1 and on["schedule"][0]["cron"].split()[-1] == "1"   # weekly
    assert on["issues"]["types"] == ["labeled"]
    assert on["workflow_run"]["types"] == ["completed"]
    assert "pull_request" not in on


def test_harness_repo_workflow_run_names_its_own_gate_and_nightly():
    names_ = {_doc(ROOT / ".github" / "workflows" / f)["name"] for f in ("gate.yml", "repo-nightly.yml")}
    assert set(_on(_doc())["workflow_run"]["workflows"]) == names_


def test_caller_workflow_run_names_the_caller_templates():
    tpl = ROOT / "harness" / "templates" / "caller"
    names_ = {_doc(tpl / f)["name"] for f in ("pr-gate.yml", "repo-nightly.yml")}
    assert set(_on(_doc(CALLER))["workflow_run"]["workflows"]) == names_


def test_caller_and_harness_file_have_the_same_triggers():
    a, b = _on(_doc()), _on(_doc(CALLER))
    assert set(a) - {"workflow_call"} == set(b)
    for ev in ("issues", "issue_comment"):
        assert a[ev] == b[ev], ev
    assert _on(_doc(WF_PR))["pull_request_target"] == _on(_doc(CALLER_PR))["pull_request_target"]
    assert a["workflow_dispatch"]["inputs"]["task"]["options"] == b["workflow_dispatch"]["inputs"]["task"]["options"]


def test_every_job_has_a_timeout_and_its_own_permissions():
    doc = _doc()
    assert doc["permissions"] == {}
    for name, job in doc["jobs"].items():
        assert "timeout-minutes" in job, name
        assert isinstance(job.get("permissions"), dict) and job["permissions"], name
        # beta.5 (B5F): the AI jobs run on the validated HARNESS_AGENT_RUNNER (si-switch output).
        want = "${{ needs.si-switch.outputs.agent_runner }}" if name in AI_JOBS else "ubuntu-24.04"
        assert job.get("runs-on") == want, name


# --------------------------------------------------------------------------- the kill switch


def test_the_switch_is_read_first_and_every_job_waits_for_it():
    jobs = _jobs()
    assert "vars.HARNESS_SELF_IMPROVE == 'on'" in jobs["si-switch"]["if"]
    assert "needs" not in jobs["si-switch"]
    for name, job in jobs.items():
        if name == "si-switch":
            continue
        needs = job["needs"] if isinstance(job["needs"], list) else [job["needs"]]
        assert "si-switch" in needs, name
        assert "needs.si-switch.outputs.enabled == 'on'" in " ".join(str(job["if"]).split()), name


def test_the_switch_job_runs_the_switch_command_before_the_route():
    steps = _jobs()["si-switch"]["steps"]
    ids = [s.get("id") for s in steps]
    assert ids.index("switch") < ids.index("route") < ids.index("providers")
    assert "self-improve switch --github-output" in steps[ids.index("switch")]["run"]
    for s in steps[ids.index("route"):]:
        assert s["if"] == "steps.switch.outputs.enabled == 'on'"


def test_the_switch_variable_reaches_every_command_and_the_caller_skips_too():
    doc = _doc()
    assert doc["env"]["HARNESS_SELF_IMPROVE"] == "${{ vars.HARNESS_SELF_IMPROVE }}"
    job = _doc(CALLER)["jobs"]["harness"]
    assert job["if"] == "vars.HARNESS_SELF_IMPROVE == 'on'"


# --------------------------------------------------------------------------- least privilege


def test_ai_jobs_hold_no_github_write():
    for name in AI_JOBS:
        job = _jobs()[name]
        writes = {k for k, v in job["permissions"].items() if v == "write"}
        assert writes <= {"copilot-requests", "id-token"}, name
        text = yaml.safe_dump(job)
        for secret in ("HARNESS_SI_APP_PRIVATE_KEY", "HARNESS_SI_AGENT_TOKEN"):
            assert f"secrets.{secret}" not in text, (name, secret)
        assert "GH_TOKEN: ${{ github.token }}" not in yaml.safe_dump(job.get("env") or {}), name


def test_ai_jobs_get_only_the_credentials_of_the_providers_in_use():
    for name in AI_JOBS:
        env = _jobs()[name]["env"]
        which = "code_provider" if name == "si-code" else "text_providers"
        # beta.5 (B5F): the egress mode and the leg name are not credentials.
        assert env.pop("HARNESS_SI_EGRESS") == "container"
        env.pop("SI_EGRESS_LEG", None)
        assert set(env) == {"HARNESS_SI_ANTHROPIC_API_KEY", "HARNESS_SI_CLAUDE_OAUTH_TOKEN", "HARNESS_SI_COPILOT_TOKEN",
                            "HARNESS_SI_FOUNDRY_RESOURCE", "GITHUB_TOKEN"}
        for k, v in env.items():
            assert f"needs.si-switch.outputs.{which}" in v and v.endswith("|| '' }}"), (name, k)
        # Word match: provider claude-subscription never gets the API key, claude never gets the
        # subscription token (contains() on a plain string is a substring test).
        assert f"contains(format(' {{0}} ', needs.si-switch.outputs.{which}), ' claude ')" in env["HARNESS_SI_ANTHROPIC_API_KEY"]
        assert f"' claude-subscription ') && secrets.HARNESS_SI_CLAUDE_OAUTH_TOKEN" in env["HARNESS_SI_CLAUDE_OAUTH_TOKEN"]


def test_every_checkout_drops_its_credential_and_ai_checkouts_land_under_runner_temp():
    for name, job in _jobs().items():
        for s in job.get("steps") or []:
            if str(s.get("uses", "")).startswith("actions/checkout@"):
                assert s["with"]["persist-credentials"] is False, name
    # The plan and code checkouts move to RUNNER_TEMP before the AI reads them (ai-role.sh refuses otherwise).
    assert 'mv "$GITHUB_WORKSPACE/si-read" "$RUNNER_TEMP/read"' in "\n".join(_runs(_jobs()["si-roles"]))
    assert 'mv "$GITHUB_WORKSPACE/si-work" "$RUNNER_TEMP/work"' in "\n".join(_runs(_jobs()["si-code"]))


@pytest.mark.parametrize("job,secret", sorted(WRITE_SECRET_JOBS.items()))
def test_write_secrets_only_in_the_environment_and_never_with_ai(job, secret):
    j = _jobs()[job]
    assert j["environment"] == "harness-self-improve"
    text = yaml.safe_dump(j)
    assert f"secrets.{secret}" in text
    assert not any(re.search(r"ai-role\.sh|self-improve\s+code\b", r) for r in _runs(j))
    for other, oj in _jobs().items():
        if other not in WRITE_SECRET_JOBS:
            for s in ("HARNESS_SI_APP_PRIVATE_KEY", "HARNESS_SI_AGENT_TOKEN"):
                assert f"secrets.{s}" not in yaml.safe_dump(oj), (other, s)


@pytest.mark.parametrize("job", READY_JOBS)
def test_the_ready_identity_is_the_app_scoped_to_pull_requests_or_the_agent_token(job):
    # GitHub starts no workflow run for an event the workflow token raises: the final gate would never
    # run on a pull request the judge marked ready with it. GitHub refuses the ready and draft
    # mutations to an installation token without Contents: write (FX-R4 LIVE4-1), so the App's token
    # carries both, and nothing more.
    steps = {s.get("id"): s for s in _jobs()[job]["steps"] if s.get("id")}
    app = steps["ready-app"]
    assert app["uses"].startswith("actions/create-github-app-token@")
    assert {k for k in app["with"] if k.startswith("permission-")} == {"permission-pull-requests", "permission-contents"}
    assert app["with"]["permission-pull-requests"] == "write" and app["with"]["permission-contents"] == "write"
    assert "code_engine == 'runner'" in app["if"]
    marker = "judge" if job == "si-judge" else "review"
    token = steps[marker]["env"]["HARNESS_SI_READY_TOKEN"]
    assert "steps.ready-app.outputs.token" in token and "secrets.HARNESS_SI_AGENT_TOKEN" in token
    assert "github.token" not in token


def test_no_job_holds_contents_write_and_the_caller_grants_the_union():
    caller = _doc(CALLER)["jobs"]["harness"]["permissions"]
    rank = {"none": 0, "read": 1, "write": 2}
    for name, job in _jobs().items():
        assert job["permissions"].get("contents") == "read", name
        assert "administration" not in job["permissions"], name
        for scope, level in job["permissions"].items():
            assert rank[caller.get(scope, "none")] >= rank[level], (name, scope)
    assert caller["contents"] == "read"


def test_the_push_token_is_scoped_and_workflows_only_in_the_harness_repo():
    steps = {s.get("id"): s for s in _jobs()["si-push"]["steps"] if s.get("id")}
    prod, central = steps["app"], steps["app-central"]
    assert "env.HARNESS_CENTRAL != '1'" in prod["if"] and "env.HARNESS_CENTRAL == '1'" in central["if"]
    assert "permission-workflows" not in prod["with"]
    assert central["with"]["permission-workflows"] == "write"
    for s in (prod, central):
        assert s["with"]["permission-contents"] == "write"
        assert "permission-administration" not in s["with"]


def test_approve_runs_checks_out_the_default_branch_only_and_passes_the_pr_through_env():
    job = _jobs()["si-approve-runs"]
    co = [s for s in job["steps"] if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert len(co) == 1 and co[0]["with"]["ref"] == "${{ github.event.repository.default_branch || github.ref_name }}"
    step = job["steps"][-1]
    assert '--pr "$PR" --head-sha "$HEAD_SHA"' in step["run"]
    assert step["env"]["PR"] == "${{ needs.si-switch.outputs.pr }}"


def test_no_event_value_or_input_is_put_into_a_script():
    for name, job in _jobs().items():
        for r in _runs(job):
            for expr in re.findall(r"\$\{\{(.*?)\}\}", r):
                pytest.fail(f"{name}: an expression in run: ({expr.strip()}); pass it through env")


def test_the_guard_accepts_the_workflow_as_it_is():
    assert G.self_improve_problems(".github/workflows/self-improve.yml", _doc()) == []
    files = {f"{p.name}": p.read_text() for p in (ROOT / ".github" / "workflows").glob("*.yml")}
    o = G.workflow_hardening(files)
    assert o.status == "PASS", o.detail


# --------------------------------------------------------------------------- the commands it runs


def _parser():
    ap = argparse.ArgumentParser(prog="harnesslib")
    sub = ap.add_subparsers(dest="cmd", required=True)
    cli.register_self_improve(sub)
    return sub.choices["self-improve"]


def test_every_command_it_calls_exists_with_the_flags_it_passes():
    sub = _parser()._subparsers._group_actions[0].choices
    text = WF.read_text()
    used = set(re.findall(r"self-improve ([a-z-]+)", text)) - {"code"} | {"code"}
    used = {u for u in used if u in cli.SELF_IMPROVE or u in ("code",)}
    assert {"switch", "detect", "triage", "publish", "decide", "code", "push", "assign", "approve-runs", "judge",
            "apply-review", "ignore", "lessons", "health", "status", "outcome", "rollback"} <= used | {"code", "push", "assign"}
    # Not AI: the repo nightly runs them under their own switch (INT-A).
    assert not used & {"backlog-report", "finding-issues"}
    flags = {c: {o for a in p._actions for o in a.option_strings} for c, p in sub.items()}
    for cmd, args in re.findall(r"self-improve ([a-z-]+)((?:[^\n]*\\\n)*[^\n]*)", text):
        if cmd not in sub:
            continue
        for f in re.findall(r"(--[a-z][a-z-]+)", args):
            assert f in flags[cmd], (cmd, f)
    # Flags passed through a bash array: args=(--x ...) and args+=(--y ...), checked per command.
    for cmd in ("code", "push", "assign", "detect", "judge", "publish"):
        block = text[text.index(f"self-improve {cmd} ") - 2000: text.index(f"self-improve {cmd} ")]
        start = block.rfind("args=(")
        for f in re.findall(r"(--[a-z][a-z-]+)", block[start:]):
            assert f in flags[cmd], (cmd, f)


def test_role_jobs_run_the_text_roles_through_ai_role_sh():
    run = "\n".join(_runs(_jobs()["si-roles"]))
    assert "for role in create_issue review_issue plan" in run and "ai-role.sh" in run
    assert 'ai-role.sh" review' in "\n".join(_runs(_jobs()["si-review"]))


def test_exit_one_is_a_decision_and_never_hides_two_three_or_four():
    # Every `case "$rc" in 0|1) exit 0` keeps the other codes: a job is red on 2, 3 and 4.
    text = WF.read_text()
    assert text.count('case "$rc" in 0|1) exit 0 ;; *) exit "$rc" ;; esac') >= 6
    assert "|| true" not in "\n".join(r for j in _jobs().values() for r in _runs(j))


# --------------------------------------------------------------------------- step scripts


def _run(script: str, env: dict, *args, tmp_path: Path) -> tuple[int, dict, str]:
    out = tmp_path / "out.txt"
    out.write_text("")
    e = {"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(out), "GITHUB_REPOSITORY": "acme/app", **env}
    p = subprocess.run([BASH, str(BIN / script), *args], env=e, capture_output=True, text=True)
    kv = dict(line.split("=", 1) for line in out.read_text().splitlines() if "=" in line)
    return p.returncode, kv, p.stdout + p.stderr


ROUTES = [
    ({"EVENT": "schedule"}, "scan", {}),
    ({"EVENT": "workflow_dispatch", "TASK": "report"}, "report", {}),
    ({"EVENT": "workflow_dispatch", "TASK": "manual"}, "manual", {}),
    ({"EVENT": "workflow_run", "WR_CONCLUSION": "success", "WR_EVENT": "pull_request", "WR_BRANCH": "harness-si/12-x",
      "WR_ID": "991"}, "judge", {"run_id": "991"}),
    ({"EVENT": "workflow_run", "WR_CONCLUSION": "failure", "WR_EVENT": "pull_request", "WR_BRANCH": "copilot/fix-3",
      "WR_ID": "992"}, "judge", {"run_id": "992"}),
    ({"EVENT": "workflow_run", "WR_CONCLUSION": "failure", "WR_EVENT": "pull_request", "WR_BRANCH": "dependabot/nuget/x",
      "WR_ACTOR": "dependabot[bot]", "WR_ID": "5"}, "dependabot", {"run_id": "5"}),
    ({"EVENT": "workflow_run", "WR_CONCLUSION": "success", "WR_EVENT": "pull_request", "WR_BRANCH": "dependabot/nuget/x",
      "WR_ACTOR": "dependabot[bot]", "WR_ID": "5"}, "none", {}),
    ({"EVENT": "workflow_run", "WR_CONCLUSION": "failure", "WR_EVENT": "pull_request", "WR_BRANCH": "feature/a",
      "WR_ACTOR": "alice", "WR_ID": "6"}, "none", {}),
    ({"EVENT": "workflow_run", "WR_CONCLUSION": "failure", "WR_EVENT": "schedule", "WR_BRANCH": "main",
      "DEFAULT_BRANCH": "main", "WR_ID": "7"}, "check-error", {"run_id": "7"}),
    ({"EVENT": "workflow_run", "WR_CONCLUSION": "failure", "WR_EVENT": "push", "WR_BRANCH": "main",
      "DEFAULT_BRANCH": "main", "WR_ID": "8"}, "check-error", {}),
    ({"EVENT": "workflow_run", "WR_CONCLUSION": "failure", "WR_EVENT": "push", "WR_BRANCH": "other",
      "DEFAULT_BRANCH": "main", "WR_ID": "8"}, "none", {}),
    ({"EVENT": "issues", "ACTION": "labeled", "LABEL": names.LABEL_GO_AHEAD, "ISSUE": "14"}, "resume",
     {"issues": "[14]", "issue": "14"}),
    ({"EVENT": "issues", "ACTION": "labeled", "LABEL": "harness-raise:budget", "ISSUE": "14"}, "resume", {}),
    ({"EVENT": "issues", "ACTION": "labeled", "LABEL": names.LABEL_IMPROVE, "ISSUE": "3"}, "manual", {"issues": ""}),
    ({"EVENT": "issues", "ACTION": "labeled", "LABEL": "si:snooze", "ISSUE": "3"}, "ignore", {"issue": "3"}),
    ({"EVENT": "issues", "ACTION": "labeled", "LABEL": "bug", "ISSUE": "3"}, "none", {}),
    ({"EVENT": "issue_comment", "COMMENT": "/snooze 30d please", "ISSUE": "9"}, "ignore", {"issue": "9"}),
    ({"EVENT": "issue_comment", "COMMENT": "please /snooze", "ISSUE": "9"}, "none", {}),
    ({"EVENT": "issue_comment", "COMMENT": "/wontfix", "ISSUE": "9", "ISSUE_IS_PR": "true"}, "none", {}),
    ({"EVENT": "pull_request_target", "ACTION": "synchronize", "PR_HEAD_REF": "copilot/fix-1", "PR": "40",
      "PR_HEAD_SHA": SHA}, "approve", {"pr": "40", "head_sha": SHA}),
    ({"EVENT": "pull_request_target", "ACTION": "synchronize", "PR_HEAD_REF": "feature/x", "PR": "40",
      "PR_HEAD_SHA": SHA}, "none", {"pr": ""}),
    ({"EVENT": "pull_request_target", "ACTION": "closed", "PR_HEAD_REF": "harness-si/3-x", "PR": "41",
      "PR_HEAD_SHA": SHA}, "outcome", {"pr": "41"}),
    ({"EVENT": "pull_request_target", "ACTION": "labeled", "LABEL": "si-rollback", "PR_MERGED": "true",
      "PR_HEAD_REF": "harness-si/3-x", "PR": "41", "PR_HEAD_SHA": SHA}, "rollback", {}),
    ({"EVENT": "pull_request_target", "ACTION": "labeled", "LABEL": "si-rollback", "PR_MERGED": "false",
      "PR_HEAD_REF": "harness-si/3-x", "PR": "41", "PR_HEAD_SHA": SHA}, "none", {}),
    # A person's reason label on an agent pull request is recorded by the outcome command (L1).
    ({"EVENT": "pull_request_target", "ACTION": "labeled", "LABEL": "si-reject:too-big", "PR_MERGED": "false",
      "PR_HEAD_REF": "harness-si/3-x", "PR": "41", "PR_HEAD_SHA": SHA}, "outcome", {"pr": "41"}),
    ({"EVENT": "pull_request_target", "ACTION": "labeled", "LABEL": "bug",
      "PR_HEAD_REF": "harness-si/3-x", "PR": "41", "PR_HEAD_SHA": SHA}, "none", {}),
]


@pytest.mark.skipif(not BASH, reason="bash")
@pytest.mark.parametrize("env,route,more", ROUTES)
def test_route(env, route, more, tmp_path):
    rc, kv, out = _run("si-route.sh", env, tmp_path=tmp_path)
    assert rc == 0, out
    assert kv["route"] == route
    for k, v in more.items():
        assert kv[k] == v, k


@pytest.mark.skipif(not BASH, reason="bash")
@pytest.mark.parametrize("env", [
    {"EVENT": "issues", "ACTION": "labeled", "LABEL": names.LABEL_GO_AHEAD, "ISSUE": "14; rm -rf /"},
    {"EVENT": "pull_request_target", "ACTION": "opened", "PR_HEAD_REF": "copilot/x", "PR": "4", "PR_HEAD_SHA": "$(id)"},
    {"EVENT": "workflow_run", "WR_CONCLUSION": "failure", "WR_EVENT": "pull_request", "WR_BRANCH": "harness-si/1",
     "WR_ID": "`id`"},
    {"EVENT": "workflow_dispatch", "TASK": "scan; id"},
])
def test_route_refuses_values_that_are_not_numbers_or_commits(env, tmp_path):
    rc, kv, _ = _run("si-route.sh", env, tmp_path=tmp_path)
    assert rc == 3 and kv == {}


def _record(tmp_path, kind, out, *args):
    d = tmp_path / "start"
    d.mkdir(exist_ok=True)
    (d / "out.json").write_text(json.dumps(out))
    rc, kv, log = _run("si-start-record.sh", {}, kind, str(d), *args, tmp_path=tmp_path)
    files = {p.name: p.read_text() for p in d.iterdir() if p.name != "out.json"}
    return rc, kv, files, log


needs_jq = pytest.mark.skipif(not (BASH and JQ), reason="bash and jq")


@needs_jq
def test_start_record_from_decide(tmp_path):
    rc, kv, files, log = _record(tmp_path, "start", {"issue_number": 12, "start": "yes", "branch": "harness-si/dep-31"}, "12")
    assert rc == 0, log
    assert kv["start"] == "yes"
    assert files == {"kind": "start", "attempt": "1", "branch": "harness-si/dep-31", "dependabot_pr": "31"}


@needs_jq
def test_start_record_waiting_writes_start_no(tmp_path):
    rc, kv, _, _ = _record(tmp_path, "start", {"issue_number": 12, "start": "no", "wait_reason": "high_risk"}, "12")
    assert rc == 0 and kv["start"] == "no"


@needs_jq
def test_start_record_from_judge_fix_carries_the_failure_and_the_next_attempt(tmp_path):
    fail = tmp_path / "failure.txt"
    fail.write_text("PR-06 failed: tests")
    rc, kv, files, log = _record(tmp_path, "judge", {"next": "fix", "issue_number": 12, "pr_number": 40, "attempt": 2,
                                                     "failure_file": str(fail)})
    assert rc == 0, log
    assert kv["fix_issues"] == "[12]" and kv["next"] == "fix" and kv["issue"] == "12" and kv["pr"] == "40"
    assert files["attempt"] == "3" and files["pr"] == "40" and files["failure.md"] == "PR-06 failed: tests"
    assert files["kind"] == "fix"


@needs_jq
def test_start_record_from_judge_review(tmp_path):
    rc, kv, files, _ = _record(tmp_path, "judge", {"next": "review", "issue_number": 12, "pr_number": 40, "attempt": 2})
    assert rc == 0 and kv["review_issues"] == "[12]" and "fix_issues" not in kv and files == {}


@needs_jq
@pytest.mark.parametrize("out", [
    {"next": "stop", "issue_number": 12, "pr_number": 40},
    {"next": "none", "issue_number": "", "pr_number": ""},
    {"next": "done", "issue_number": 12, "pr_number": 40},
])
def test_start_record_nothing_to_do(out, tmp_path):
    rc, kv, files, _ = _record(tmp_path, "judge", out)
    assert rc == 0 and "fix_issues" not in kv and "review_issues" not in kv and files == {}


@needs_jq
@pytest.mark.parametrize("kind,out,arg", [
    ("start", {"issue_number": 12, "start": "yes", "branch": "main"}, "12"),           # outside harness-si/
    ("start", {"issue_number": 12, "start": "yes", "branch": "harness-si/x;id"}, "12"),
    ("start", {"issue_number": 13, "start": "yes"}, "12"),                              # another issue's answer
    ("judge", {"next": "fix", "issue_number": "12 13", "pr_number": 1}, ""),
    ("judge", {"next": "fix$(id)", "issue_number": 12, "pr_number": 1}, ""),
])
def test_start_record_refuses_unexpected_values(kind, out, arg, tmp_path):
    rc, kv, _, _ = _record(tmp_path, kind, out, *([arg] if arg else []))
    assert rc == 2
    assert "fix_issues" not in kv and kv.get("start", "no") in ("no", "yes") and "review_issues" not in kv


def _gh_shim(tmp_path: Path, answers: dict) -> Path:
    """A fake `gh api PATH --jq EXPR` answering from a dict; a missing path fails like a 404."""
    d = tmp_path / "shim"
    d.mkdir(exist_ok=True)
    (d / "answers.json").write_text(json.dumps(answers))
    gh = d / "gh"
    gh.write_text(f"""#!/usr/bin/env bash
path="$2"
v=$(jq -r --arg p "$path" '.[$p] // empty' "{d / 'answers.json'}")
[ -n "$v" ] || {{ echo "gh: Not Found (HTTP 404)" >&2; exit 1; }}
echo "$v"
""")
    gh.chmod(gh.stat().st_mode | stat.S_IEXEC)
    return d


@needs_jq
@pytest.mark.parametrize("files,answers,want", [
    ({"pr": "40", "branch": "harness-si/12-x"}, {"repos/acme/app/pulls/40": SHA}, SHA),
    ({"branch": "harness-si/12-x"}, {"repos/acme/app/branches/harness-si/12-x": OTHER}, OTHER),
    ({"branch": "harness-si/dep-31", "dependabot_pr": "31"}, {"repos/acme/app/pulls/31": SHA}, SHA),
    ({"branch": "harness-si/12-x"}, {"repos/acme/app": "main", "repos/acme/app/branches/main": OTHER}, OTHER),
])
def test_parent_commit(files, answers, want, tmp_path):
    d = tmp_path / "start"
    d.mkdir()
    for k, v in files.items():
        (d / k).write_text(v)
    shim = _gh_shim(tmp_path, answers)
    rc, kv, log = _run("si-parent.sh", {"PATH": f"{shim}:{os.environ['PATH']}"}, str(d), tmp_path=tmp_path)
    assert rc == 0, log
    assert kv["sha"] == want and (d / "parent").read_text() == want


@needs_jq
def test_parent_commit_refuses_what_is_not_a_commit(tmp_path):
    d = tmp_path / "start"
    d.mkdir()
    (d / "pr").write_text("40")
    shim = _gh_shim(tmp_path, {"repos/acme/app/pulls/40": "main"})
    rc, kv, _ = _run("si-parent.sh", {"PATH": f"{shim}:{os.environ['PATH']}"}, str(d), tmp_path=tmp_path)
    assert rc == 2 and "sha" not in kv and not (d / "parent").exists()


# --------------------------------------------------------------------------- WF-01: the caller


def _caller(sha: str = SHA, comment: str = "v4.0.0", extra_job: str = "", path: Path = CALLER_PR) -> str:
    text = path.read_text().replace("OWNER/HARNESS", SRC)
    text = text.replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", f"{sha} # {comment}")
    return text + extra_job


def _gate_caller(sha: str = SHA, comment: str = "v4.0.0") -> str:
    text = (ROOT / "harness" / "templates" / "caller" / "pr-gate.yml").read_text()
    return text.replace("OWNER/HARNESS", SRC).replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", f"{sha} # {comment}")


def _product(files: dict, **kw):
    tpl = yaml.safe_load((ROOT / "harness" / "templates" / "caller" / "pr-gate.yml").read_text())["jobs"]["verdict"]
    return G.workflow_hardening({"pr-gate.yml": _gate_caller(), **files}, harness_source=SRC, verdict_template=tpl,
                                channel=kw.pop("channel", "stable"), **kw)


def _rules(o) -> set:
    return {f["rule"] for f in o.findings or []}


def test_the_caller_template_passes_wf01_with_pull_request_target():
    o = _product({"self-improve.yml": _caller(path=CALLER), "self-improve-pr.yml": _caller()})
    assert o.status == "PASS", o.detail


def test_a_caller_with_a_step_of_its_own_is_refused():
    extra = "  extra:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    permissions: {}\n    steps:\n      - run: echo hi\n"
    o = _product({"self-improve-pr.yml": _caller(extra_job=extra)})
    assert "wf-pull-request-target" in _rules(o)


def test_a_caller_of_another_workflow_on_pull_request_target_is_refused():
    text = _caller().replace("self-improve.yml@", "pr-gate.yml@")
    o = _product({"self-improve-pr.yml": text})
    assert "wf-pull-request-target" in _rules(o)


def test_a_caller_of_another_repos_self_improve_is_refused():
    text = _caller().replace(SRC, "evil/dotnet-azure-security-harness")
    o = _product({"self-improve-pr.yml": text})
    assert {"wf-pull-request-target", "wf-harness-source"} <= _rules(o)


def test_a_caller_on_a_branch_is_refused():
    text = _caller().replace(f"@{SHA}", "@main")
    o = _product({"self-improve-pr.yml": text})
    assert {"wf-pull-request-target", "wf-harness-ref"} <= _rules(o)


def test_pull_request_target_elsewhere_in_the_harness_repo_is_still_refused():
    o = G.workflow_hardening({"other.yml": "on: pull_request_target\npermissions: {}\njobs: {}\n"})
    assert "wf-pull-request-target" in _rules(o)


# --------------------------------------------------------------------------- WF-01: self-improve.yml rules


def _mutated(fn) -> list:
    doc = _doc()
    fn(doc)
    return [p.rule for p in G.self_improve_problems("self-improve.yml", doc)]


MUTATIONS = {
    "switch job without the variable": (lambda d: d["jobs"]["si-switch"].pop("if"), "wf-si-switch"),
    "job that does not need the switch": (lambda d: d["jobs"]["si-health"].update(needs=[]), "wf-si-switch"),
    "job that ignores enabled": (lambda d: d["jobs"]["si-judge"].update({"if": "needs.si-switch.outputs.route == 'judge'"}),
                                 "wf-si-switch"),
    "checkout of the pull request head": (
        lambda d: d["jobs"]["si-approve-runs"]["steps"][0]["with"].update(ref="${{ github.event.pull_request.head.sha }}"),
        "wf-si-untrusted"),
    "event text in a script": (
        lambda d: d["jobs"]["si-ignore"]["steps"][-1].update(run="echo ${{ github.event.comment.body }}"), "wf-si-untrusted"),
    "an input in a script": (
        lambda d: d["jobs"]["si-detect"]["steps"][-1].update(run="echo ${{ inputs.task }}"), "wf-si-untrusted"),
    "AI job with issues write": (lambda d: d["jobs"]["si-roles"]["permissions"].update(issues="write"), "wf-si-ai-credential"),
    "AI job with the App key": (
        lambda d: d["jobs"]["si-code"]["env"].update(K="${{ secrets.HARNESS_SI_APP_PRIVATE_KEY }}"), "wf-si-ai-credential"),
    "agent token outside the environment": (lambda d: d["jobs"]["si-assign"].pop("environment"), "wf-si-write-secret"),
    "contents write": (lambda d: d["jobs"]["si-triage"]["permissions"].update(contents="write"), "wf-si-write-scope"),
    "write-all": (lambda d: d["jobs"]["si-triage"].update(permissions="write-all"), "wf-si-write-scope"),
}


@pytest.mark.parametrize("name", sorted(MUTATIONS))
def test_each_rule_catches_its_weakening(name):
    fn, rule = MUTATIONS[name]
    assert rule in _mutated(fn)


def test_the_rules_apply_through_wf01_in_the_harness_repo():
    doc = _doc()
    doc["jobs"]["si-roles"]["permissions"]["pull-requests"] = "write"
    o = G.workflow_hardening({"self-improve.yml": yaml.safe_dump(doc, sort_keys=False)})
    assert "wf-si-ai-credential" in _rules(o)
    out = G.split_workflow_outcome(o)
    assert out["WF-01"].status == "FAIL"     # locked: no dated baseline can hide it


# --------------------------------------------------------------------------- WF-01: channel (RB) and release (row 2)


def test_a_beta_pin_on_the_stable_channel_is_wf01():
    o = _product({"self-improve.yml": _caller(comment="v4.0.0-beta.1")}, channel="stable")
    assert "wf-harness-channel" in _rules(o)
    assert G.split_workflow_outcome(o)["WF-01"].status == "FAIL"


def test_a_beta_pin_on_the_beta_channel_and_a_stable_pin_pass():
    assert "wf-harness-channel" not in _rules(_product({"self-improve.yml": _caller(comment="v4.0.0-beta.1")}, channel="beta"))
    assert "wf-harness-channel" not in _rules(_product({"self-improve.yml": _caller()}, channel="stable"))


def test_the_channel_is_read_from_the_repo_settings_and_unreadable_means_stable(tmp_path, monkeypatch):
    s = tmp_path / ".harness"
    s.mkdir()
    (s / "updates.yml").write_text("harness_channel: beta\n")
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", str(s))
    assert G.repo_channel() == "beta"
    (s / "updates.yml").write_text("harness_channel: nightly\n")
    assert G.repo_channel() == "stable"


class FakeReleases:
    def __init__(self, tags=None, releases=None, fail=(), repo_visible=True):
        self.tags, self.releases, self.fail, self.calls = tags or {}, releases or {}, set(fail), []
        self.repo_visible = repo_visible

    def __call__(self, path):
        self.calls.append(path)
        if path in self.fail:
            return 500, None
        if path == f"/repos/{SRC}":
            return (200, {"full_name": SRC}) if self.repo_visible else (404, None)
        m = re.fullmatch(rf"/repos/{SRC}/git/ref/tags/(.+)", path)
        if m:
            sha = self.tags.get(m.group(1))
            return (200, {"object": {"type": "commit", "sha": sha}}) if sha else (404, None)
        m = re.fullmatch(rf"/repos/{SRC}/releases/tags/(.+)", path)
        if m:
            r = self.releases.get(m.group(1))
            return (200, r) if r is not None else (404, None)
        return 404, None


def _release_check(text: str, lookup) -> set:
    return {p.rule for p in G.release_pin_problems({"self-improve.yml": text}, SRC, lookup)}


def test_a_published_release_pin_passes_and_each_tag_is_read_once():
    fake = FakeReleases({"v4.0.0": SHA}, {"v4.0.0": {"draft": False, "prerelease": False}})
    files = {"self-improve.yml": _caller(), "pr-gate.yml": _gate_caller()}
    assert G.release_pin_problems(files, SRC, fake) == []
    assert len(fake.calls) == 2


@pytest.mark.parametrize("fake,comment,why", [
    (FakeReleases({}, {}), "v4.0.0", "no tag"),
    (FakeReleases({"v4.0.0": OTHER}, {"v4.0.0": {}}), "v4.0.0", "not the v4.0.0 release commit"),
    (FakeReleases({"v4.0.0": SHA}, {}), "v4.0.0", "no published GitHub release"),
    (FakeReleases({"v4.0.0": SHA}, {"v4.0.0": {"draft": True}}), "v4.0.0", "is a draft"),
    (FakeReleases({"v4.0.0": SHA}, {"v4.0.0": {"prerelease": True}}), "v4.0.0", "pre-release but the tag is not a beta"),
    (FakeReleases({"v4.0.0-beta.1": SHA}, {"v4.0.0-beta.1": {"prerelease": False}}), "v4.0.0-beta.1", "not marked pre-release"),
    (FakeReleases(), "", "without a '# vX.Y.Z' comment"),
])
def test_a_pin_that_is_not_a_published_release_is_wf01(fake, comment, why):
    text = _caller(comment=comment) if comment else _caller().replace(f"{SHA} # v4.0.0", SHA)
    probs = G.release_pin_problems({"self-improve.yml": text}, SRC, fake)
    assert [p.rule for p in probs] == ["wf-harness-release"]
    assert why in str(probs[0])


@pytest.mark.parametrize("fail", [f"/repos/{SRC}/git/ref/tags/v4.0.0", f"/repos/{SRC}/releases/tags/v4.0.0"])
def test_a_lookup_that_fails_raises_never_passes(fail):
    fake = FakeReleases({"v4.0.0": SHA}, {"v4.0.0": {}}, fail=[fail])
    with pytest.raises(G.ReleaseLookupFailed):
        G.release_pin_problems({"self-improve.yml": _caller()}, SRC, fake)


def test_the_release_check_runs_only_when_asked(monkeypatch):
    calls = []

    def fake(path):
        calls.append(path)
        return (200, {}) if path == f"/repos/{SRC}" else (404, None)   # a readable repo with no such tag
    import harnesslib.releasecheck as rc
    monkeypatch.setattr(rc, "live_gh_get", fake)
    monkeypatch.delenv(G.RELEASE_CHECK_ENV, raising=False)
    assert _product({"self-improve.yml": _caller()}).status == "PASS" and calls == []
    monkeypatch.setenv(G.RELEASE_CHECK_ENV, "1")
    o = _product({"self-improve.yml": _caller()})
    assert calls and "wf-harness-release" in _rules(o)
    # The harness repo itself (no source) never looks a pin up.
    calls.clear()
    G.workflow_hardening({"gate.yml": "on: push\npermissions: {}\njobs: {}\n"})
    assert calls == []


def test_release_pin_problems_match_hx_versions_on_the_same_facts(tmp_path):
    # The nightly (versions.caller_pin_rows) and the pull request check agree on the commit and the tag.
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "self-improve.yml").write_text(_caller(sha=OTHER))
    fake = FakeReleases({"v4.0.0": SHA}, {"v4.0.0": {}})
    rows = V.caller_pin_rows(V.Lookups(fake, None), tmp_path, SRC)
    assert [r["state"] for r in rows] == ["FAIL"]
    assert _release_check(_caller(sha=OTHER), fake) == {"wf-harness-release"}


# --------------------------------------------------------------------------- Dependabot (D2): re-run once, weekly scan


def test_detect_reruns_a_red_dependabot_run_once_and_scans_weekly():
    job = _jobs()["si-detect"]
    assert job["permissions"]["actions"] == "write"
    run = next(s["run"] for s in job["steps"] if s.get("id") == "detect")
    assert 'si-dependabot.sh" rerun "$RUNNER_TEMP/trigger"' in run
    assert 'si-dependabot.sh" scan "$RUNNER_TEMP/dep"' in run
    dl = next(s for s in job["steps"] if s.get("name") == "Result files of the triggering run")
    assert dl["with"]["pattern"] == "harness-*" and dl["with"]["run-id"] == "${{ needs.si-switch.outputs.run_id }}"


@needs_jq
def test_dependabot_scan_feeds_only_failed_gate_runs_of_open_dependabot_prs(tmp_path):
    # The gh shim answers the pull request list and the run list; no failed run means no detector call
    # and no signals file (a failed run would call the detector, which needs the harness: tested there).
    answers = {
        "repos/acme/app": "main",
        "repos/acme/app/pulls?state=open&per_page=100": f"12 {SHA}",
        f"repos/acme/app/actions/runs?head_sha={SHA}&status=completed&per_page=50":
            json.dumps({"id": 5, "conclusion": "success", "run_attempt": 1, "path": ".github/workflows/pr-gate.yml"}),
    }
    shim = _gh_shim(tmp_path, answers)
    out = tmp_path / "dep"
    rc, _, log = _run("si-dependabot.sh", {"PATH": f"{shim}:{os.environ['PATH']}", "HARNESS_HOME": str(ROOT / "harness")},
                      "scan", str(out), tmp_path=tmp_path)
    assert rc == 0, log
    assert not (out / "dependabot-signals.json").exists()


@pytest.mark.skipif(not BASH, reason="bash")
def test_dependabot_script_refuses_an_unknown_command(tmp_path):
    rc, _, _ = _run("si-dependabot.sh", {"HARNESS_HOME": str(ROOT / "harness")}, "merge", str(tmp_path), tmp_path=tmp_path)
    assert rc == 2


# ------------------------------------------------------------------ INT-A: L1 jobs and the audit rows sender
def test_outcome_and_rollback_are_separate_jobs_and_rollback_uses_the_app_token():
    jobs = _jobs()
    assert "needs.si-switch.outputs.route == 'outcome'" in jobs["si-outcome"]["if"]
    assert "rollback" not in jobs["si-outcome"]["if"]
    rb = jobs["si-rollback"]
    assert "needs.si-switch.outputs.route == 'rollback'" in rb["if"]
    assert rb["environment"] == "harness-self-improve"
    assert all(str(v) != "write" for v in rb["permissions"].values())     # writes only through the App token
    step = [s for s in rb["steps"] if "self-improve rollback" in str(s.get("run", ""))][0]
    assert step["env"]["GH_API_TOKEN"] == "${{ steps.app.outputs.token }}"


def test_judge_gets_the_findings_for_the_flaky_quarantine():
    steps = _jobs()["si-judge"]["steps"]
    dl = [s for s in steps if (s.get("with") or {}).get("pattern") == "harness-findings-*"]
    assert dl and dl[0].get("continue-on-error") is True
    assert any('--findings "$RUNNER_TEMP/findings"' in str(s.get("run", "")) for s in steps)


def test_audit_rows_sent_to_azure_only_outside_pull_request_events():
    j = _jobs()["si-send"]
    assert "github.event_name != 'pull_request_target'" in j["if"]
    assert "always()" in j["if"] and "vars.AZURE_MONITOR_DCR_ID != ''" in j["if"]
    assert j["permissions"]["id-token"] == "write"
    assert not [k for k, v in j["permissions"].items() if v == "write" and k != "id-token"]
    text = yaml.safe_dump(j)
    assert "secrets." not in text
    assert "harnesslib.collect si-send --rows harness-out/si-send" in text
    # The sender waits for every job that uploads rows, except those that run on pull_request_target
    # only (outcome, rollback): their rows stay in that run's artifacts.
    uploads = {n for n, jj in _jobs().items() if "si-rows-" in yaml.safe_dump(jj)} - {"si-send"}
    assert uploads - set(j["needs"]) == {"si-outcome", "si-rollback"}
