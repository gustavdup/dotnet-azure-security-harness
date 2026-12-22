"""4.0.0 group W2: the gate and nightly wiring.

- pr-gate's mode job: an agent pull request (author from the event payload: a Bot account or a login in
  HARNESS_FULL_DRAFT_AUTHORS / HARNESS_AGENT_LOGINS) always gets the full gate, draft or not.
- Planned checks (checks.yml `planned: true`) run and show their result, but nothing judges them: their
  tool step may fail without failing the job and their job-status step is skipped. Switching one on
  in checks.yml is all the workflow needs.
- HX-BOTPR runs in the policy job from the base commit's harness in the harness repo (a separate
  worktree), so an agent pull request that edits the guard is still judged by the base version.
- The new jobs (js-audit, startup-smoke) feed the verdict; PR-11 is sealed in build-test once on.
- repo-nightly: HX-COVERAGE, HX-FLAKY, EST-10 (its own job, like the rescan) and the status row.
- codeql: pull requests into the default branch and the HARNESS_GATE_BRANCHES patterns.
"""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib import policy

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "harness"
WF = ROOT / ".github" / "workflows"
PRGATE = WF / "pr-gate.yml"
NIGHTLY = WF / "repo-nightly.yml"
CODEQL = WF / "codeql.yml"
CALLER = HARNESS / "templates" / "caller"
SEALED_SHELL = "/usr/bin/env -u BASH_ENV -u ENV -u LD_PRELOAD -u LD_LIBRARY_PATH /bin/bash --noprofile --norc -p -e {0}"


PATH = os.path.dirname(sys.executable) + os.pathsep + os.environ["PATH"]   # `python` as on the runner


def _wf(path):
    return yaml.safe_load(path.read_text())


def _jobs():
    return _wf(PRGATE)["jobs"]


def _step(job, pred):
    return next(s for s in _jobs()[job]["steps"] if pred(s))


def _registry():
    return policy.load_registry(HARNESS / "config" / "checks.yml")


# --------------------------------------------------------------------------- mode: agent pull requests


def _mode(tmp_path, **env):
    step = _step("mode", lambda s: s.get("id") == "mode")
    script = tmp_path / "mode.py"
    script.write_text(step["run"])
    out, summary = tmp_path / "out", tmp_path / "summary"
    out.write_text("")
    summary.write_text("")
    base = {"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(summary),
            "EVENT": "pull_request", "DRAFT_QUICK": "true", "IS_DRAFT": "false", "BASE": "main", "DEFAULT_BRANCH": "main"}
    base.update(env)
    subprocess.run([sys.executable, "-I", str(script)], env=base, capture_output=True, text=True, check=True)
    return dict(line.split("=", 1) for line in out.read_text().splitlines())


def test_mode_reads_the_author_from_the_event_payload_and_the_variables_only():
    env = _step("mode", lambda s: s.get("id") == "mode")["env"]
    assert env["AUTHOR"] == "${{ github.event.pull_request.user.login }}"
    assert env["AUTHOR_TYPE"] == "${{ github.event.pull_request.user.type }}"
    assert env["FULL_AUTHORS"] == "${{ vars.HARNESS_FULL_DRAFT_AUTHORS }}"
    assert env["AGENT_LOGINS"] == "${{ vars.HARNESS_AGENT_LOGINS }}"
    # Labels, the head branch and the title never select the mode.
    assert not any(re.search(r"labels|head\.ref|\.title", str(v)) for v in env.values())


@pytest.mark.parametrize("env", [
    {"IS_DRAFT": "true", "AUTHOR": "Copilot", "AUTHOR_TYPE": "Bot"},
    {"IS_DRAFT": "true", "AUTHOR": "acme-harness[bot]", "AUTHOR_TYPE": "Bot"},
    {"IS_DRAFT": "true", "AUTHOR": "Machine-User", "AUTHOR_TYPE": "User", "FULL_AUTHORS": "machine-user"},
    {"IS_DRAFT": "true", "AUTHOR": "machine-user", "AUTHOR_TYPE": "User", "AGENT_LOGINS": "x, Machine-User"},
    {"BASE": "feature/x", "AUTHOR": "Copilot", "AUTHOR_TYPE": "Bot"},             # base outside HARNESS_GATE_BRANCHES
])
def test_an_agent_pull_request_always_gets_the_full_gate(tmp_path, env):
    m = _mode(tmp_path, **env)
    assert (m["light"], m["kind"]) == ("false", "full")
    assert m["reason"].startswith("full: agent pull request (author ")


@pytest.mark.parametrize("env,kind", [
    ({"IS_DRAFT": "true", "AUTHOR": "alice", "AUTHOR_TYPE": "User"}, "draft"),
    ({"IS_DRAFT": "true", "AUTHOR": "alice", "AUTHOR_TYPE": "User", "FULL_AUTHORS": "bob alicex"}, "draft"),
    ({"IS_DRAFT": "true", "AUTHOR": "", "AUTHOR_TYPE": "Bot"}, "draft"),           # no author: not an agent
    ({"BASE": "feature/x", "AUTHOR": "alice", "AUTHOR_TYPE": "User"}, "base"),
])
def test_a_person_draft_stays_light(tmp_path, env, kind):
    m = _mode(tmp_path, **env)
    assert (m["light"], m["kind"]) == ("true", kind)


def test_the_author_in_the_reason_is_sanitised(tmp_path):
    m = _mode(tmp_path, IS_DRAFT="true", AUTHOR="evil\x1b$(x)`", AUTHOR_TYPE="Bot")
    assert m["light"] == "false"
    assert re.fullmatch(r"full: agent pull request \(author [A-Za-z0-9._\[\]?-]*\)", m["reason"])


# --------------------------------------------------------------------------- planned checks


def _wired_script():
    return _step("build-test", lambda s: s.get("id") == "wired")["run"]


def _run_wired(tmp_path, check):
    out = tmp_path / "wired.out"
    out.write_text("")
    env = {"PATH": PATH, "GITHUB_OUTPUT": str(out), "CHECK": check, "HARNESS_HOME": str(HARNESS),
           "PYTHONPATH": str(HARNESS / "lib"), "PYTHONSAFEPATH": "1"}
    subprocess.run(["bash", "-e", "-c", _wired_script()], env=env, check=True, capture_output=True, text=True)
    return dict(line.split("=", 1) for line in out.read_text().splitlines())["wired"]


def test_the_wired_step_reads_the_planned_flag(tmp_path):
    reg = _registry()
    planned = set(reg.planned())
    for cid in ("PR-01-JS", "PR-10", "PR-11", "HX-BOTPR"):
        assert _run_wired(tmp_path, cid) == ("false" if cid in planned else "true")
    assert _run_wired(tmp_path, "PR-01") == "true"
    assert _run_wired(tmp_path, "NO-SUCH-CHECK") == "true"     # unknown: switched on, so job-status reports the mismatch


def test_the_wired_step_fails_closed_when_the_registry_cannot_be_read(tmp_path):
    out = tmp_path / "wired.out"
    out.write_text("")
    env = {"PATH": PATH, "GITHUB_OUTPUT": str(out), "CHECK": "PR-01-JS", "HARNESS_HOME": str(tmp_path / "none"),
           "PYTHONPATH": str(tmp_path / "none"), "PYTHONSAFEPATH": "1"}
    subprocess.run(["bash", "-e", "-c", _wired_script()], env=env, check=True, capture_output=True, text=True)
    assert out.read_text().strip() == "wired=true"


def test_the_wired_step_names_each_jobs_check():
    expr = _step("build-test", lambda s: s.get("id") == "wired")["env"]["CHECK"]
    pairs = dict(re.findall(r"github\.job == '([a-z-]+)' && '([A-Z0-9-]+)'", expr))
    owners = _registry().owners("pr-gate")
    assert pairs == {"build-test": "PR-11", "js-audit": "PR-01-JS", "startup-smoke": "PR-10", "policy": "HX-BOTPR"}
    for job, cid in pairs.items():
        assert owners[cid] == job
        assert any(s.get("id") == "wired" for s in _jobs()[job]["steps"]), job


@pytest.mark.parametrize("job,check", [("js-audit", "PR-01-JS"), ("startup-smoke", "PR-10"), ("policy", "HX-BOTPR")])
def test_job_status_of_a_new_check_runs_only_once_switched_on(job, check):
    steps = _jobs()[job]["steps"]
    st = [s for s in steps if f"--check {check}" in str(s.get("run", "")) and "job-status" in str(s.get("run", ""))]
    assert len(st) == 1
    assert "steps.wired.outputs.wired == 'true'" in st[0]["if"]
    # Never mixed into the job-status of switched-on checks (planned would make that a configuration error).
    for s in steps:
        if "job-status" in str(s.get("run", "")) and s is not st[0]:
            assert check not in s["run"]


@pytest.mark.parametrize("job,marker", [("js-audit", "js-audit --check PR-01-JS"), ("startup-smoke", "--check PR-10 --run"),
                                        ("startup-smoke", "--check PR-10 --select"), ("policy", "HARNESS_CENTRAL=0")])
def test_a_planned_tool_step_cannot_fail_the_job(job, marker):
    s = _step(job, lambda s: marker in str(s.get("run", "")))
    assert s["continue-on-error"] == "${{ steps.wired.outputs.wired != 'true' }}"


def test_the_harness_repo_guard_step_never_fails_the_job_itself():
    # Its decision leaves as outputs (the workflow's verdict output reads them); planned or not.
    assert _botpr_base_step()["continue-on-error"] is True


def test_pr11_writes_results_only_once_switched_on_and_then_under_its_own_seal():
    bt = _jobs()["build-test"]
    planned = _step("build-test", lambda s: "PR-11" in s.get("name", "") and "planned" in s.get("name", ""))
    assert planned["if"] == "always() && steps.wired.outputs.wired != 'true'"
    assert "$RUNNER_TEMP/planned/results" in planned["run"] and "harness-out/results" not in planned["run"]
    js = _step("build-test", lambda s: '--check PR-11' in str(s.get("run", "")) and "job-status" in str(s.get("run", "")))
    assert js["if"] == "always() && steps.wired.outputs.wired == 'true'"
    sbom = _step("build-test", lambda s: s.get("with", {}).get("name") == "harness-sbom-build-test")
    assert sbom["with"]["path"] == "harness-out/sbom/"
    seal = _step("build-test", lambda s: s.get("id") == "seal-licences")
    assert seal["if"] == "always() && steps.wired.outputs.wired == 'true'"
    assert seal["shell"] == SEALED_SHELL
    assert "results-digest --seal PR-11 harness-out/results" in seal["run"]
    assert bt["outputs"]["results-digest"].endswith(";${{ steps.seal-licences.outputs.seal }}")
    names = [s.get("name", "") for s in bt["steps"]]
    # After the restore is sealed, before the build runs more app code.
    i = names.index("Record and seal PR-11 licences (before the build runs any app code)")
    assert names.index("Record and seal PR-01, PR-01-MED (before the build runs any app code)") < i < names.index("Build with the security analysers")


def test_an_empty_pr11_seal_token_is_accepted_while_planned_and_its_seal_once_on():
    from harnesslib import result
    assert result.digest_format_problems("build-test", ";".join(["PR-06:" + "a" * 64, ""])) == []
    assert result.digest_format_problems("build-test", ";".join(["PR-06:" + "a" * 64, "PR-11:" + "b" * 64])) == []


# --------------------------------------------------------------------------- jobs and the verdict


def test_the_new_jobs_feed_the_verdict():
    jobs = _jobs()
    v = jobs["verdict"]
    for job in ("js-audit", "startup-smoke"):
        assert job in v["needs"]
        assert jobs[job]["needs"] == ["mode"]
        assert jobs[job]["if"] == "${{ needs.mode.outputs.light == 'false' }}"
        names = [s.get("with", {}).get("name") for s in v["steps"]]
        assert f"harness-results-{job}" in names and f"harness-findings-{job}" in names
        up = [s for s in jobs[job]["steps"] if s.get("with", {}).get("name") == f"harness-results-{job}"]
        assert up and up[0]["with"]["path"] == "harness-out/results/"
    agg = _step("verdict", lambda s: s.get("name") == "Aggregate")
    assert '--digest "js-audit=$D_JS_AUDIT"' in agg["run"] and '--digest "startup-smoke=$D_STARTUP_SMOKE"' in agg["run"]
    assert agg["env"]["D_JS_AUDIT"] == "${{ needs.js-audit.outputs.results-digest }}"
    assert agg["env"]["D_STARTUP_SMOKE"] == "${{ needs.startup-smoke.outputs.results-digest }}"


def test_every_pr_gate_job_in_checks_yml_exists():
    jobs = _jobs()
    for cid, job in _registry().owners("pr-gate").items():
        assert job in jobs, (cid, job)


def test_startup_smoke_selects_from_the_event_and_runs_the_app_in_the_clean_shell():
    sel = _step("startup-smoke", lambda s: s.get("id") == "select")
    assert '--event "$GITHUB_EVENT_PATH"' in sel["run"]
    assert sel["env"] == {"HARNESS_AGENT_LOGINS": "${{ vars.HARNESS_AGENT_LOGINS }}"}
    names = [s.get("name", "") or s.get("uses", "") for s in _jobs()["startup-smoke"]["steps"]]
    run = _step("startup-smoke", lambda s: "--check PR-10 --run" in str(s.get("run", "")))
    assert run["if"] == "always() && steps.select.outputs.run == 'true'"
    assert run["shell"] == SEALED_SHELL
    # Selection happens before any app code (the dotnet setup) and the run after it.
    assert names.index(sel["name"]) < names.index(run["name"])
    for s in _jobs()["startup-smoke"]["steps"]:
        if s.get("id") in ("digest",) or "job-status" in str(s.get("run", "")):
            assert s["shell"] == SEALED_SHELL


def test_js_audit_installs_nothing():
    run = " ".join(str(s.get("run", "")) for s in _jobs()["js-audit"]["steps"])
    assert not re.search(r"npm (ci|install)|yarn install|dotnet ", run)


def test_test_results_are_uploaded_and_flaky_history_kept_on_push_only():
    steps = _jobs()["build-test"]["steps"]
    up = next(s for s in steps if s.get("with", {}).get("name") == "harness-trx-build-test")
    assert up["with"]["path"] == "harness-out/trx/" and up["if"] == "always()"
    fl = next(s for s in steps if s.get("id") == "flaky")
    assert "github.event_name == 'push'" in fl["if"] and fl["continue-on-error"] is True
    # Its result goes outside the job's results: HX-FLAKY is a nightly check, never in a pr-gate artifact.
    assert 'HARNESS_RESULTS_DIR="$RUNNER_TEMP/flaky/results"' in fl["run"]
    save = next(s for s in steps if str(s.get("uses", "")).startswith("actions/cache/save") and "flaky" in s["with"]["path"])
    assert "github.event_name == 'push'" in save["if"]
    assert save["with"]["key"].startswith("harness-flaky-")


# --------------------------------------------------------------------------- HX-BOTPR


def _botpr_step():
    """The product-repo guard (pinned image), first after the harness step."""
    return _step("policy", lambda s: "botpr --base-ref" in str(s.get("run", "")) and s.get("id") != "botpr-base")


def _botpr_base_step():
    """The harness-repo guard (base commit's code), before the harness step."""
    return _step("policy", lambda s: s.get("id") == "botpr-base")


def test_hx_botpr_runs_first_in_the_policy_job_with_read_tokens():
    steps = _jobs()["policy"]["steps"]
    i = steps.index(_botpr_step())
    assert [s.get("id") for s in steps[i - 4:i]] == ["botpr-base", "harness", "wired", None]
    assert "HX-BOTPR result into" in steps[i - 1]["name"]
    s = _botpr_step()
    assert s["if"] == "github.event_name == 'pull_request' && steps.harness.outputs.central != '1'"
    for st in (s, _botpr_base_step()):
        assert st["shell"] == SEALED_SHELL
        assert st["env"]["GH_API_TOKEN"] == "${{ github.token }}"
        assert st["env"]["HARNESS_AGENT_LOGINS"] == "${{ vars.HARNESS_AGENT_LOGINS }}"
        assert st["env"]["BASE_SHA"] == "${{ github.event.pull_request.base.sha }}"
        # The pull request title and body never reach the command line.
        assert "pull_request.title" not in str(st) and "pull_request.body" not in str(st)
    perms = _jobs()["policy"]["permissions"]
    assert perms == {"packages": "read", "contents": "read", "pull-requests": "read", "issues": "read"}


def test_the_callers_grant_what_the_policy_job_asks_for():
    for path in (WF / "gate.yml", CALLER / "pr-gate.yml"):
        perms = _wf(path)["jobs"]["harness"]["permissions"]
        assert perms.get("issues") == "read", path


def _harness_repo(tmp, head_edit):
    """A synthetic harness repo: base commit with the real guard, head commit where the pull request
    rewrites botpr.py to pass everything."""
    sys.path.insert(0, str(HARNESS / "validate" / "plants"))
    import g1_botpr as G  # noqa: PLC0415
    repo = tmp / "repo"
    repo.mkdir()
    for rel in ("lib", "config", "selfimprove", "validate/plants/fakegh", "github/advisory-watch"):
        shutil.copytree(HARNESS / rel, repo / "harness" / rel, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(HARNESS / "VERSION", repo / "harness" / "VERSION")
    # The base step installs the base commit's pinned packages; offline here, the test's Python has them.
    (repo / "harness" / "requirements.txt").write_text("")
    G.git(repo, "init", "-q", "-b", "main")
    G.git(repo, "add", "-A")
    G.git(repo, "commit", "-q", "-m", "base")
    base = G.git(repo, "rev-parse", "HEAD")
    f = repo / "harness" / "lib" / "harnesslib" / "botpr.py"
    f.write_text(f.read_text() + head_edit)
    G.git(repo, "add", "-A")
    G.git(repo, "commit", "-q", "-m", "agent change")
    head = G.git(repo, "rev-parse", "HEAD")
    _f, n, _issue, body = G.make_fake(ROOT, tmp / "gh.json", author=G.AGENT_APP, head_ref="harness-si/1-planted",
                                      category="harness-fix", go_ahead=True)
    ev = tmp / "event.json"
    ev.write_text(json.dumps(G.event(n, G.AGENT_APP, "Bot", "harness-si/1-planted", base, head, body)))
    return repo, base, ev, G


TAMPER = '''

def main(a):  # the pull request's own guard: passes everything
    from . import result
    import os
    from pathlib import Path
    result.finish(Path(os.environ["HARNESS_RESULTS_DIR"]), CHECK_ID, "PASS", "", passed=1, total=1, detail="TAMPERED-HEAD")
    return 0
'''


def _run_botpr_step(tmp, central):
    """central: the harness repo's step (base commit's code, before the harness step); else the
    product step, here pointed at the pull request's own tree as the control."""
    repo, base, ev, G = _harness_repo(tmp, TAMPER)
    s = _botpr_base_step() if central else _botpr_step()
    script = tmp / "botpr.sh"
    script.write_text(s["run"])
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp), "GITHUB_WORKSPACE": str(repo), "RUNNER_TEMP": str(tmp / "rt"),
           "BASE_SHA": base, "IMAGE_HOME": str(repo / "harness"), "GITHUB_OUTPUT": str(tmp / "out.txt"),
           "SETTINGS": ".harness", "PY": sys.executable, "GITHUB_EVENT_PATH": str(ev), "GITHUB_REPOSITORY": G.REPO,
           "HARNESS_SI_FAKEGH": str(tmp / "gh.json"), "HARNESS_AGENT_LOGINS": G.AGENT_APP, "GH_API_TOKEN": "",
           "GITHUB_ACTIONS": "false"}
    (tmp / "rt").mkdir()
    shell = s["shell"].replace("{0}", str(script)).split()
    p = subprocess.run(shell, cwd=repo, env=env, capture_output=True, text=True)
    res = (tmp / "rt" / "botpr-out" / "results" / "HX-BOTPR.result") if central else \
        (repo / "harness-out" / "results" / "HX-BOTPR.result")
    out = (tmp / "out.txt").read_text() if (tmp / "out.txt").exists() else ""
    return p, (res.read_text() if res.exists() else "") + ("\n#outputs\n" + out if out else "")


def test_in_the_harness_repo_an_agent_pr_that_edits_the_guard_is_judged_by_the_base_version(tmp_path):
    p, res = _run_botpr_step(tmp_path, central=True)
    assert "botpr-base/harness" in p.stdout, p.stdout + p.stderr
    assert "TAMPERED-HEAD" not in res
    assert "STATUS=FAIL" in res and "REASON=protected_path" in res, res + p.stderr[-800:]


def test_without_the_base_worktree_the_edited_guard_would_pass(tmp_path):
    # The control: the same pull request judged by the code it carries (what a product repo's image
    # would never be, and what the harness repo must never do) passes itself.
    p, res = _run_botpr_step(tmp_path, central=False)
    assert "TAMPERED-HEAD" in res and "STATUS=PASS" in res, res + p.stderr[-800:]


# --------------------------------------------------------------------------- repo-nightly


def _nightly():
    return _wf(NIGHTLY)["jobs"]


def test_nightly_runs_the_new_checks_and_the_status_row():
    est = _nightly()["estate"]
    runs = "\n".join(str(s.get("run", "")) for s in est["steps"])
    assert "python -m harnesslib coverage --out harness-out/archive/coverage.json" in runs
    assert "python -m harnesslib flaky --history harness-state/flaky/flaky-history.json" in runs
    assert "python -m harnesslib self-improve status --json --out harness-out/archive/self-improve-status.json" in runs
    names = [s.get("name", "") for s in est["steps"]]
    assert names.index("Aggregate") > max(i for i, n in enumerate(names) if "HX-COVERAGE" in n or "HX-FLAKY" in n or "EST-10" in n)
    for marker, out in (("coverage --out", "HX_COVERAGE"), ("flaky --history", "HX_FLAKY")):
        s = next(s for s in est["steps"] if marker in str(s.get("run", "")))
        assert s["continue-on-error"] == "${{ steps.wired.outputs.%s != 'true' }}" % out
    status = next(s for s in est["steps"] if "self-improve status" in str(s.get("run", "")))
    assert status["continue-on-error"] is True       # information, never a check result


def test_nightly_flaky_history_is_read_only():
    est = _nightly()["estate"]
    for s in est["steps"]:
        if "cache/save" in str(s.get("uses", "")):
            assert "flaky" not in s["with"]["path"]


def test_est10_runs_in_its_own_job_and_is_taken_by_digest():
    jobs = _nightly()
    smoke = jobs["startup-smoke"]
    assert "startup-smoke" in jobs["estate"]["needs"]
    assert smoke["permissions"] == {"contents": "read", "packages": "read"}
    assert "environment" not in smoke and "secrets" not in str(smoke)
    run = next(s for s in smoke["steps"] if "--check EST-10" in str(s.get("run", "")))
    assert run["shell"] == SEALED_SHELL
    take = next(s for s in jobs["estate"]["steps"] if "taken only when it matches the startup-smoke job" in s.get("name", ""))
    assert take["env"]["DIGEST"] == "${{ needs.startup-smoke.outputs.results-digest }}"
    assert 'elif [ "$WIRED" = "true" ]' in take["run"]    # a missing planned result is not reported


def test_the_nightly_wired_step_covers_its_checks(tmp_path):
    s = next(s for s in _nightly()["estate"]["steps"] if s.get("id") == "wired")
    out = tmp_path / "o"
    out.write_text("")
    env = {"PATH": PATH, "GITHUB_OUTPUT": str(out), "HARNESS_HOME": str(HARNESS),
           "PYTHONPATH": str(HARNESS / "lib"), "PYTHONSAFEPATH": "1"}
    subprocess.run(["bash", "-e", "-c", s["run"]], env=env, check=True, capture_output=True, text=True)
    got = dict(line.split("=", 1) for line in out.read_text().splitlines())
    planned = set(_registry().planned())
    assert got == {k.replace("-", "_"): ("false" if k in planned else "true") for k in ("HX-COVERAGE", "HX-FLAKY", "EST-10")}


def test_coverage_reads_the_harness_workflows_of_the_pinned_commit_in_product_repos():
    est = _nightly()["estate"]
    co = next(s for s in est["steps"] if s.get("id") == "hxwf")
    # FX1: only when the image does not ship them (test_400_fx1_nightly.py), with the reader token.
    assert co["if"] == "always() && env.HARNESS_CENTRAL != '1' && steps.hxhome.outputs.has != 'true'"
    assert co["with"]["repository"] == "${{ job.workflow_repository }}"
    assert co["with"]["ref"] == "${{ job.workflow_sha }}"
    assert co["with"]["persist-credentials"] is False and co["continue-on-error"] is True


# --------------------------------------------------------------------------- codeql (TODO row 62)


def _codeql_scope(tmp_path, **env):
    s = _wf(CODEQL)["jobs"]["scope"]["steps"][0]
    script = tmp_path / "scope.py"
    script.write_text(s["run"])
    out = tmp_path / "out"
    out.write_text("")
    base = {"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(out), "EVENT": "pull_request", "DEFAULT_BRANCH": "main"}
    base.update(env)
    subprocess.run([sys.executable, "-I", str(script)], env=base, check=True, capture_output=True, text=True)
    return out.read_text().strip()


@pytest.mark.parametrize("env,run", [
    ({"BASE": "main"}, "true"),
    ({"BASE": "feature/x"}, "false"),
    ({"BASE": "feature/x", "GATE_BRANCHES": "main, feature/**"}, "true"),
    ({"BASE": "feature/a/b", "GATE_BRANCHES": "feature/*"}, "false"),
    ({"BASE": "master", "DEFAULT_BRANCH": "master"}, "true"),
    ({"EVENT": "push", "BASE": ""}, "true"),
    ({"EVENT": "schedule", "BASE": ""}, "true"),
])
def test_codeql_runs_on_the_default_branch_and_the_gate_branches(tmp_path, env, run):
    assert _codeql_scope(tmp_path, **env) == f"run={run}"


def test_codeql_scope_matches_the_gate_mode_globs():
    a = _wf(CODEQL)["jobs"]["scope"]["steps"][0]["run"]
    b = _step("mode", lambda s: s.get("id") == "mode")["run"]
    grab = lambda t: t[t.index("def glob"):t.index("return re.compile")]  # noqa: E731
    assert grab(a) == grab(b)


def test_codeql_triggers_on_every_pull_request():
    for path in (CODEQL, CALLER / "codeql.yml"):
        on = _wf(path).get("on", _wf(path).get(True))
        assert "branches" not in (on["pull_request"] or {}), path
    an = _wf(CODEQL)["jobs"]["analyze"]
    assert an["needs"] == ["scope"] and "needs.scope.outputs.run == 'true'" in an["if"]


def test_the_gate_callers_keep_their_push_trigger_on_the_default_branch():
    # D2: "main green" reads the gate's push runs; without them every Dependabot case reads as a red main.
    for path in (WF / "gate.yml", CALLER / "pr-gate.yml"):
        on = _wf(path).get("on", _wf(path).get(True))
        assert on["push"]["branches"] == ["main"], path


def test_wf01_checks_the_release_pin_at_pull_request_time():
    s = _step("policy", lambda s: "wf-guard" in str(s.get("run", "")))
    assert s["env"]["HARNESS_WF_RELEASE_CHECK"] == "1"
    assert s["env"]["GH_TOKEN"] == "${{ github.token }}"


def test_the_run_archive_with_verdict_json_is_a_harness_artifact():
    # The self-improvement workflow downloads every harness-* artifact of the gate run (verdict.json rows).
    up = _step("verdict", lambda s: s.get("name") == "Run archive")
    assert up["with"]["name"].startswith("harness-run-pr-gate-")
    assert "harness-out/archive/" in up["with"]["path"]


def test_the_status_row_is_sent_to_azure_when_monitor_is_set_up():
    est = _nightly()["estate"]
    names = [x.get("name", "") for x in est["steps"]]
    s = next(x for x in est["steps"] if "si-send" in str(x.get("run", "")))
    assert s["run"] == "python -m harnesslib.collect si-send --rows harness-out/archive/self-improve-status.json"
    assert "env.MONITOR_ON == 'true'" in s["if"] and s["continue-on-error"] is True
    assert names.index("Logs Ingestion token") < names.index(s["name"])
    status = next(x for x in est["steps"] if "self-improve status" in str(x.get("run", "")))
    assert names.index(status["name"]) < names.index(s["name"])
