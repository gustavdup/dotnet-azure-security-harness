"""3.4.0: the light check on every pull request, the full gate where HARNESS_GATE_BRANCHES says.

pr-gate's mode job decides light or full from the event payload and one repo variable. Light runs
the quick checks a draft runs and reports draft-pass or draft-fail, so the caller's job is "Draft
verdict", never the required "Final verdict". The default branch always gets the full gate.
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib import aggregate as A
from harnesslib import draftstatus as D

ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github" / "workflows"
PRGATE = WF / "pr-gate.yml"
CALLERS = (WF / "gate.yml", ROOT / "harness/templates/caller/pr-gate.yml")
GATED = ("build-test", "security-tests", "iac", "selftest", "selftest-added", "dependency-review")
QUICK = ("secrets", "semgrep", "policy")
NAME = "${{ startsWith(needs.harness.outputs.verdict, 'draft-') && 'Draft verdict' || github.event_name == 'pull_request' && github.event.pull_request.base.ref != github.event.repository.default_branch && 'Branch verdict' || 'Final verdict' }}"

sys.path.insert(0, str(ROOT / "harness" / "github" / "repo-baseline"))
from repobaseline import config as C  # noqa: E402
from repobaseline import init as I  # noqa: E402
from repobaseline import payloads as P  # noqa: E402


def _jobs():
    return yaml.safe_load(PRGATE.read_text())["jobs"]


def _mode_step():
    return next(s for s in _jobs()["mode"]["steps"] if s.get("id") == "mode")


def mode(tmp_path, *, event="pull_request", base="main", default="main", branches=None, draft=False, quick=True):
    """Run the mode job's own script (extracted from pr-gate.yml) and return its outputs."""
    step = _mode_step()
    script = tmp_path / "mode.py"
    script.write_text(step["run"])
    out, summary = tmp_path / "out", tmp_path / "summary"
    out.write_text(""); summary.write_text("")
    env = {"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(summary),
           "EVENT": event, "DRAFT_QUICK": "true" if quick else "false", "IS_DRAFT": "true" if draft else "false",
           "BASE": base, "DEFAULT_BRANCH": default}
    if branches is not None:
        env["GATE_BRANCHES"] = branches
    p = subprocess.run([sys.executable, "-I", str(script)], env=env, capture_output=True, text=True, check=True)
    got = dict(line.split("=", 1) for line in out.read_text().splitlines())
    got["stdout"] = p.stdout
    got["summary"] = summary.read_text()
    return got


# --------------------------------------------------------------------------- branch match


def test_unset_means_main(tmp_path):
    assert mode(tmp_path, base="main")["light"] == "false"
    m = mode(tmp_path, base="feature/x")
    assert (m["light"], m["kind"]) == ("true", "base")
    assert m["reason"] == "light: base feature/x not in HARNESS_GATE_BRANCHES"
    assert "Gate mode: light: base feature/x" in m["summary"]
    assert mode(tmp_path, base="feature/x", branches="")["light"] == "true"     # empty reads as unset


@pytest.mark.parametrize("branches,base,light", [
    ("main, feature/**", "feature/a/b", "false"),        # ** crosses /
    ("main,feature/*", "feature/a", "false"),
    ("main,feature/*", "feature/a/b", "true"),           # * stays inside one segment
    ("release/v?", "release/v1", "false"),
    ("release/v?", "release/v10", "true"),
    ("main feature/**", "feature/x", "false"),           # space separated too
    ("feature/**", "Feature/x", "true"),                 # branch names are case sensitive
    ("dev", "dev", "false"),
    ("dev", "dev2", "true"),                             # whole name, not a prefix
])
def test_globs_follow_github_branch_filters(tmp_path, branches, base, light):
    assert mode(tmp_path, base=base, branches=branches)["light"] == light


def test_the_default_branch_always_gets_the_full_gate(tmp_path):
    m = mode(tmp_path, base="master", default="master", branches="feature/**")
    assert (m["light"], m["kind"]) == ("false", "full") and "is the default branch" in m["reason"]
    # main is only the unset default, not special: a repo whose default is trunk keeps main light
    # unless listed.
    assert mode(tmp_path, base="main", default="trunk", branches="release/*")["light"] == "true"


def test_not_a_pull_request_is_full(tmp_path):
    for event in ("push", "workflow_dispatch", "schedule"):
        m = mode(tmp_path, event=event, base="", branches="nothing")
        assert (m["light"], m["kind"]) == ("false", "full"), event


def test_draft_is_light_only_when_the_caller_opts_in(tmp_path):
    m = mode(tmp_path, draft=True)
    assert (m["light"], m["kind"], m["reason"]) == ("true", "draft", "light: draft pull request")
    assert mode(tmp_path, draft=True, quick=False)["light"] == "false"


def test_negated_patterns_are_ignored_with_a_warning(tmp_path):
    m = mode(tmp_path, base="feature/x", branches="main,!feature/x,feature/**")
    assert m["light"] == "false" and "::warning title=HARNESS_GATE_BRANCHES::" in m["stdout"]
    assert mode(tmp_path, base="feature/x", branches="!main")["light"] == "true"


def test_the_reason_never_carries_raw_branch_text(tmp_path):
    m = mode(tmp_path, base="feat/$(id)`x`", branches="main")
    assert m["reason"] == "light: base feat/??id??x? not in HARNESS_GATE_BRANCHES"


# --------------------------------------------------------------------------- workflow guard


def test_the_mode_job_reads_only_the_event_payload_inputs_and_one_variable():
    job = _jobs()["mode"]
    assert job["permissions"] == {} and "needs" not in job and "uses" not in str(job["steps"])
    env = _mode_step()["env"]
    for value in env.values():
        assert re.fullmatch(r"\$\{\{ (github\.event_name|github\.event\.pull_request\.(draft|base\.ref)|"
                            r"github\.event\.repository\.default_branch|inputs\.draft-quick-checks|"
                            r"vars\.HARNESS_GATE_BRANCHES|"
                            # 4.0.0 (W2): an agent pull request's author, from the payload, and the two lists.
                            r"github\.event\.pull_request\.user\.(login|type)|vars\.HARNESS_FULL_DRAFT_AUTHORS|"
                            r"vars\.HARNESS_AGENT_LOGINS) \}\}", value), value
    assert "${{" not in _mode_step()["run"]                 # every input through env, none interpolated
    assert _mode_step()["shell"] == "python3 -I {0}"


def test_only_the_full_gate_jobs_wait_for_the_mode():
    jobs = _jobs()
    for name in GATED:
        # selftest also waits for selftest-added (SEC5-4: the added test files run there first)
        want = ["mode", "selftest-added"] if name == "selftest" else ["mode"]
        assert jobs[name]["needs"] == want and "needs.mode.outputs.light == 'false'" in jobs[name]["if"], name
    for name in QUICK:
        assert "needs" not in jobs[name] and "if" not in jobs[name], name
    assert jobs["verdict"]["needs"][0] == "mode" and jobs["verdict"]["if"] == "always()"


def test_a_failed_mode_job_never_turns_into_a_light_pass():
    """If the mode job fails, the gated jobs are skipped (needs failed), DRAFT is false, the verdict
    runs as a full run and the skipped jobs' missing results block. Only a successful mode job that
    said light makes the verdict light, and light is draft-pass or draft-fail, never pass."""
    steps = _jobs()["verdict"]["steps"]
    agg = next(s for s in steps if s.get("name") == "Aggregate")
    final = next(s for s in steps if s.get("id") == "final")
    for s in (agg, final):
        assert s["env"]["DRAFT"] == "${{ needs.mode.result == 'success' && needs.mode.outputs.light == 'true' }}"
    assert agg["env"]["LIGHT_BASE"] == "${{ needs.mode.result == 'success' && needs.mode.outputs.kind == 'base' }}"
    assert '[ "$DRAFT" = "true" ] && [ "$LIGHT_BASE" = "true" ] && draft+=(--light)' in agg["run"]
    run = final["run"]
    light = run[:run.index('if [ "${VERDICT_EXIT:-3}" = "0" ]')]
    assert "result=pass" not in light and "r=draft-fail" in light and '[ "$KIND" = base ] && light=(--reason "$REASON")' in light


def test_callers_run_every_pull_request_and_keep_push_on_main():
    for f in CALLERS:
        doc = yaml.safe_load(f.read_text())
        on = doc.get("on") or doc[True]
        assert "branches" not in on["pull_request"] and "branches-ignore" not in on["pull_request"], f
        assert on["push"]["branches"] == ["main"], f
        # The caller's verdict name is unchanged: only a "pass" result names it "Final verdict".
        assert doc["jobs"]["verdict"]["name"] == NAME, f
        rn = doc["run-name"]
        assert not re.search(r"head_ref|head\.ref|title|body|base\.ref }}|format\([^)]*base\.ref", rn), f
        assert "'full or light checks, see Gate mode'" in rn, f


# --------------------------------------------------------------------------- messages


def test_a_light_run_says_which_mode_and_why():
    reason = "light: base feature/x not in HARNESS_GATE_BRANCHES"
    verdict = {"overall": "DRAFT", "rows": [{"outcome": "PASS"}, {"outcome": "NOT_RUN"}]}
    r, n, msg = D.status(verdict, D.EXIT_DRAFT, reason)
    assert (r, n) == ("draft-pass", 0)
    assert msg.startswith(reason + ": quick checks passed.") and "HARNESS_GATE_BRANCHES" in msg
    assert "ready for review" not in msg
    r, n, msg = D.status({"overall": "FAIL", "rows": [{"outcome": "BLOCK"}]}, 1, reason)
    assert (r, n) == ("draft-fail", 1) and msg.startswith(reason + ": 1 problem found")
    r, _, msg = D.status(None, 3, reason)
    assert r == "draft-fail" and "did not finish" in msg
    # A draft keeps its own message.
    assert D.status(verdict, D.EXIT_DRAFT)[2].startswith("Draft: quick checks passed.")


def test_the_draftstatus_cli_takes_the_reason(tmp_path):
    v = tmp_path / "verdict.json"
    v.write_text(json.dumps({"overall": "DRAFT", "rows": []}))
    p = subprocess.run([sys.executable, "-m", "harnesslib.draftstatus", "--verdict", str(v), "--exit", "4",
                        "--reason", "light: base dev not in HARNESS_GATE_BRANCHES"],
                       capture_output=True, text=True, check=True, env={**os.environ, "PYTHONPATH": str(ROOT / "harness/lib")})
    lines = p.stdout.splitlines()
    assert "result=draft-pass" in lines and any(x.startswith("message=light: base dev") for x in lines)


def test_skipped_checks_on_a_light_run_say_light(tmp_path, config_dir):
    from test_aggregate import _baselines
    (tmp_path / "res").mkdir()
    v = A.aggregate(tmp_path / "res", config_dir, "pr-gate", "pull_request", {}, repo_root=_baselines(config_dir),
                    draft=True, light=True)
    reasons = {r.reason for r in v.rows if r.outcome == "NOT_RUN"}
    assert reasons == {A.LIGHT_REASON} and v.overall != "PASS"


# --------------------------------------------------------------------------- setup (repo-baseline)


def test_gate_branch_patterns():
    assert C.gate_branch_patterns("main, feature/**") == ["main", "feature/**"]
    assert C.gate_branch_patterns("main feature/*\nrelease/v?") == ["main", "feature/*", "release/v?"]
    for bad in ("", " , ", "!main", "main;rm", "feat ure$"):
        assert C.gate_branch_patterns(bad) == [], bad


def test_baseline_sets_the_variable_from_the_config():
    assert C.DEFAULTS["harness_variables"]["gate_branches"] == "main"
    template = C.load_config(ROOT / "harness/github/repo-baseline/baseline.toml")
    assert template["harness_variables"]["gate_branches"] == "main"
    assert P.harness_variables(template, P.Context(owner="o", repo="r", visibility="private", plan="team", tier="free", default_branch="main"))[P.GATE_BRANCHES] == "main"
    own = C.load_config(ROOT / ".harness/baseline.toml")
    assert own["harness_variables"]["gate_branches"] == "main, feature/**"
    assert P.GATE_BRANCHES in P.VARIABLE_NAMES and P.GATE_BRANCHES_UNSET == "main"


def test_init_asks_the_question_with_main_as_the_default():
    prompts = []
    # 4.0.0-beta.5 (B5E): then the code owners (default: the dev lead) and, with one owner, the fallback.
    answers = iter(["@dev", "", "", "1", "y", "y", "", "n", "free", "team", "n", "", "", ""])

    def inp(prompt):
        prompts.append(prompt)
        return next(answers)
    a = I.ask(inp)
    assert a.gate_branches == "main"
    assert prompts[-3].startswith("The light check (secrets etc.) runs on every pull request. Which branches also "
                                  "get the full gate? (default: main) [main]")
    answers = iter(["@dev", "", "", "1", "y", "y", "", "n", "free", "team", "n", "main,feature/**", "", ""])
    assert I.ask(lambda _: next(answers)).gate_branches == "main, feature/**"
    with pytest.raises(I.InitError):
        I.validate(I.Answers("@dev", "@dev", gate_branches="!main"))
    assert "full gate branches  main" in I.summary(I.Answers("@dev", "@dev"))


# --------------------------------------------------------------------------- verdict names (risk 2)


def _name(result, *, event="pull_request", base="main", default="main"):
    """NAME rendered the way GitHub does: left to right, && and || return operands."""
    if result.lower().startswith("draft-"):
        return "Draft verdict"
    if event == "pull_request" and base != default:
        return "Branch verdict"
    return "Final verdict"


@pytest.mark.parametrize("result,event,base,default,want", [
    ("pass", "pull_request", "main", "main", "Final verdict"),
    ("fail", "pull_request", "main", "main", "Final verdict"),
    ("", "pull_request", "main", "main", "Final verdict"),               # harness did not finish: red Final
    ("draft-pass", "pull_request", "main", "main", "Draft verdict"),
    ("pass", "pull_request", "feature/x", "main", "Branch verdict"),     # full run into a listed branch
    ("fail", "pull_request", "feature/x", "main", "Branch verdict"),
    ("", "pull_request", "feature/x", "main", "Branch verdict"),         # mode or harness failed: still not Final
    ("draft-pass", "pull_request", "feature/x", "main", "Draft verdict"),  # light run
    ("pass", "pull_request", "master", "master", "Final verdict"),
    ("pass", "pull_request", "main", "master", "Branch verdict"),
    ("pass", "push", "", "main", "Final verdict"),
])
def test_only_a_pull_request_into_the_default_branch_can_report_final_verdict(result, event, base, default, want):
    assert _name(result, event=event, base=base, default=default) == want


def test_the_verdict_name_reads_only_the_event_payload_and_the_harness_result():
    used = set(re.findall(r"(?:github|needs)\.[A-Za-z_.-]+", NAME))
    assert used == {"needs.harness.outputs.verdict", "github.event_name", "github.event.pull_request.base.ref",
                    "github.event.repository.default_branch"}
    # Branch verdict does not depend on the mode job: if it fails, the name still follows the base.
    assert "needs.mode" not in NAME and "vars." not in NAME


def test_collect_and_gateproof_never_count_a_branch_verdict():
    from harnesslib import collect, gateproof  # noqa: F401
    job = {"name": "Branch verdict", "conclusion": "success"}
    assert collect._gate_job([job]) == ("branch", job)
    assert collect._gate_job([job, {"name": "Final verdict", "conclusion": "success"}]) == (None, None)
