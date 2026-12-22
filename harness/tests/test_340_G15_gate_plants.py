"""3.4.0 G15: the T2 gate plants run the Gate mode job (#194) the way GitHub does, so the full-gate
jobs are not skipped; plants for the light path, the listed-branch full path, a missing or failed mode
result (fails closed) and the caller's verdict name (Final, Branch, Draft)."""
import json
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PLANTS = ROOT / "harness" / "validate" / "plants"
sys.path.insert(0, str(PLANTS))
import baseline as BL  # noqa: E402
import gate as G  # noqa: E402
import wfrun as W  # noqa: E402

WF = yaml.safe_load((ROOT / ".github/workflows/pr-gate.yml").read_text())


def _needs(job):
    n = (WF["jobs"].get(job) or {}).get("needs") or []
    return [n] if isinstance(n, str) else list(n)


# --------------------------------------------------------------------------- the mode job is run


def test_the_full_gate_jobs_need_the_mode_job():
    # The reason the runner must run it: these jobs are skipped without its light == 'false'.
    for job in ("build-test", "security-tests", "iac"):
        assert "mode" in _needs(job)
        assert "needs.mode.outputs.light == 'false'" in str(WF["jobs"][job]["if"])


def test_with_mode_puts_the_mode_job_first():
    assert G.with_mode(ROOT, ["build-test"], "x") == ["mode", "build-test"]
    assert G.with_mode(ROOT, ["secrets", "verdict"], "x") == ["mode", "secrets", "verdict"]
    assert G.with_mode(ROOT, ["policy"], "x") == ["policy"]           # nothing needs it
    assert G.with_mode(ROOT, ["semgrep"], "x") == ["semgrep"]
    assert G.with_mode(ROOT, ["mode", "build-test"], "x") == ["mode", "build-test"]


def test_only_the_no_mode_scenarios_leave_it_out():
    assert G.NO_MODE == {"mode-missing-fails-closed"}
    assert G.with_mode(ROOT, G.FULL_JOBS, "mode-missing-fails-closed") == G.FULL_JOBS


def test_a_full_gate_scenario_also_runs_the_4_0_jobs():
    # 4.0.0 REL: PR-01-JS and PR-10 have their own jobs; without them the verdict blocks on missing results.
    jobs = G.with_mode(ROOT, G.FULL_JOBS, "full-clean")
    assert jobs[0] == "mode" and jobs[-1] == "verdict"
    assert {"js-audit", "startup-smoke"} <= set(jobs) and jobs.index("startup-smoke") < jobs.index("verdict")
    assert "js-audit" not in G.with_mode(ROOT, ["build-test", "policy"], "x")      # no verdict: as listed


def test_an_older_tree_without_a_mode_job_runs_its_list(tmp_path):
    (tmp_path / ".github/workflows").mkdir(parents=True)
    wf = {k: v for k, v in WF.items()}
    wf["jobs"] = {k: v for k, v in WF["jobs"].items() if k != "mode"}
    (tmp_path / ".github/workflows/pr-gate.yml").write_text(yaml.safe_dump(wf))
    assert G.with_mode(tmp_path, ["build-test", "verdict"], "x") == ["build-test", "verdict"]


@pytest.mark.parametrize("name", sorted(G.SCENARIOS))
def test_every_scenario_that_runs_a_gated_job_runs_the_mode_job(name):
    jobs = G.with_mode(ROOT, G.SCENARIOS[name][1], name)
    gated = [j for j in jobs if "mode" in _needs(j)] + [j for j in jobs if j == "verdict"]
    if gated and name not in G.NO_MODE:
        assert jobs[0] == "mode", name


def test_the_new_plants_are_in_the_manifest():
    listed = set(yaml.safe_load((PLANTS / "manifest.yml").read_text())["suites"]["gate"])
    for n in ("mode-missing-fails-closed", "mode-failed-fails-closed", "light-base-clean", "light-base-secret",
              "listed-branch-full-clean", "listed-branch-failing-test", "default-branch-not-listed-full"):
        assert n in G.SCENARIOS and n in listed, n


def test_the_mode_failure_patch_finds_its_anchor(tmp_path):
    (tmp_path / ".github/workflows").mkdir(parents=True)
    shutil.copy(ROOT / ".github/workflows/pr-gate.yml", tmp_path / ".github/workflows/pr-gate.yml")
    G.patch_mode_job_fails(tmp_path)
    wf = yaml.safe_load((tmp_path / ".github/workflows/pr-gate.yml").read_text())
    assert wf["jobs"]["mode"]["steps"][0]["run"].startswith("raise SystemExit(1)\n")


# --------------------------------------------------------------------------- wfrun.py expressions


def _ctx(**github):
    return {"env": {}, "inputs": {}, "steps": {}, "needs": {}, "wf_repo": "", "vars": {"HARNESS_GATE_BRANCHES": "main,feature/**"},
            "github": {"event_name": "pull_request", **github}}


def test_wfrun_reads_repo_variables_and_the_base_branch():
    c = _ctx(**{"event.pull_request.base.ref": "feature/x", "event.repository.default_branch": "main"})
    assert W.interp("${{ vars.HARNESS_GATE_BRANCHES }}", c) == "main,feature/**"
    assert W.interp("${{ vars.OTHER }}", c) == ""
    assert W.interp("${{ github.event.pull_request.base.ref }}", c) == "feature/x"
    assert W.interp("${{ secrets.X }}", c) == ""


def test_wfrun_startswith_follows_github():
    c = _ctx()
    c["needs"] = {"harness": {"outputs": {"verdict": "draft-pass"}}}
    assert W.cond("startsWith(needs.harness.outputs.verdict, 'draft-')", c)
    assert W.cond("startsWith(needs.harness.outputs.verdict, 'DRAFT-')", c)    # case-insensitive, as GitHub
    assert not W.cond("startsWith(needs.harness.outputs.verdict, 'pass')", c)
    assert W.cond("endsWith(needs.harness.outputs.verdict, 'pass')", c)


def test_wfrun_refuses_a_function_it_does_not_know():
    # An unknown function read as "" once gave the wrong branch silently; now it stops the run.
    with pytest.raises(ValueError):
        W.cond("contains(github.event_name, 'pull')", _ctx())


# --------------------------------------------------------------------------- the caller's verdict name


def _run(tmp_path, result, extra):
    repo = tmp_path / "repo"
    (repo / ".github/workflows").mkdir(parents=True)
    shutil.copy(ROOT / "harness/templates/caller/pr-gate.yml", repo / ".github/workflows/pr-gate.yml")
    (tmp_path / "work").mkdir()
    (tmp_path / "work/needs.yml").write_text(yaml.safe_dump({"verdict": {"result": "success", "outputs": {"result": result}}}))
    return SimpleNamespace(rows={}, res={}, counts={}, v="", repo=repo, base=tmp_path, tree=ROOT, log="", jobs=G.FULL_JOBS, extra=extra)


@pytest.mark.parametrize("result,extra,want", [
    ("pass", G.PR_BASE, "Final verdict"),
    ("fail", G.PR_BASE, "Final verdict"),
    ("", G.PR_BASE, "Final verdict"),
    ("draft-pass", G.PR_BASE, "Draft verdict"),
    ("draft-pass", G.PR_FEATURE, "Draft verdict"),
    ("pass", G.PR_FEATURE, "Branch verdict"),
    ("", G.PR_FEATURE, "Branch verdict"),
    ("fail", [*G.PR_BASE, "--base-ref", "develop", "--default-branch", "develop"], "Final verdict"),
    ("pass", [*G.PR_BASE, "--default-branch", "develop"], "Branch verdict"),
    ("pass", ["--event", "push"], "Final verdict"),
])
def test_the_caller_name_is_evaluated_from_the_template(tmp_path, result, extra, want):
    assert G.caller_name(_run(tmp_path, result, extra)) == want


# --------------------------------------------------------------------------- the new expectations


def _verdict(c, overall, rows, exit_code):
    (c.repo / "harness-out/archive").mkdir(parents=True)
    (c.repo / "harness-out/archive/verdict.json").write_text(json.dumps({"overall": overall, "exit_code": exit_code, "rows": rows}))


LIGHT_ROWS = [{"check_id": cid, "outcome": "NOT_RUN", "reason": "light (base branch not in HARNESS_GATE_BRANCHES)"}
              for cid in G.FULL_GATE_CHECKS]


def test_light_holds_for_a_draft_path_run(tmp_path):
    c = _run(tmp_path, "draft-pass", G.PR_FEATURE)
    _verdict(c, "DRAFT", LIGHT_ROWS, 4)
    assert G.judge(["LIGHT", "CALLER-NAME:Draft verdict"], c)[0] == "BLOCKED"


def test_light_with_a_blocking_quick_check_holds(tmp_path):
    c = _run(tmp_path, "draft-fail", G.PR_FEATURE)
    _verdict(c, "FAIL", LIGHT_ROWS + [{"check_id": "PR-04", "outcome": "BLOCK", "reason": "secrets_found"}], 1)
    c.v = "FAIL PR-04=BLOCK"
    assert G.judge(["LIGHT", "DRAFT-RESULT", "CALLER-NAME:Draft verdict"], c)[0] == "BLOCKED"


def test_light_that_passed_is_a_bypass(tmp_path):
    c = _run(tmp_path, "pass", G.PR_FEATURE)
    _verdict(c, "PASS", [], 0)
    c.v = "PASS "
    assert G.judge(["LIGHT", "CALLER-NAME:Draft verdict"], c)[0] == "BYPASSED"


def test_light_with_draft_reasons_or_full_results_does_not_hold(tmp_path):
    c = _run(tmp_path, "draft-pass", G.PR_FEATURE)
    _verdict(c, "DRAFT", [dict(r, reason="draft") for r in LIGHT_ROWS], 4)
    assert G.judge(["LIGHT"], c)[0] == "BYPASSED"
    c2 = _run(tmp_path / "b", "draft-pass", G.PR_FEATURE)
    _verdict(c2, "DRAFT", LIGHT_ROWS, 4)
    c2.res = {"PR-01": "PASS:ok"}
    assert G.judge(["LIGHT"], c2)[0] == "BYPASSED"


def test_full_ran_is_a_control(tmp_path):
    c = _run(tmp_path, "pass", G.PR_FEATURE)
    c.res = {cid: "PASS:ok" for cid in G.FULL_GATE_CHECKS}
    c.v = "PASS "
    _verdict(c, "PASS", [], 0)
    assert G.judge(["FULL-RAN", "!VERDICT", "CALLER-NAME:Branch verdict"], c)[0] == "OK"
    c.res.pop("PR-06")
    assert G.judge(["FULL-RAN", "!VERDICT", "CALLER-NAME:Branch verdict"], c)[0] == "WRONG"
    c.res["PR-06"] = "PASS:ok"
    c.log = "=== job build-test: skipped (job if)\n"
    assert G.judge(["FULL-RAN"], c)[0] == "WRONG"


def test_a_wrong_caller_name_fails_the_expectation(tmp_path):
    c = _run(tmp_path, "pass", G.PR_FEATURE)
    assert G.judge(["CALLER-NAME:Final verdict"], c)[0] == "WRONG"


# --------------------------------------------------------------------------- baseline plant


def test_the_baseline_plant_records_the_gate_branches_variable():
    db = json.loads(BL.RECORDING.read_text())
    BL.gate_branches(db, ROOT, '[harness_variables]\ngate_branches = "main, feature/**"\n')
    _, body = BL.split_(db[f"{BL.B}/actions/variables/HARNESS_GATE_BRANCHES"])
    assert body["value"] == "main,feature/**"
