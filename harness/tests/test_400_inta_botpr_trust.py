"""4.0.0 integration (INT-A): in the harness repo, HX-BOTPR decides before any code of the pull request
runs (setup-job.sh of the head included), with the base commit's harness, and its decision travels as
step and job outputs that the workflow's verdict output reads. A head that rewrites the guard, the
registry or the result file cannot turn it back."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
PRGATE = ROOT / ".github" / "workflows" / "pr-gate.yml"
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_400_w2_gate as W2  # noqa: E402
import wfrun  # noqa: E402

WF = yaml.safe_load(PRGATE.read_text())
STEPS = WF["jobs"]["policy"]["steps"]


def _index(pred):
    return next(i for i, s in enumerate(STEPS) if pred(s))


def test_the_harness_repo_guard_runs_before_any_harness_code():
    i = _index(lambda s: s.get("id") == "botpr-base")
    assert i < _index(lambda s: s.get("id") == "harness") < _index(lambda s: s.get("id") == "wired")
    # Before it: the checkout and setup-python only (no run: step, nothing from harness/).
    assert all("run" not in s for s in STEPS[:i])
    s = STEPS[i]
    assert s["if"] == "github.event_name == 'pull_request' && job.workflow_repository == github.repository"
    assert "git worktree add --detach" in s["run"] and "HARNESS_CENTRAL=1" in s["run"]
    # It reads the planned flag with the base commit's code, never steps.wired (that runs later).
    assert "steps.wired" not in str(s) and "load_registry" in s["run"]
    # Nothing it writes is under the checkout (setup-job.sh refuses an existing harness-out/).
    assert "GITHUB_WORKSPACE/harness-out" not in s["run"]


def test_the_decision_leaves_as_job_outputs():
    outs = WF["jobs"]["policy"]["outputs"]
    assert outs["botpr-central"] == "${{ steps.botpr-base.outputs.central }}"
    assert outs["botpr-blocks"] == "${{ steps.botpr-base.outputs.blocks }}"


def _verdict(central, blocks, result) -> str:
    value = WF[True]["workflow_call"]["outputs"]["verdict"]["value"] if True in WF else WF["on"]["workflow_call"]["outputs"]["verdict"]["value"]
    expr = re.fullmatch(r"\$\{\{(.*)\}\}", value.strip(), flags=re.S).group(1).replace("jobs.", "needs.")
    ctx = {"needs": {"policy": {"outputs": {"botpr-central": central, "botpr-blocks": blocks}},
                     "verdict": {"outputs": {"result": result}}}, "env": {}, "github": {}, "steps": {}, "inputs": {}}
    return wfrun.ev_bool_or_val(expr, ctx)


@pytest.mark.parametrize("central,blocks,result,want", [
    ("", "", "pass", "pass"),                    # a product repo or a push: the verdict job decides
    ("true", "false", "pass", "pass"),
    ("true", "false", "fail", "fail"),
    ("true", "true", "pass", "fail"),            # the head's aggregate said pass: the base guard wins
    ("true", "true", "draft-pass", "draft-fail"),
    ("true", "", "pass", "fail"),                # the guard step stopped before deciding: fail closed
    ("true", "true", "", "fail"),
])
def test_the_workflow_verdict_output_reads_the_base_decision(central, blocks, result, want):
    assert _verdict(central, blocks, result) == want


def _outputs(text: str) -> dict:
    return dict(line.split("=", 1) for line in text.split("#outputs\n", 1)[-1].splitlines() if "=" in line)


def _planned(text: str, on: bool) -> str:
    line = next(x for x in text.splitlines() if "id: HX-BOTPR," in x)
    new = line.replace(" planned: true,", "") if not on else (line if "planned: true" in line else line.replace("job: policy,", "job: policy, planned: true,"))
    return text.replace(line, new)


def test_a_switched_on_guard_blocks_even_when_the_head_plans_it_again(tmp_path):
    # Build the synthetic harness repo, then make the BASE switch HX-BOTPR on and the HEAD plan it.
    repo, base, ev, G = W2._harness_repo(tmp_path, W2.TAMPER)
    reg = repo / "harness" / "config" / "checks.yml"
    G.git(repo, "checkout", "-q", base)
    G.git(repo, "checkout", "-q", "-b", "base-on")
    reg.write_text(_planned(reg.read_text(), on=False))
    G.git(repo, "commit", "-q", "--allow-empty", "-am", "switch HX-BOTPR on")  # already on since the 4.0 switch-on: keep the step either way
    new_base = G.git(repo, "rev-parse", "HEAD")
    G.git(repo, "checkout", "-q", "-b", "head")
    f = repo / "harness" / "lib" / "harnesslib" / "botpr.py"
    f.write_text(f.read_text() + W2.TAMPER)
    reg.write_text(_planned(reg.read_text(), on=True))           # the head plans it again: never read
    G.git(repo, "commit", "-qam", "agent change")
    head = G.git(repo, "rev-parse", "HEAD")
    import json
    data = json.loads(ev.read_text())
    data["pull_request"]["base"]["sha"], data["pull_request"]["head"]["sha"] = new_base, head
    ev.write_text(json.dumps(data))
    s = STEPS[_index(lambda s: s.get("id") == "botpr-base")]
    script = tmp_path / "botpr.sh"
    script.write_text(s["run"])
    rt = tmp_path / "rt"
    rt.mkdir()
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "GITHUB_WORKSPACE": str(repo), "RUNNER_TEMP": str(rt),
           "BASE_SHA": new_base, "GITHUB_OUTPUT": str(tmp_path / "out.txt"), "SETTINGS": ".harness", "PY": sys.executable,
           "GITHUB_EVENT_PATH": str(ev), "GITHUB_REPOSITORY": G.REPO, "HARNESS_SI_FAKEGH": str(tmp_path / "gh.json"),
           "HARNESS_AGENT_LOGINS": G.AGENT_APP, "GH_API_TOKEN": "", "GITHUB_ACTIONS": "false"}
    p = subprocess.run(s["shell"].replace("{0}", str(script)).split(), cwd=repo, env=env, capture_output=True, text=True)
    out = _outputs("#outputs\n" + (tmp_path / "out.txt").read_text())
    assert out.get("central") == "true" and out.get("wired") == "true", p.stdout + p.stderr[-800:]
    assert out.get("status") == "FAIL" and out.get("blocks") == "true", out
    assert not (repo / "harness-out").exists()          # nothing in the checkout before setup-job.sh


def test_a_planned_guard_reports_but_does_not_block(tmp_path):
    p, res = W2._run_botpr_step(tmp_path, central=True)
    out = _outputs(res)
    planned = W2._registry().find("HX-BOTPR").planned
    assert out.get("status") == "FAIL" and out.get("wired") == ("false" if planned else "true"), res + p.stderr[-500:]
    assert out.get("blocks") == ("false" if planned else "true")


def test_the_base_step_installs_the_base_commits_pinned_packages_first():
    # Before setup-job.sh nothing has installed the harness's packages (pyyaml): the base commit's
    # hash-pinned list, never the head's.
    run = STEPS[_index(lambda s: s.get("id") == "botpr-base")]["run"]
    pip = run.index('pip install')
    assert '--require-hashes -r "$home/requirements.txt"' in run
    assert run.index("git worktree add") < pip < run.index("-m harnesslib botpr")
