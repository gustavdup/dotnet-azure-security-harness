"""3.3.0 fix bucket A: gate execution safety (I1, I2, I3, M1, M4, M7)."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib import guards as G
from harnesslib import policy as P

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "harness"
WORKFLOWS = ROOT / ".github" / "workflows"
PRGATE = WORKFLOWS / "pr-gate.yml"


def _wf(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------- I1: the draft Verdict step

def _draft_step() -> str:
    return next(s for s in _wf(PRGATE)["jobs"]["verdict"]["steps"] if s.get("id") == "final")["run"]


def _run_draft_step(tmp_path: Path, helper_prints: str, helper_exit: int = 0) -> tuple[int, dict, str]:
    """The Verdict step's own script, draft branch, with a draftstatus stub that prints `helper_prints`."""
    lib = tmp_path / "lib" / "harnesslib"
    lib.mkdir(parents=True)
    (lib / "__init__.py").write_text("")
    (lib / "draftstatus.py").write_text(f"import sys\nsys.stdout.write({helper_prints!r})\nsys.exit({helper_exit})\n")
    out = tmp_path / "out.txt"
    out.write_text("")
    env = {"PATH": os.environ["PATH"], "PYTHONPATH": str(tmp_path / "lib"), "DRAFT": "true", "GITHUB_OUTPUT": str(out),
           "GITHUB_WORKSPACE": str(tmp_path), "VERDICT_EXIT": "0", "PYTHONSAFEPATH": "1"}
    run = _draft_step().replace("python -m", f"{sys.executable} -m")
    rc = subprocess.run(["bash", "-e", "-c", run], env=env, cwd=tmp_path, capture_output=True).returncode
    text = out.read_text()
    return rc, dict(line.split("=", 1) for line in text.splitlines() if "=" in line), text


@pytest.mark.parametrize("printed", [
    "result=pass\n",
    "result=pass\nproblems=0\nmessage=ok\n",
    "message=fine\nresult=pass\n",
    "result=draft-fail\nresult=pass\n",
    "result= pass\n",
    "result=PASS\n",
    "",
    "garbage\n",
])
def test_draft_step_never_outputs_a_value_the_helper_chose(tmp_path, printed):
    rc, outputs, text = _run_draft_step(tmp_path, printed)
    lines = [l for l in text.splitlines() if l.startswith("result")]
    assert lines == ["result=draft-fail"], text
    assert rc != 0


def test_draft_step_passes_only_on_exact_draft_pass(tmp_path):
    rc, outputs, text = _run_draft_step(tmp_path, "result=draft-pass\nproblems=0\nmessage=Draft: quick checks passed.\n")
    assert rc == 0 and outputs == {"result": "draft-pass", "problems": "0", "message": "Draft: quick checks passed."}


def test_draft_step_message_and_problems_are_one_line_each(tmp_path):
    rc, outputs, text = _run_draft_step(tmp_path, "result=draft-fail\nproblems=2; result=pass\nmessage=a\nmessage=b\n")
    assert "problems" not in outputs            # not a plain number: dropped
    assert outputs["message"] == "a" and text.count("message=") == 1
    assert [l for l in text.splitlines() if l.startswith("result")] == ["result=draft-fail"]


# ---------------------------------------------------------------- M1: tier switches read one way

@pytest.mark.parametrize("value,on", [("true", True), ("TRUE", True), ("True", True), ("1", False), ("yes", False),
                                      ("on", False), ("", False), ("false", False), (" true", False)])
def test_tier_switch_is_read_as_the_workflow_reads_it(value, on):
    t = P.tiers_from_env({"HARNESS_CODE_SECURITY": value, "HARNESS_SECRET_PROTECTION": value})
    assert t["code_security"] is on and t["secret_protection"] is on


def test_workflows_test_tier_switches_only_against_true():
    for f in WORKFLOWS.glob("*.yml"):
        for m in re.finditer(r"vars\.HARNESS_(CODE_SECURITY|SECRET_PROTECTION)\s*(==|!=)\s*'([^']*)'", f.read_text()):
            assert m.group(3) == "true", f"{f.name}: {m.group(0)}"


# ---------------------------------------------------------------- I2: no job may write checks or statuses

_WF = """name: other
on: [pull_request]
permissions: {{}}
jobs:
  poster:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
{perms}    steps:
      - run: echo hi
"""


@pytest.mark.parametrize("perms", [
    "    permissions:\n      checks: write\n",
    "    permissions:\n      statuses: write\n",
    "    permissions:\n      contents: read\n      checks: WRITE\n",
    "    permissions: write-all\n",
])
def test_wf01_refuses_a_job_that_can_post_a_check(perms):
    out = G.workflow_hardening({".github/workflows/other.yml": _WF.format(perms=perms)})
    assert out.status == "FAIL"
    assert any(f.get("rule") == "wf-check-write" for f in out.findings), out.detail
    assert "wf-check-write" in G.WF_INTEGRITY_RULES     # WF-01 (locked), never WF-02 hygiene


def test_wf01_refuses_check_write_granted_to_a_reusable_call():
    text = ("name: x\non: [pull_request]\npermissions: {}\njobs:\n  call:\n    permissions:\n      checks: write\n"
            "    uses: ./.github/workflows/y.yml\n")
    out = G.workflow_hardening({".github/workflows/x.yml": text})
    assert any(f.get("rule") == "wf-check-write" for f in out.findings)


@pytest.mark.parametrize("perms", ["", "    permissions:\n      checks: read\n      contents: read\n",
                                   "    permissions: read-all\n", "    permissions:\n      pull-requests: write\n"])
def test_wf01_accepts_jobs_without_check_write(perms):
    out = G.workflow_hardening({".github/workflows/other.yml": _WF.format(perms=perms)})
    assert not any(f.get("rule") == "wf-check-write" for f in out.findings)


def test_wf01_check_write_has_a_fix_hint():
    hints = yaml.safe_load((HARNESS / "config" / "fix-hints.yml").read_text())
    assert "wf-check-write" in json.dumps(hints)
