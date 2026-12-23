"""4.0.0 FXR4-E, G-2: WF-02 blocks GitHub Actions expression injection.

A `${{ }}` expression is pasted into the script text before the shell runs it. A workflow that puts
the pull request title (or a branch name, comment, commit message) straight into `run:` passed the
gate in the live run (scenario G5b) once its hygiene findings were fixed. The rule
`wf-expression-injection` is WF-02 (workflow hygiene, new findings always block)."""
from __future__ import annotations

import glob
from datetime import date
from pathlib import Path

import pytest
import yaml

from harnesslib import guards as G
from harnesslib import policy as P

ROOT = Path(__file__).resolve().parents[2]
SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"

# Scenario G5b: every hygiene finding fixed, the title still pasted into the shell.
G5B = f"""
name: PR title echo
on: pull_request
permissions: {{}}
jobs:
  echo:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@{SHA} # v7.0.1
        with:
          persist-credentials: false
      - run: echo "Title is ${{{{ github.event.pull_request.title }}}}"
"""


def _wf(steps: str, env: str = "", job_env: str = "") -> dict[str, str]:
    text = (f"name: x\non: pull_request\npermissions: {{}}\n{env}jobs:\n  j:\n    runs-on: ubuntu-24.04\n"
            f"    timeout-minutes: 5\n    permissions:\n      contents: read\n{job_env}    steps:\n{steps}")
    return {".github/workflows/x.yml": text}


def _rules(files: dict[str, str]) -> list[str]:
    out = G.workflow_hardening(files)
    return [f.get("rule") for f in out.findings]


def test_scenario_g5b_is_a_wf02_finding_that_blocks():
    out = G.workflow_hardening({".github/workflows/pr-title-echo.yml": G5B})
    split = G.split_workflow_outcome(out)
    assert split["WF-01"].status == "PASS"
    wf02 = split["WF-02"]
    assert (wf02.status, wf02.reason, wf02.new_findings) == ("FAIL", "workflow_hygiene", 1)
    f = wf02.findings[0]
    assert f["rule"] == "wf-expression-injection" and f["file"] == ".github/workflows/pr-title-echo.yml"
    assert "github.event.pull_request.title" in f["message"] and '"$VAR"' in f["message"]
    # WF-02 is block-new when rollout.yml does not list it, and new findings always block.
    gate = P.Rollout(0, {}, P.Gate("*", "block")).gate("WF-02")
    assert gate.decide("FAIL", wf02.new_findings, wf02.backlog_findings, date(2026, 12, 23)) == "block"
    assert "WF-02" in P.NEW_ALWAYS_BLOCKS


@pytest.mark.parametrize("expr", [
    "github.event.pull_request.title", "github.event.pull_request.body", "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label", "github.head_ref", "github.event.issue.title", "github.event.issue.body",
    "github.event.comment.body", "github.event.review.body", "github.event.review_comment.body",
    "github.event.head_commit.message", "github.event.commits[0].message", "github.event.commits.*.author.name",
    "github.event.workflow_run.head_branch", "github.event.discussion.title",
    "toJSON(github.event)", "toJSON(github.event.pull_request)", "github.event['pull_request']['title']",
    'github.event["issue"]["body"]', "GITHUB.EVENT.PULL_REQUEST.TITLE", "format('{0}', github.event.issue.title)",
])
def test_untrusted_values_in_run_are_found(expr):
    files = _wf(f"      - run: echo \"${{{{ {expr} }}}}\"\n")
    assert _rules(files) == ["wf-expression-injection"], expr


def test_no_spaces_inside_the_braces():
    assert _rules(_wf("      - run: echo ${{github.event.pull_request.title}}\n")) == ["wf-expression-injection"]


@pytest.mark.parametrize("expr", [
    "github.event.pull_request.number", "github.event.pull_request.base.sha", "github.event.pull_request.head.sha",
    "github.sha", "github.ref_name", "github.event_name", "github.event.repository.default_branch",
    "inputs.ref", "steps.a.outputs.github", "env.SAFE", "runner.temp", "secrets.GITHUB_TOKEN",
])
def test_values_an_outside_person_does_not_set_are_not_findings(expr):
    files = _wf(f"      - env:\n          SAFE: fixed\n        run: echo \"${{{{ {expr} }}}}\"\n")
    assert _rules(files) == [], expr


def test_multi_line_run():
    steps = ("      - name: many lines\n        run: |\n          set -euo pipefail\n          echo start\n"
             "          git checkout \"${{ github.head_ref }}\"\n          echo done\n")
    assert _rules(_wf(steps)) == ["wf-expression-injection"]


def test_folded_run():
    steps = ("      - run: >-\n          echo\n          \"${{ github.event.issue.title }}\"\n"
             "          > out.txt\n")
    assert _rules(_wf(steps)) == ["wf-expression-injection"]


def test_env_indirection_with_a_quoted_shell_variable_is_the_safe_form():
    steps = ("      - env:\n          TITLE: ${{ github.event.pull_request.title }}\n"
             "        run: echo \"Title is $TITLE\"\n")
    assert _rules(_wf(steps)) == []


@pytest.mark.parametrize("where", ["step", "job", "workflow"])
def test_an_env_value_pasted_back_with_an_expression_is_still_injection(where):
    run = "        run: echo \"${{ env.TITLE }}\"\n"
    if where == "step":
        files = _wf("      - env:\n          TITLE: ${{ github.event.pull_request.title }}\n" + run)
    elif where == "job":
        files = _wf("      - name: s\n" + run, job_env="    env:\n      TITLE: ${{ github.event.pull_request.title }}\n")
    else:
        files = _wf("      - name: s\n" + run, env="env:\n  TITLE: ${{ github.event.pull_request.title }}\n")
    out = G.workflow_hardening(files)
    msgs = [f["message"] for f in out.findings]
    assert [f["rule"] for f in out.findings] == ["wf-expression-injection"]
    assert "env.title" in msgs[0] and "holds an event value" in msgs[0]


def test_github_script_script_is_checked():
    steps = (f"      - uses: actions/github-script@{SHA} # v8\n        with:\n          script: |\n"
             "            console.log(\"${{ github.event.comment.body }}\")\n")
    assert _rules(_wf(steps)) == ["wf-expression-injection"]
    safe = (f"      - uses: actions/github-script@{SHA} # v8\n        env:\n          BODY: ${{{{ github.event.comment.body }}}}\n"
            "        with:\n          script: |\n            console.log(process.env.BODY)\n")
    assert _rules(_wf(safe)) == []


def test_if_and_name_expressions_are_not_scripts():
    steps = ("      - name: ${{ github.event.pull_request.title }}\n"
             "        if: contains(github.event.pull_request.title, 'x')\n        run: echo ok\n")
    assert _rules(_wf(steps)) == []


def test_one_finding_per_value_and_step_with_job_in_the_key():
    steps = "      - run: |\n          echo \"${{ github.head_ref }}\"\n          echo \"${{ github.head_ref }}\"\n"
    out = G.workflow_hardening(_wf(steps))
    assert len(out.findings) == 1
    key = G.wf_baseline_key(out.findings[0])
    # The baseline key names the file, the job and the value, never a line number.
    assert key.startswith(".github/workflows/x.yml: j: a run: script expands ${{ github.head_ref }}")


def test_a_baselined_finding_is_backlog():
    out = G.workflow_hardening({".github/workflows/pr-title-echo.yml": G5B})
    base = set(G.wf_baseline(out)["findings"])
    split = G.split_workflow_outcome(out, base)
    assert (split["WF-02"].reason, split["WF-02"].new_findings, split["WF-02"].backlog_findings) == ("backlog_only", 0, 1)


def test_rule_is_registered_as_hygiene_with_a_fix_hint():
    assert "wf-expression-injection" in G.WF_HYGIENE_RULES
    assert ("wf-expression-injection", "expression injection") in G.WF_RULES
    hints = yaml.safe_load((ROOT / "harness/config/fix-hints.yml").read_text())
    assert "wf-expression-injection" in hints["rules"]
    assert "wf-expression-injection" in (ROOT / "harness/docs/CHECKS.md").read_text()


def test_the_harness_workflows_and_templates_have_no_finding():
    files = sorted(glob.glob(str(ROOT / ".github/workflows/*.yml")) + glob.glob(str(ROOT / "harness/templates/**/*.yml"), recursive=True))
    assert files
    hits = []
    for f in files:
        doc = yaml.safe_load(Path(f).read_text())
        if isinstance(doc, dict):
            hits += [str(p) for p in G.injection_problems(f, doc)]
    assert hits == []
