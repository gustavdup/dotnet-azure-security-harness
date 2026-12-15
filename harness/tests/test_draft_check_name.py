"""3.3 draft check name: a draft pull request never shows a red or a green required `verdict`.

On a draft (draft-quick-checks), the inner verdict reports draft-pass or draft-fail, never pass, and
the caller's required job reports under "Draft: quick checks". The required `verdict` is not reported
for the draft head, so GitHub shows it as expected. Reproducers:

- a draft can never produce a passing required check (not through a skipped, neutral or renamed job,
  not through a result that is not exactly "pass");
- the draft flag comes from the event payload, never from pull request content;
- ready_for_review always produces the required check from a full run;
- WF-01 accepts exactly the template's name expression and nothing looser.
"""
import json
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

from harnesslib import draftstatus as D
from harnesslib import guards as G

ROOT = Path(__file__).resolve().parents[2]
TPL = ROOT / "harness" / "templates" / "caller" / "pr-gate.yml"
GATE = ROOT / ".github" / "workflows" / "gate.yml"
PRGATE = ROOT / ".github" / "workflows" / "pr-gate.yml"
LIB = ROOT / "harness" / "lib"
SRC = "example-owner/dotnet-security-harness"
SHA = "0123456789abcdef0123456789abcdef01234567"
DRAFT_EXPR = "${{ inputs.draft-quick-checks && github.event_name == 'pull_request' && github.event.pull_request.draft }}"
NAME_EXPR = "${{ startsWith(needs.harness.outputs.verdict, 'draft-') && 'Draft: quick checks' || 'verdict' }}"
REQUIRED = "verdict"
RESULTS = ("pass", "fail", "draft-pass", "draft-fail", "", "PASS", "Pass", "pass ", "DRAFT-PASS", "draft-",
           "draft-passed", "neutral", "skipped", "success", "true", "0")


def _jobs(path):
    return yaml.safe_load(path.read_text())["jobs"]


def _render_name(result: str) -> str:
    """GitHub's rendering of NAME_EXPR (startsWith is case-insensitive in GitHub expressions)."""
    return "Draft: quick checks" if result.lower().startswith("draft-") else "verdict"


def _run_outer(job: dict, result: str) -> int:
    step = job["steps"][0]
    env = {"PATH": os.environ["PATH"], "RESULT": result, "SUMMARY": "summary", "NOTES": "",
           "DRAFT_MESSAGE": "Draft: quick checks passed.", "GITHUB_STEP_SUMMARY": os.devnull}
    return subprocess.run(["bash", "-e", "-c", step["run"]], env=env, capture_output=True).returncode


@pytest.mark.parametrize("path", [TPL, GATE], ids=["template", "gate"])
def test_the_outer_job_name_and_exit_read_the_same_output(path):
    job = _jobs(path)["verdict"]
    assert job["name"] == NAME_EXPR
    assert job["if"] == "always()" and "continue-on-error" not in job
    for result in RESULTS:
        code = _run_outer(job, result)
        name = _render_name(result)
        # The required check is green only for an exact "pass", and only under the name `verdict`.
        if name == REQUIRED and code == 0:
            assert result == "pass", result
        # Every draft-* result reports under the draft name, never as the required check.
        if result.lower().startswith("draft-"):
            assert name != REQUIRED
        if result == "pass":
            assert (name, code) == (REQUIRED, 0)
    assert _run_outer(job, "draft-pass") == 0 and _run_outer(job, "draft-fail") != 0


def test_the_template_and_gate_outer_jobs_are_the_same():
    tpl, gate = _jobs(TPL)["verdict"], _jobs(GATE)["verdict"]
    assert tpl == gate


def _inner_verdict_step():
    steps = _jobs(PRGATE)["verdict"]["steps"]
    return next(s for s in steps if s.get("id") == "final")


def _run_inner(tmp_path, draft: str, exit_code: str, verdict: dict | None) -> tuple[int, dict]:
    step = _inner_verdict_step()
    out = tmp_path / "out.txt"
    out.write_text("")
    arch = tmp_path / "harness-out" / "archive"
    arch.mkdir(parents=True, exist_ok=True)
    vj = arch / "verdict.json"
    if verdict is None:
        vj.unlink(missing_ok=True)
    else:
        vj.write_text(json.dumps(verdict))
    env = {"PATH": os.environ["PATH"], "PYTHONPATH": str(LIB), "DRAFT": draft, "GITHUB_OUTPUT": str(out)}
    if exit_code:
        env["VERDICT_EXIT"] = exit_code
    import sys
    run = step["run"].replace("python -m", f"{sys.executable} -m")
    code = subprocess.run(["bash", "-e", "-c", run], env=env, cwd=tmp_path, capture_output=True).returncode
    outputs = dict(line.split("=", 1) for line in out.read_text().splitlines() if "=" in line)
    return code, outputs


CLEAN_DRAFT = {"overall": "DRAFT", "rows": [{"check_id": "PR-04", "outcome": "PASS"},
                                            {"check_id": "PR-01", "outcome": "NOT_RUN", "reason": "draft"}]}


def test_the_inner_verdict_never_says_pass_on_a_draft(tmp_path):
    verdicts = [CLEAN_DRAFT, None, {"overall": "PASS", "rows": []},
                {"overall": "DRAFT", "rows": [{"check_id": "PR-02", "outcome": "INFRA"}]},
                {"overall": "FAIL", "rows": [{"check_id": "PR-04", "outcome": "BLOCK"}]}]
    for v in verdicts:
        for code in ("0", "1", "2", "3", "4", "", "x"):
            rc, out = _run_inner(tmp_path, "true", code, v)
            assert out.get("result") in ("draft-pass", "draft-fail"), (v, code, out)
            assert (rc == 0) == (out["result"] == "draft-pass"), (v, code, out, rc)
    rc, out = _run_inner(tmp_path, "true", "4", CLEAN_DRAFT)
    assert (rc, out["result"], out["problems"]) == (0, "draft-pass", "0")
    assert out["message"].startswith("Draft: quick checks passed. The full security checks run when you mark")


def test_the_inner_verdict_on_a_full_run_is_pass_only_on_exit_zero(tmp_path):
    for code in ("0", "1", "2", "3", "4", ""):
        rc, out = _run_inner(tmp_path, "false", code, CLEAN_DRAFT)
        assert out["result"] == ("pass" if code == "0" else "fail"), code
        assert not out["result"].startswith("draft-")


def test_draft_status_messages_are_plain_and_never_say_fail():
    r, n, msg = D.status(CLEAN_DRAFT, D.EXIT_DRAFT)
    assert (r, n) == ("draft-pass", 0)
    assert msg == ("Draft: quick checks passed. The full security checks run when you mark this pull request "
                   "ready for review (gh pr ready). Merging needs the full checks.")
    two = {"overall": "FAIL", "rows": [{"outcome": "BLOCK"}, {"outcome": "INFRA"}, {"outcome": "PASS"}]}
    r, n, msg = D.status(two, 1)
    assert (r, n) == ("draft-fail", 2) and msg.startswith("Draft: 2 problems found, see below. The full security checks")
    r, n, msg = D.status({"overall": "FAIL", "rows": [{"outcome": "BLOCK"}]}, 1)
    assert msg.startswith("Draft: 1 problem found, see below.")
    # INFRA in a quick check is not "passed", even though the aggregator's overall is DRAFT.
    assert D.status({"overall": "DRAFT", "rows": [{"outcome": "INFRA"}]}, D.EXIT_DRAFT)[0] == "draft-fail"
    assert D.status(None, D.EXIT_DRAFT)[0] == "draft-fail"
    assert D.status(CLEAN_DRAFT, 0)[0] == "draft-fail"
    for _, _, m in (D.status(CLEAN_DRAFT, 4), D.status(two, 1), D.status(None, 3)):
        assert not re.search(r"\bfail", m, re.I) and "\n" not in m


def test_the_draft_flag_comes_from_the_event_payload_only():
    jobs = _jobs(PRGATE)
    agg = next(s for s in jobs["verdict"]["steps"] if s.get("name") == "Aggregate")
    assert agg["env"]["DRAFT"] == DRAFT_EXPR
    assert _inner_verdict_step()["env"]["DRAFT"] == DRAFT_EXPR
    # Nothing a pull request writes (head ref, title, body, labels, files) feeds the flag or the name.
    for text in (DRAFT_EXPR, NAME_EXPR):
        assert not re.search(r"head_ref|head\.ref|title|body|labels|hashFiles|env\.|vars\.", text), text


def test_ready_for_review_runs_the_full_gate_and_reports_verdict():
    for path in (TPL, GATE):
        doc = yaml.safe_load(path.read_text())
        on = doc.get("on", doc.get(True))
        assert "ready_for_review" in on["pull_request"]["types"], path
        assert "concurrency" not in doc or "cancel-in-progress" in doc["concurrency"]
    # ready_for_review carries pull_request.draft == false: DRAFT_EXPR is false, the result is
    # pass or fail (see test above), and the outer job's name is the required `verdict`.
    for result in ("pass", "fail", ""):
        assert _render_name(result) == REQUIRED


def _callers():
    out = {}
    for f in sorted(TPL.parent.glob("*.yml")):
        out[f".github/workflows/{f.name}"] = f.read_text().replace("OWNER/", "example-owner/").replace(
            "CHANGE-ME-40-char-commit-sha", SHA)
    return out


def _wf01(files):
    tpl = yaml.safe_load(TPL.read_text())["jobs"]["verdict"]
    return G.workflow_hardening(files, harness_source=SRC, verdict_template=tpl)


def test_wf01_accepts_exactly_the_template_name_expression():
    assert _wf01(_callers()).status == "PASS", _wf01(_callers()).detail
    gate = ".github/workflows/pr-gate.yml"
    looser = (
        "verdict",                                                                       # the old literal
        "${{ github.event.pull_request.draft && 'Draft: quick checks' || 'verdict' }}",  # another flag
        "${{ startsWith(needs.harness.outputs.verdict, 'draft') && 'Draft: quick checks' || 'verdict' }}",
        "${{ contains(needs.harness.outputs.verdict, 'draft-') && 'Draft: quick checks' || 'verdict' }}",
        "${{ startsWith(github.head_ref, 'draft-') && 'Draft: quick checks' || 'verdict' }}",
        "${{ 'verdict' }}",
        "Verdict",
    )
    for name in looser:
        files = _callers()
        files[gate] = files[gate].replace(f'    name: "{NAME_EXPR}"\n', f'    name: "{name}"\n', 1)
        assert files[gate] != _callers()[gate]
        o = _wf01(files)
        assert o.status == "FAIL" and "differs from the template job" in o.detail and "name" in o.detail, (name, o.detail)


def test_wf01_refuses_another_job_with_the_draft_name_expression():
    files = _callers()
    files[".github/workflows/fake.yml"] = (
        "name: fake\non: { pull_request: {} }\npermissions: {}\njobs:\n  check:\n"
        f"    name: \"{NAME_EXPR}\"\n    runs-on: ubuntu-24.04\n    timeout-minutes: 1\n"
        "    steps:\n      - run: \"true\"\n")
    o = _wf01(files)
    assert o.status == "FAIL" and "could render as `verdict`" in o.detail, o.detail


# --------------------------------------------------------------------------- old caller, new pr-gate
# A product repo whose Dependabot bump changes only the pinned SHA keeps the 3.2.1 caller body
# (`name: verdict`, `[ "$RESULT" = "pass" ]`) against the 3.3 pr-gate outputs. It must fail closed:
# no draft and no dirty ready run may turn the required check green.
OLD_CALLER = Path(__file__).resolve().parent / "fixtures" / "caller-pr-gate-3.2.1.yml"


def test_an_old_caller_never_passes_with_the_new_outputs():
    job = yaml.safe_load(OLD_CALLER.read_text())["jobs"]["verdict"]
    assert job["name"] == REQUIRED            # the old caller always reports the required check
    for result in RESULTS:
        code = _run_outer(job, result)
        assert (code == 0) == (result == "pass"), (result, code)
    # Every value the 3.3 inner verdict can output on a draft is a failure for the old caller.
    for result in ("draft-pass", "draft-fail", "fail", ""):
        assert _run_outer(job, result) != 0, result


def test_the_inner_verdict_outputs_pass_only_on_a_full_run(tmp_path):
    """The old caller's only green path is the exact output "pass"; the 3.3 inner verdict gives it
    only on a non-draft run whose aggregate exited 0 (so a draft, clean or dirty, never reaches it)."""
    for draft in ("true", "false"):
        for code in ("0", "1", "2", "3", "4", ""):
            for v in (CLEAN_DRAFT, None):
                _, out = _run_inner(tmp_path, draft, code, v)
                if out.get("result") == "pass":
                    assert (draft, code) == ("false", "0"), (draft, code, out)


def test_wf01_flags_an_old_caller_verdict_job():
    """Upgrade note: with the 3.3 template, WF-01 fails a caller that kept the 3.2.1 verdict job
    (fail closed; the pin bump alone turns every pull request red until the job is copied)."""
    files = _callers()
    old = OLD_CALLER.read_text().replace("OWNER/", "example-owner/").replace("CHANGE-ME-40-char-commit-sha", SHA)
    files[".github/workflows/pr-gate.yml"] = old.split("# FIXTURE:", 1)[-1].split("\n", 1)[1]
    o = _wf01(files)
    assert o.status == "FAIL" and "differs from the template job" in o.detail, o.detail


def test_the_wf01_template_hint_says_a_pin_only_bump_is_not_enough():
    from harnesslib import prcomment as PC
    h = PC.Hints.load(ROOT / "harness" / "config" / "fix-hints.yml")
    got = h.find("WF-01", rule="wf-verdict-template")
    assert got.fix.startswith("Copy .github/workflows/<caller> from harness/templates/caller/ of the version you are pinning; "
                              "a pin-only bump (for example from Dependabot) is not enough for this release."), got
