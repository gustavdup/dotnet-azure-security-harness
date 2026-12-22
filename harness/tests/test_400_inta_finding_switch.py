"""4.0.0 integration (INT-A): finding issues (row 16) and the weekly backlog report (row 20) are not AI.
They have their own switch, HARNESS_FINDING_ISSUES (off unless exactly `on`, re-read before every
write), independent of the self-improvement switch; their issues carry the filter label
harness-finding; the repo nightly runs them in a job of its own only when the switch is on."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib.selfimprove import backlog_report as B
from harnesslib.selfimprove import config, issues, names

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
LIB = HARNESS / "lib"
sys.path.insert(0, str(HARNESS / "validate" / "plants" / "fakegh"))
import fakeapi  # noqa: E402

REPO = "acme/app"
F1 = {"file": "src/A.cs", "line": 10, "message": "weak hash", "rule": "weak-hash"}


def _verdict():
    return {"workflow": "repo-nightly", "today": "2026-12-22", "run_id": "77",
            "rows": [{"check_id": "PR-02", "name": "Semgrep", "outcome": "WARN", "owner": "[Security owner]",
                      "severity": "high", "mode": "warn", "reason": "findings", "findings": [F1]}]}


def _cli(args, state: Path, cwd: Path, extra: dict):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "GITHUB_"))}
    env.update({"PYTHONPATH": str(LIB), "HARNESS_HOME": str(HARNESS), "HARNESS_SI_FAKEGH": str(state),
                "GITHUB_REPOSITORY": REPO, **extra})
    return subprocess.run([sys.executable, "-m", "harnesslib", *args], env=env, capture_output=True, text=True, cwd=str(cwd))


def _world(tmp_path, live: str | None, settings_enabled=False):
    (tmp_path / ".harness").mkdir(exist_ok=True)
    (tmp_path / ".harness" / "self-improve.yml").write_text(f"enabled: {'true' if settings_enabled else 'false'}\n")
    g = fakeapi.FakeGitHub.empty(REPO)
    if live is not None:
        g.repo(REPO)["variables"][names.VAR_FINDING_ISSUES] = live
    state = tmp_path / "state.json"
    state.write_text(json.dumps(g.state))
    (tmp_path / "verdict.json").write_text(json.dumps(_verdict()))
    return state


@pytest.mark.parametrize("value,on", [("on", True), (" on ", True), ("On", False), ("true", False), ("", False), (None, False)])
def test_exactly_on(value, on):
    env = {} if value is None else {names.VAR_FINDING_ISSUES: value}
    assert config.finding_issues_state(env).on is on
    assert config.finding_issues_state({names.VAR_FINDING_ISSUES: "on"}, live_error=True).on is False


def test_on_without_self_improvement_and_labelled(tmp_path):
    state = _world(tmp_path, "on", settings_enabled=False)     # self-improvement off and disabled
    p = _cli(["self-improve", "finding-issues", "--verdict", str(tmp_path / "verdict.json")], state, tmp_path,
             {names.VAR_FINDING_ISSUES: "on"})
    assert p.returncode == 0 and "opened 1" in p.stdout, p.stdout + p.stderr
    after = json.loads(state.read_text())["repos"][REPO]
    made = [i for i in after["issues"].values()]
    assert len(made) == 1
    assert names.LABEL_FINDING in [x["name"] if isinstance(x, dict) else x for x in made[0]["labels"]]
    assert names.LABEL_FINDING in after["labels"] or any(
        (x.get("name") if isinstance(x, dict) else x) == names.LABEL_FINDING for x in (after["labels"] or []))


def test_self_improvement_switch_does_not_turn_it_on(tmp_path):
    state = _world(tmp_path, None, settings_enabled=True)
    p = _cli(["self-improve", "finding-issues", "--verdict", str(tmp_path / "verdict.json")], state, tmp_path,
             {names.VAR_SWITCH: "on"})
    assert p.returncode == 0 and "finding issues and the backlog report are off" in p.stdout
    assert json.loads(state.read_text()).get("_writes", []) == []


@pytest.mark.parametrize("live", ["off", None])
def test_switched_off_on_github_mid_run_writes_nothing(tmp_path, live):
    # The run started with the variable on (env); on GitHub it is now off or deleted.
    state = _world(tmp_path, live)
    p = _cli(["self-improve", "finding-issues", "--verdict", str(tmp_path / "verdict.json")], state, tmp_path,
             {names.VAR_FINDING_ISSUES: "on"})
    assert p.returncode == 0 and "finding issues and the backlog report are off" in p.stdout, p.stdout + p.stderr
    assert json.loads(state.read_text()).get("_writes", []) == []


def test_backlog_report_issue_carries_the_label():
    g = fakeapi.FakeGitHub.empty(REPO)
    from datetime import date
    n = B.publish(g, REPO, B.Report(date(2026, 12, 22), 30))
    labels = g.repo(REPO)["issues"][str(n)]["labels"]
    assert names.LABEL_FINDING in [x["name"] if isinstance(x, dict) else x for x in labels]


def test_label_is_known_to_the_baseline():
    assert names.LABEL_FINDING in names.LABELS
    assert names.VAR_FINDING_ISSUES in names.VARIABLES


def _nightly():
    return yaml.safe_load((ROOT / ".github" / "workflows" / "repo-nightly.yml").read_text())["jobs"]


def test_nightly_job_only_when_on_and_least_privilege():
    jobs = _nightly()
    j = jobs["finding-issues"]
    assert "vars.HARNESS_FINDING_ISSUES == 'on'" in j["if"] and "always()" in j["if"]
    assert j["needs"] == ["estate"]
    assert j["permissions"] == {"contents": "read", "issues": "write", "actions": "read", "pull-requests": "read",
                                "packages": "read"}
    assert "environment" not in j and "secrets." not in yaml.safe_dump(j)
    run = yaml.safe_dump(j["steps"])
    assert "self-improve finding-issues --verdict" in run and "self-improve backlog-report" in run
    # Only this job writes issues.
    others = [n for n, jj in jobs.items() if n != "finding-issues" and (jj.get("permissions") or {}).get("issues") == "write"]
    assert others == []


def test_caller_grants_issues_write_and_self_improve_no_longer_runs_them():
    caller = yaml.safe_load((HARNESS / "templates" / "caller" / "repo-nightly.yml").read_text())
    assert caller["jobs"]["harness"]["permissions"]["issues"] == "write"
    si = (ROOT / ".github" / "workflows" / "self-improve.yml").read_text()
    assert "self-improve backlog-report" not in si and "self-improve finding-issues" not in si


def test_runs_in_a_repo_without_self_improvement_settings(tmp_path):
    state = _world(tmp_path, "on")
    (tmp_path / ".harness" / "self-improve.yml").unlink()      # self-improvement never set up
    p = _cli(["self-improve", "finding-issues", "--verdict", str(tmp_path / "verdict.json")], state, tmp_path,
             {names.VAR_FINDING_ISSUES: "on"})
    assert p.returncode == 0 and "opened 1" in p.stdout, p.stdout + p.stderr
    p = _cli(["self-improve", "backlog-report"], state, tmp_path, {names.VAR_FINDING_ISSUES: "on"})
    assert p.returncode == 0, p.stdout + p.stderr
