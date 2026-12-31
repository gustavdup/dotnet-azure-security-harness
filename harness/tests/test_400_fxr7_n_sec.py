"""4.0.0 beta.4 review round 7 (SEC, FIX7-10): the neighbours of the agent-added window. The window itself
(SEC7-1, SEC7-2, FIX7-4) retired with agent-added.yml in 4.0.0-beta.7 (test_400_b7d_retire.py covers what
replaced it: an agent's new check or rule is a beta check; a graduated rule's window is harness/config/rules.d).

SEC7-3: paths are compared in one form (infra_dir: . included). SEC7-4: no stranded recovery while a run
on the task branch is still going (a re-run keeps its id and creation time). SEC7-5: missed secrets
count against their own cap only (test_400_l_missed_secret.py). SEC7-6: missed_secrets.enabled: false
skips the job before its token is minted.
Every synthetic repo, language id and rule here is made up for the test."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import aggregate as A
from harnesslib import botpr, scanners

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
sys.path.insert(0, str(HARNESS / "validate" / "plants"))

TODAY = datetime.now(timezone.utc).date()
D56 = TODAY + timedelta(days=56)


# ---------------------------------------------------------------- SEC7-3: one path form


@pytest.mark.parametrize("scan_dir,file_path,changed", [
    (".", "/main.bicep", {"main.bicep"}), ("./", "/main.bicep", {"./main.bicep"}),
    ("./infra", "/main.bicep", {"infra/main.bicep"}), ("infra", "/deploy//main.bicep", {"infra/deploy/main.bicep"})])
def test_checkov_window_compares_normalised_paths(tmp_path, scan_dir, file_path, changed):
    ck = {"summary": {"passed": 1, "failed": 1, "parsing_errors": 0}, "results": {"failed_checks": [
        {"check_id": "HX_NEW", "file_path": file_path, "resource": "r", "file_line_range": [3, 9], "check_name": "n"}]}}
    p = tmp_path / "ck.json"
    p.write_text(json.dumps(ck))
    o = scanners.parse_checkov(p, baseline_keys=set(), scan_dir=scan_dir, windows={"HX_NEW": D56}, changed=changed)
    assert (o.reason, o.new_findings, o.window_findings) == ("new_findings", 1, 0)


def test_split_strips_a_prefix_not_characters():
    assert scanners.repo_path("./a//b/../c") == "a/c" and scanners.repo_path(".") == ""


# ---------------------------------------------------------------- SEC7-4 and the same-run guard (FIX7-10)


def _k():
    import si_c1_world as W
    import c1_actions  # noqa: E402  (on the path once si_c1_world is imported)
    return W, c1_actions


def _si_run(w, event="issues"):
    W, c1 = _k()
    run = c1.add_run(w.fake, W.REPO, "f" * 40, "main", None, path=".github/workflows/self-improve.yml", event=event)
    w.env["GITHUB_RUN_ID"] = str(run["id"])
    return str(run["id"])


def _finish(w, rid):
    w.r["actions"]["runs"][rid].update(status="completed", conclusion="success")


def test_a_gate_rerun_in_progress_is_never_called_stranded():
    """k1 (review round 7): the AI review passes while a person re-runs the gate (same run id, same
    created_at); a label by a triager must not stop the live task."""
    from harnesslib.selfimprove import controller, names
    W, _ = _k()
    w = W.World({"triager": "triage"})
    n = w.task_issue()
    w.label(n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    a = _si_run(w)
    assert controller.decide(w.step(), n)["start"] == "yes"
    w.fake.tick(60)
    pr = w.agent_pr(n)
    g = w.gate(pr, "success")
    w.fake.tick(60)
    _finish(w, a)
    b = _si_run(w, "workflow_run")
    assert controller.judge(w.step(), g["id"])["next"] == "review"
    w.fake.tick(120)
    w.r["actions"]["runs"][str(g["id"])].update(status="in_progress", conclusion=None, run_attempt=2)
    controller.apply_review(w.step(), n, {"verdict": "pass", "findings": []})
    w.fake.tick(60)
    _finish(w, b)
    w.fake.tick(60)
    w.label(n, names.LABEL_RAISE_ATTEMPTS, by="triager")
    _si_run(w)
    out = controller.decide(w.step(), n)
    assert out["start"] == "no" and not out.get("stop_reason") and out["why"] == "already started"
    assert names.LABEL_WORKING in w.labels(n) and names.LABEL_NEEDS_HUMAN not in w.labels(n)
    # a completed re-run that started after the record counts as work after it too
    w.r["actions"]["runs"][str(g["id"])].update(status="completed", conclusion="success",
                                                run_started_at=w.r["actions"]["runs"][str(g["id"])].get("updated_at"))
    assert controller.decide(w.step(), n)["why"] == "already started"


def test_the_run_that_started_the_work_is_never_its_own_stranded_run():
    from harnesslib.selfimprove import controller, names
    W, _ = _k()
    w = W.World()
    n = w.task_issue()
    w.label(n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    a = _si_run(w)
    assert controller.decide(w.step(), n)["start"] == "yes"
    w.fake.tick(60)
    _finish(w, a)                       # completed, and this step runs as that same run
    w.env["GITHUB_RUN_ID"] = a
    out = controller.decide(w.step(), n)
    assert out["why"] == "already started" and names.LABEL_WORKING in w.labels(n)


# ---------------------------------------------------------------- SEC7-6 and _git_env (FIX7-10)


def test_missed_secrets_off_skips_the_job_before_the_token():
    doc = yaml.safe_load((ROOT / ".github/workflows/self-improve.yml").read_text())
    assert doc["jobs"]["si-switch"]["outputs"]["missed_secrets"] == "${{ steps.switch.outputs.missed_secrets }}"
    assert "needs.si-switch.outputs.missed_secrets == 'on'" in doc["jobs"]["si-secret-alerts"]["if"]


def test_switch_prints_the_missed_secrets_switch(tmp_path, monkeypatch):
    from harnesslib.selfimprove import cli, config
    out = tmp_path / "gh_out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    f = tmp_path / "self-improve.yml"
    f.write_text("missed_secrets: { enabled: false }\n")
    monkeypatch.setattr(cli, "_settings", lambda: config.load(f))
    assert cli.cmd_switch(type("A", (), {"github_output": True, "live": False})) == 0
    assert "missed_secrets=off" in out.read_text()


def test_collect_when_switched_off_reads_nothing(tmp_path, monkeypatch):
    from harnesslib.selfimprove import cli, config, gh
    from harnesslib.selfimprove import detect_secrets as S
    f = tmp_path / "self-improve.yml"
    f.write_text("missed_secrets: { enabled: false }\n")
    monkeypatch.setattr(cli, "_settings", lambda: config.load(f))
    monkeypatch.setenv("HARNESS_SI_APP_ID", "1")
    monkeypatch.setenv(gh.TOKEN_ENV, "t")
    monkeypatch.setattr(gh, "client", lambda *a, **k: pytest.fail("no API client when switched off"))
    a = type("A", (), {"out": str(tmp_path / "f.json"), "commits": str(tmp_path / "c.txt"), "app_token_outcome": "success"})
    assert S.cmd_collect(a) == 0
    assert json.loads((tmp_path / "f.json").read_text())["status"] == "off" and (tmp_path / "c.txt").read_text() == ""


def test_git_children_of_the_detector_get_no_token(monkeypatch):
    from harnesslib.selfimprove import detect_secrets as S
    from harnesslib.selfimprove import gh
    for k in (gh.TOKEN_ENV, "GH_TOKEN", "GITHUB_TOKEN"):
        monkeypatch.setenv(k, "secret-value")
    seen = []
    monkeypatch.setattr(S.subprocess, "run", lambda *a, **k: seen.append(k.get("env")) or
                        type("P", (), {"returncode": 1, "stdout": "", "stderr": ""})())
    S._has_commit("a" * 40)
    assert seen and seen[0] is not None
    assert not ({gh.TOKEN_ENV, "GH_TOKEN", "GITHUB_TOKEN"} & set(seen[0])) and "PATH" in seen[0]
