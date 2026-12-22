"""4.0.0 integration (INT-A): the controller's judge classifies a gate run with D2's break table
(a compile error is PR-01-CA ERROR build_failed: the change's own failure, never infrastructure)
and reads the default branch's flaky quarantine. Fake results only."""
from __future__ import annotations

import sys
from pathlib import Path

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
import si_c1_world as W  # noqa: E402

from harnesslib import result  # noqa: E402
from harnesslib.selfimprove import controller  # noqa: E402

RED = {"conclusion": "failure"}
Q = {"flakytests.sometimes": {"owner": "lead"}}


def results(tmp_path, **checks):
    d = tmp_path / f"r{len(list(tmp_path.iterdir()))}"
    d.mkdir()
    for cid, (status, reason) in checks.items():
        result.write(result.path_for(d, cid.replace("_", "-")), result.Result(check_id=cid.replace("_", "-"), status=status, reason=reason))
    return result.read_dir(d)[0]


def test_compile_error_is_red_not_infrastructure(tmp_path):
    res = results(tmp_path, **{"PR-01-CA": ("ERROR", "build_failed"), "PR-06": ("ERROR", "no_trx_files")})
    v = controller.classify(RED, res, [], quarantined={})
    assert v.kind == "red" and ("PR-01-CA", "ERROR", "build_failed") in v.failing


def test_restore_conflict_and_build_before_analysis_are_red(tmp_path):
    assert controller.classify(RED, results(tmp_path, **{"PR-01": ("FAIL", "restore_failed")}), [], quarantined={}).kind == "red"
    res = results(tmp_path, **{"PR-01-CA": ("ERROR", "build_failed_before_analysis")})
    assert controller.classify(RED, res, [], quarantined={}).kind == "red"


def test_a_break_is_never_green_even_when_the_run_says_success(tmp_path):
    res = results(tmp_path, **{"PR-01-CA": ("ERROR", "build_failed")})
    assert controller.classify({"conclusion": "success"}, res, [], quarantined={}).kind == "red"


def test_other_errors_alone_are_still_infrastructure(tmp_path):
    res = results(tmp_path, **{"PR-05": ("ERROR", "tool_crashed")})
    assert controller.classify(RED, res, [], quarantined={}).kind == "infra"


def _tests_failed(tmp_path, tests):
    findings = tmp_path / f"f{len(list(tmp_path.iterdir()))}"
    result.write_findings(findings, "PR-06", [{"file": None, "line": None, "test": t, "message": f"test failed: {t}"} for t in tests])
    return results(tmp_path, **{"PR-06": ("FAIL", "tests_failed")}), findings


def test_quarantined_failures_only_are_a_flake(tmp_path):
    res, findings = _tests_failed(tmp_path, ["HarnessSample.Tests.FlakyTests.Sometimes"])
    assert controller.classify(RED, res, [], findings, quarantined=Q).kind == "infra"


def test_a_failure_outside_the_quarantine_is_red(tmp_path):
    res, findings = _tests_failed(tmp_path, ["HarnessSample.Tests.FlakyTests.Sometimes", "HarnessSample.Tests.Other.Real"])
    assert controller.classify(RED, res, [], findings, quarantined=Q).kind == "red"


def test_quarantine_needs_the_failing_test_names(tmp_path):
    res = results(tmp_path, **{"PR-06": ("FAIL", "tests_failed")})
    assert controller.classify(RED, res, [], None, quarantined=Q).kind == "red"


def test_security_tests_are_never_taken_as_flaky(tmp_path):
    findings = tmp_path / "fs"
    result.write_findings(findings, "PR-06-SEC", [{"file": None, "line": None, "test": "HarnessSample.Tests.FlakyTests.Sometimes", "message": "x"}])
    res = results(tmp_path, **{"PR-06-SEC": ("FAIL", "tests_failed")})
    assert controller.classify(RED, res, [], findings, quarantined=Q).kind == "red"


def test_the_quarantine_is_read_from_the_checkout_the_judge_runs_in(tmp_path, monkeypatch):
    (tmp_path / ".harness").mkdir()
    (tmp_path / ".harness" / "flaky-tests.yml").write_text(
        "version: 1\nquarantined:\n  - test: HarnessSample.Tests.FlakyTests.Sometimes\n    project: HarnessSample.Tests\n"
        "    owner: lead\n    reason: flips\n    added: 2099-01-01\n    expires: 2099-01-20\n", encoding="utf-8")
    monkeypatch.setenv("HARNESS_REPO_ROOT", str(tmp_path))
    from datetime import date, datetime, timezone

    class Day(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2099, 1, 5, tzinfo=timezone.utc)
    monkeypatch.setattr(controller, "datetime", Day)
    assert controller.quarantine() == controller.flaky.quarantine_for(tmp_path, date(2099, 1, 5)) != {}
    res, findings = _tests_failed(tmp_path, ["HarnessSample.Tests.FlakyTests.Sometimes"])
    assert controller.classify(RED, res, [], findings).kind == "infra"


def test_judge_asks_for_a_fix_on_an_agent_compile_error(tmp_path):
    w = W.World()
    n = w.task_issue("dependency-fix")
    assert controller.decide(w.step(), n)["start"] == "yes"
    pr = w.agent_pr(n)
    res = results(tmp_path, **{"PR-01-CA": ("ERROR", "build_failed"), "PR-06": ("ERROR", "no_trx_files")})
    o = controller.judge(w.step(), w.gate(pr)["id"], res)
    assert o["next"] == "fix", o
    assert "PR-01-CA: ERROR (build_failed)" in o["failure"]
