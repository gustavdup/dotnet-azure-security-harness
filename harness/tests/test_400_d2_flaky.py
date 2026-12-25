"""4.0.0 group D2: flaky tests (plan 3.11). The quarantine file (owner, at most 30 days, never a
security test project), the run history, HX-FLAKY and the flaky detector (issue only)."""
from __future__ import annotations

import json
import os
from datetime import date, datetime, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import result
from harnesslib.selfimprove import cli, config, detect
from harnesslib.selfimprove import flaky as F

HARNESS = Path(__file__).resolve().parents[1]
TODAY = date(2026, 12, 22)
NOW = datetime(2026, 12, 22, 3, 0, tzinfo=timezone.utc)


def qfile(tmp_path, entries, name="flaky-tests.yml"):
    p = tmp_path / name
    p.write_text(yaml.safe_dump({"version": 1, "quarantined": entries}))
    return p


def entry(**kw):
    e = {"test": "OrderTests.Creates", "project": "App.Tests", "owner": "alice", "reason": "times out",
         "added": "2026-12-20", "expires": "2027-01-10"}
    e.update(kw)
    return e


def test_test_key_matches_the_gate_report_and_trx_names():
    assert F.test_key("Acme.App.Tests.OrderTests.Creates(x: 1, y: \"a b\")") == "ordertests.creates"
    assert F.test_key("OrderTests.Creates(x: 2)") == "ordertests.creates"
    assert F.identity("ordertests.creates", "App.Tests") == "flaky:app.tests:ordertests.creates"
    assert F.identity("x" * 300).startswith("flaky:sha256:")


def test_the_template_is_a_valid_empty_quarantine():
    q = F.read_quarantine(HARNESS / "templates" / "settings" / F.QUARANTINE_FILE, TODAY)
    assert q.active == {} and q.expired == [] and q.refused == []


def test_quarantine_rules(tmp_path):
    p = qfile(tmp_path, [entry(), entry(test="A.Old", added="2026-11-01", expires="2026-11-20"),
                         entry(test="A.Long", expires="2027-02-01"),
                         entry(test="Sec.T", project="App.SecurityTests")])
    q = F.read_quarantine(p, TODAY)
    assert list(q.active) == ["ordertests.creates"] and [e.test for e in q.expired] == ["a.old"]
    assert {k for k, _ in q.refused} == {"a.long", "sec.t"}
    assert F.load_quarantine(p, TODAY) == q.active
    assert F.is_quarantined(q.active, "Ns.OrderTests.Creates(1)") and not F.is_quarantined(q.active, "A.Old")
    # the entry expires: it stops applying the day after
    assert F.load_quarantine(p, date(2027, 1, 11)) == {}


@pytest.mark.parametrize("bad", [entry(owner="bot[bot]"), entry(reason=""), entry(test="NoClass"), {"test": "A.B"},
                                 entry(added="yesterday"), entry(extra=1)])
def test_a_malformed_quarantine_is_a_configuration_error(tmp_path, bad):
    with pytest.raises(F.QuarantineError):
        F.read_quarantine(qfile(tmp_path, [bad]), TODAY)


def test_a_reader_that_only_consults_the_quarantine_applies_none_when_it_is_broken(tmp_path):
    (tmp_path / ".harness").mkdir()
    (tmp_path / ".harness" / F.QUARANTINE_FILE).write_text("version: 1\nquarantined: [{test: A.B}]\n")
    assert F.quarantine_for(tmp_path, TODAY) == {}
    qfile(tmp_path / ".harness", [entry()])
    assert list(F.quarantine_for(tmp_path, TODAY)) == ["ordertests.creates"]


TRX = """<?xml version="1.0" encoding="utf-8"?>
<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">
  <TestDefinitions>{defs}</TestDefinitions>
  <Results>{results}</Results>
</TestRun>"""


def trx(path: Path, outcomes: dict, project="App.Tests"):
    defs = "".join(f'<UnitTest id="{i}" storage="/src/{project}/bin/{project}.dll"/>' for i, _ in enumerate(outcomes))
    res = "".join(f'<UnitTestResult testId="{i}" testName="Acme.{name}" outcome="{o}"/>' for i, (name, o) in enumerate(outcomes.items()))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(TRX.format(defs=defs, results=res))
    return path


def test_read_trx(tmp_path):
    p = trx(tmp_path / "a.trx", {"OrderTests.Creates": "Passed", "OrderTests.Fails": "Failed", "OrderTests.Skip": "NotExecuted"})
    got = F.read_trx([p])
    assert got == {"ordertests.creates": {"outcome": "pass", "project": "App.Tests"},
                   "ordertests.fails": {"outcome": "fail", "project": "App.Tests"}}
    (tmp_path / "bad.trx").write_text("<nope")
    with pytest.raises(ValueError):
        F.read_trx([tmp_path / "bad.trx"])


def rec(run, commit, outcomes, branch="main", ts="2026-12-21T01:00:00Z"):
    return {"run_id": str(run), "commit": commit, "branch": branch, "timestamp": ts,
            "tests": {k: {"outcome": v, "project": "App.Tests"} for k, v in outcomes.items()}}


def test_find_flaky_same_commit_and_flips():
    recs = [rec(1, "c1", {"a.same": "pass", "a.stable": "pass", "a.flip": "pass"}),
            rec(2, "c1", {"a.same": "fail", "a.stable": "pass", "a.flip": "pass"}),
            rec(3, "c2", {"a.flip": "fail"}), rec(4, "c3", {"a.flip": "pass"}), rec(5, "c4", {"a.flip": "fail"})]
    got = {f.key: f.why for f in F.find_flaky(recs)}
    assert got == {"a.same": "same_commit", "a.flip": "flips"}
    # flips on another branch do not count
    other = [dict(r, branch="feature") for r in recs[2:]]
    assert {f.key for f in F.find_flaky(other)} == set()


def test_history_keeps_30_days_and_one_record_per_run(tmp_path):
    old = rec(1, "c0", {"a.b": "pass"}, ts="2026-10-01T00:00:00Z")
    recs = F.append_history([old], rec(2, "c1", {"a.b": "pass"}), now=NOW)
    recs = F.append_history(recs, rec(2, "c1", {"a.b": "fail"}), now=NOW)
    assert [r["run_id"] for r in recs] == ["2"] and recs[0]["tests"]["a.b"]["outcome"] == "fail"
    F.save_history(tmp_path / "h.json", recs)
    assert F.load_history(tmp_path / "h.json") == recs
    (tmp_path / "bad.json").write_text("{")
    assert F.load_history(tmp_path / "bad.json") == []


def run_check(tmp_path, monkeypatch, trx_files=(), history=None, quarantine=None):
    repo = tmp_path / "repo"
    (repo / ".harness").mkdir(parents=True, exist_ok=True)
    if quarantine is not None:
        qfile(repo / ".harness", quarantine)
    monkeypatch.setenv("HARNESS_REPO_ROOT", str(repo))
    monkeypatch.setenv("GITHUB_SHA", "c1")
    monkeypatch.setenv("GITHUB_RUN_ID", str(len(F.load_history(history)) + 1) if history else "1")
    monkeypatch.setenv("GITHUB_REF_NAME", "main")
    monkeypatch.setattr(F, "_today", lambda: TODAY)   # FIX10-1: the quarantine dates are judged on TODAY, not the real clock
    res = tmp_path / "results"
    args = ["flaky", "--results", str(res), "--findings", str(tmp_path / "findings")]
    for t in trx_files:
        args += ["--trx-glob", str(t)]
    if history:
        args += ["--history", str(history)]
    assert cli.main(args) == 0
    return result.read(result.path_for(res, F.CHECK_ID)), result.read_findings(tmp_path / "findings", F.CHECK_ID)


def test_hx_flaky(tmp_path, monkeypatch):
    hist = tmp_path / "hist.json"
    r, _ = run_check(tmp_path, monkeypatch)
    assert (r.status, r.reason) == ("NOT_RUN", "not_configured")
    t1 = trx(tmp_path / "r1" / "a.trx", {"OrderTests.Creates": "Passed", "OrderTests.Other": "Passed"})
    r, _ = run_check(tmp_path, monkeypatch, [t1], hist)
    assert (r.status, r.passed, r.total) == ("PASS", 2, 2)
    t2 = trx(tmp_path / "r2" / "a.trx", {"OrderTests.Creates": "Failed", "OrderTests.Other": "Passed"})
    r, found = run_check(tmp_path, monkeypatch, [t2], hist)
    assert (r.status, r.reason) == ("FAIL", "flaky_tests") and [x["test"] for x in found] == ["ordertests.creates"]
    r, _ = run_check(tmp_path, monkeypatch, [], hist, quarantine=[entry()])
    assert r.status == "PASS"
    r, found = run_check(tmp_path, monkeypatch, [], hist, quarantine=[entry(added="2026-11-01", expires="2026-11-20")])
    assert (r.status, r.reason) == ("FAIL", "flaky_tests")
    assert any("expired" in x["message"] for x in found)
    r, _ = run_check(tmp_path, monkeypatch, [], hist, quarantine=[entry(), entry(test="X.Y", project="App.SecurityTests")])
    assert (r.status, r.reason) == ("FAIL", "quarantine_refused")
    r, _ = run_check(tmp_path, monkeypatch, [], hist, quarantine=[{"test": "A.B"}])
    assert (r.status, r.reason) == ("ERROR", "quarantine_invalid")


def ctx(tmp_path, results):
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    return detect.DetectContext(repo="acme/app", repo_root=repo, harness_home=HARNESS, settings=config.load(today=TODAY),
                                now=NOW, results_dir=results)


def test_detector_one_issue_only_signal_per_unquarantined_flaky_test(tmp_path, monkeypatch):
    monkeypatch.delenv("HARNESS_FLAKY_HISTORY", raising=False)
    res = tmp_path / "res" / "state"
    res.mkdir(parents=True)
    recs = [rec(1, "c1", {"ordertests.creates": "pass", "sectests.login": "pass"}),
            rec(2, "c1", {"ordertests.creates": "fail", "sectests.login": "fail"})]
    recs[1]["tests"]["sectests.login"]["project"] = "App.SecurityTests"
    recs[0]["tests"]["sectests.login"]["project"] = "App.SecurityTests"
    F.save_history(res / F.HISTORY_FILE, recs)
    c = ctx(tmp_path, tmp_path / "res")
    sigs = {s.data["test"]: s for s in detect.run(c, ["flaky"]).signals}
    assert set(sigs) == {"ordertests.creates", "sectests.login"}
    s = sigs["ordertests.creates"]
    assert (s.kind, s.category, s.issue_only) == ("flaky", "repo-config", True)
    assert s.allowed_paths == [".harness/flaky-tests.yml"] and s.data["proposal"]["expires"] == "2027-01-21"
    sec = sigs["sectests.login"]
    assert sec.data["quarantine_allowed"] is False and sec.data["proposal"] is None and sec.allowed_paths == []
    (tmp_path / "repo" / ".harness").mkdir()
    qfile(tmp_path / "repo" / ".harness", [entry()])
    assert [s.data["test"] for s in F.detect(c)] == ["sectests.login"]
    from harnesslib.selfimprove.detect import NoInput
    with pytest.raises(NoInput):         # no history: not run (SI-6)
        F.detect(ctx(tmp_path, None))
