"""v3.3.0 fix bucket F, M15: a pr-gate run on main whose verdict job died before writing its run
archive, or wrote one that cannot be read, still reaches a channel and the dashboard: notify sends
one HX-RESULTS INFRA payload (Teams, by infra_route) and one check row with overall INFRA. Never a
pass, never for another workflow or event."""
import json
from pathlib import Path

import pytest

from harnesslib import __main__ as cli
from harnesslib import verdict_missing as VM

FIXTURE = Path(__file__).parent / "fixtures" / "verdict-dependabot-1.0.0.json"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("GITHUB_RUN_ID", "555")
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.setenv("HARNESS_AZURE_SCHEMA", "2")


def _notify(tmp_path, verdict_text=None, workflow="pr-gate", event="push"):
    arch = tmp_path / "archive"
    v = arch / "verdict.json"
    if verdict_text is not None:
        arch.mkdir(parents=True)
        v.write_text(verdict_text, encoding="utf-8")
    code = cli.main(["notify", "--workflow", workflow, "--event", event, "--verdict", str(v), "--archive", str(arch),
                     "--state", str(tmp_path / "state.json")])
    read = lambda n: [json.loads(x) for x in (arch / n).read_text().splitlines()] if (arch / n).exists() else []  # noqa: E731
    return code, read("payloads.jsonl"), [r for r in read("records.jsonl") if r.get("RecordType") == "check"]


def _good_verdict(**over):
    v = json.loads(FIXTURE.read_text())
    v.update({"workflow": "pr-gate", "run_id": "555-1", "overall": "PASS"}, **over)
    for r in v["rows"]:
        r.update(outcome="PASS", status="PASS")
    return json.dumps(v)


def _assert_synthetic(payloads, checks, reason):
    assert [(p["check_id"], p["status"], p["route"], p["state"]) for p in payloads] == [("HX-RESULTS", "INFRA", "teams", "Open")]
    assert len(checks) == 1
    c = checks[0]
    assert (c["check_id"], c["outcome"], c["overall"], c["reason"], c["workflow"], c["run_id"]) == (
        "HX-RESULTS", "INFRA", "INFRA", reason, "pr-gate", "555")


def test_no_archive_sends_verdict_missing(tmp_path):
    code, payloads, checks = _notify(tmp_path)
    _assert_synthetic(payloads, checks, "verdict_missing")


@pytest.mark.parametrize("text", [
    "{not json",
    "[]",
    json.dumps({"workflow": "nightly-estate", "overall": "PASS", "rows": []}),
    "TAMPERED-RUN",                                       # another run's verdict (seal of the run id)
    "TAMPERED-OVERALL",                                   # an overall the aggregator never writes
    "TAMPERED-ROWS",                                      # rows not in the verdict format
], ids=["not-json", "not-a-dict", "other-workflow", "other-run", "unknown-overall", "bad-rows"])
def test_unreadable_or_tampered_archive_sends_verdict_unreadable_never_pass(tmp_path, text):
    text = {"TAMPERED-RUN": _good_verdict(run_id="999-1"), "TAMPERED-OVERALL": _good_verdict(overall="PASSED"),
            "TAMPERED-ROWS": _good_verdict(rows=[{"check_id": "PR-01", "outcome": "PASS"}])}.get(text, text)
    code, payloads, checks = _notify(tmp_path, text)
    _assert_synthetic(payloads, checks, "verdict_unreadable")
    assert all(p["status"] != "PASS" for p in payloads)


def test_a_good_verdict_is_used_as_before(tmp_path):
    code, payloads, checks = _notify(tmp_path, _good_verdict())
    assert checks and all(c["check_id"] != "HX-RESULTS" or c["reason"] != "verdict_missing" for c in checks)
    assert {c["overall"] for c in checks} == {"PASS"}


@pytest.mark.parametrize("workflow, event", [("nightly-estate", "schedule"), ("pr-gate", "pull_request"),
                                             ("advisory-watch", "schedule")])
def test_only_pr_gate_on_push(tmp_path, workflow, event):
    """A synthetic nightly check row would keep the nightly missed-run rule quiet."""
    assert VM.synthetic_for(str(tmp_path / "none.json"), workflow, event) is None


def test_synthetic_verdict_is_in_the_aggregator_format():
    v = VM.synthetic(VM.MISSING, "x")
    assert v["overall"] == "INFRA" and v["exit_code"] != 0
    assert all(k in v["rows"][0] for k in VM.ROW_KEYS)
    assert VM.problem(None) == (VM.MISSING, VM.problem(None)[1])


# The seal (verdict job output verdict-sha256, passed by the notify step as HARNESS_VERDICT_SHA256).
def _sha(text):
    import hashlib
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_a_sealed_verdict_is_used(tmp_path, monkeypatch):
    good = _good_verdict()
    monkeypatch.setenv(VM.SEAL_ENV, _sha(good).upper())
    code, payloads, checks = _notify(tmp_path, good)
    assert {c["overall"] for c in checks} == {"PASS"}


def test_a_verdict_changed_after_its_seal_sends_verdict_unreadable_never_pass(tmp_path, monkeypatch):
    """A well-formed PASS verdict that is not the file the verdict job sealed (a replaced archive)."""
    monkeypatch.setenv(VM.SEAL_ENV, _sha(_good_verdict(overall="FAIL")))
    code, payloads, checks = _notify(tmp_path, _good_verdict())
    _assert_synthetic(payloads, checks, "verdict_unreadable")
    assert all(p["status"] != "PASS" for p in payloads)


def test_no_seal_from_the_verdict_job_sends_verdict_unreadable(tmp_path, monkeypatch):
    monkeypatch.setenv(VM.SEAL_ENV, "")
    code, payloads, checks = _notify(tmp_path, _good_verdict())
    _assert_synthetic(payloads, checks, "verdict_unreadable")


def test_the_workflow_wires_the_seal():
    import yaml
    wf = yaml.safe_load((Path(__file__).resolve().parents[2] / ".github/workflows/pr-gate.yml").read_text())
    jobs = wf["jobs"]
    assert jobs["verdict"]["outputs"]["verdict-sha256"] == "${{ steps.verdict-seal.outputs.sha }}"
    seal = next(s for s in jobs["verdict"]["steps"] if s.get("id") == "verdict-seal")
    assert seal["if"] == "always()" and "sha256sum" in seal["run"]
    names = [s.get("id") or s.get("name") for s in jobs["verdict"]["steps"]]
    assert names.index("verdict-seal") < names.index("Run archive")      # sealed before it is uploaded
    step = next(s for s in jobs["notify"]["steps"] if s.get("id") == "notify")
    assert step["env"][VM.SEAL_ENV] == "${{ needs.verdict.outputs.verdict-sha256 }}"
