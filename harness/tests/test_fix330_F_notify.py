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



# A's digest step (harness/bin/archive-digest.sh, verdict job output archive-digest) removes an
# archive that does not match and sets HARNESS_ARCHIVE_REFUSED=yes: notify still reaches a channel.
def test_a_refused_archive_sends_verdict_unreadable_never_pass(tmp_path, monkeypatch):
    monkeypatch.setenv(VM.REFUSED_ENV, "yes")
    code, payloads, checks = _notify(tmp_path)                     # the step removed the archive
    _assert_synthetic(payloads, checks, "verdict_unreadable")
    code, payloads, checks = _notify(tmp_path / "kept", _good_verdict())   # even if a PASS file is still there
    _assert_synthetic(payloads, checks, "verdict_unreadable")
    assert all(p["status"] != "PASS" for p in payloads)


def test_the_refusal_flag_is_only_yes(tmp_path, monkeypatch):
    monkeypatch.setenv(VM.REFUSED_ENV, "")
    code, payloads, checks = _notify(tmp_path, _good_verdict())
    assert {c["overall"] for c in checks} == {"PASS"}
