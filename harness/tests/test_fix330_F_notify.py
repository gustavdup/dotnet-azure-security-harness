"""v3.3.0 fix bucket F, M15: a pr-gate run on main whose verdict job died before writing its run
archive, or wrote one that cannot be read, still reaches a channel and the dashboard: notify sends
one HX-RESULTS ERROR payload (Teams, by error_route) and one check row with overall ERROR. Never a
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
    assert [(p["check_id"], p["status"], p["route"], p["state"]) for p in payloads] == [("HX-RESULTS", "ERROR", "teams", "Open")]
    assert len(checks) == 1
    c = checks[0]
    assert (c["check_id"], c["outcome"], c["overall"], c["reason"], c["workflow"], c["run_id"]) == (
        "HX-RESULTS", "ERROR", "ERROR", reason, "pr-gate", "555")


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
    assert v["overall"] == "ERROR" and v["exit_code"] != 0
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


# --- the pr-gate notify job: A's archive-digest refusal (3.3.0 M34) still reaches a channel ------

ROOT = Path(__file__).resolve().parents[2]


def _notify_job():
    import yaml
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "pr-gate.yml").read_text(encoding="utf-8"))
    return wf["jobs"]["notify"]["steps"]


def _digest_step(tmp_path, digest, plant):
    """Run the job's digest step as written, in a fake workspace; return (exit code, GITHUB_ENV)."""
    import os
    import subprocess
    step = next(s for s in _notify_job() if s.get("name") == "Run archive matches the verdict job's digest")
    ws = tmp_path / "ws"
    ws.mkdir(parents=True)
    # The workspace as the real job has it: the harness step ran setup-job.sh, whose mkdir line
    # creates harness-out/results and harness-out/archive empty (3.3.0 final fix R3-4).
    mkdir = next(ln for ln in (ROOT / "harness" / "bin" / "setup-job.sh").read_text().splitlines()
                 if ln.startswith("mkdir -p ") and "harness-out" in ln)
    subprocess.run(["bash", "-e", "-c", mkdir], check=True, env={**os.environ, "GITHUB_WORKSPACE": str(ws)})
    assert (ws / "harness-out" / "archive").is_dir() and (ws / "harness-out" / "results").is_dir()
    for rel, text in plant.items():
        p = ws / "harness-out" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    genv = tmp_path / "github_env"
    genv.write_text("")
    r = subprocess.run(["bash", "-e", "-c", step["run"]], capture_output=True, text=True,
                       env={**os.environ, "DIGEST": digest, "GITHUB_WORKSPACE": str(ws), "GITHUB_ENV": str(genv),
                            "HARNESS_HOME": str(ROOT / "harness")})
    assert not (ws / "harness-out" / "archive").exists()
    return r.returncode, genv.read_text()


def test_a_forged_archive_is_refused_and_notify_sends_verdict_unreadable(tmp_path, monkeypatch):
    """Plant: a PASS verdict that is not the verdict job's archive. The step refuses it (exit 3),
    flags the refusal, and notify then sends HX-RESULTS ERROR verdict_unreadable, never PASS."""
    code, genv = _digest_step(tmp_path, "0" * 64, {"archive/verdict.json": _good_verdict()})
    assert code == 3 and genv.strip() == "HARNESS_ARCHIVE_REFUSED=yes"
    monkeypatch.setenv("HARNESS_ARCHIVE_REFUSED", "yes")
    code, payloads, checks = _notify(tmp_path / "n")
    _assert_synthetic(payloads, checks, "verdict_unreadable")


def test_no_download_and_no_digest_sends_verdict_missing(tmp_path, monkeypatch):
    code, genv = _digest_step(tmp_path, "", {})
    assert code == 3 and genv == ""
    monkeypatch.delenv("HARNESS_ARCHIVE_REFUSED", raising=False)
    code, payloads, checks = _notify(tmp_path / "n")
    _assert_synthetic(payloads, checks, "verdict_missing")


def test_steps_notify_needs_run_after_a_refused_archive():
    steps = {s.get("name") or s.get("id"): s for s in _notify_job()}
    for name in ("Restore notify state", "Restore history", "Logs Ingestion token", "notify", "Save notify state",
                 "Save history"):
        assert str(steps[name].get("if", "")).startswith("always()"), name
    assert steps["Azure login (OIDC)"]["if"] == "always() && env.AZURE_ON == 'true'"
    assert steps["Run archive from verdict"]["continue-on-error"] is True
    assert "exit 3" in steps["Run archive matches the verdict job's digest"]["run"]   # the job stays red
