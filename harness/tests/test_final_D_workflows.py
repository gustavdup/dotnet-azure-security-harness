"""3.3.0 final review, bucket D: the watch and nightly workflow decisions, run as the scripts they are
(T1: no substring checks on `if:`), the watch-to-notify redelivery chain (R3-1 = F4-1, I9), the
heartbeat (F4-7), the watch's Result step (F4-9) and packages: read (P4-E1)."""
import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from harnesslib import notify as N  # puts the vendored advisory_watch on the path

from advisory_watch.runner import RunOptions, run  # noqa: E402
from advisory_watch.sinks.file import FileSink  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github" / "workflows"
AW = ROOT / "harness" / "github" / "advisory-watch"
BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(BASH is None, reason="needs bash")


def _steps(workflow: str, job: str) -> list[dict]:
    return yaml.safe_load((WF / workflow).read_text(encoding="utf-8"))["jobs"][job]["steps"]


def _step(workflow: str, job: str, sid: str = None, name: str = None) -> dict:
    return next(s for s in _steps(workflow, job) if (sid and s.get("id") == sid) or (name and s.get("name") == name))


def run_step(tmp_path, step: dict, env: dict) -> tuple[int, dict]:
    """Run a step's script under bash -e (as Actions does) with the given env; returns the exit code
    and what it wrote to $GITHUB_OUTPUT."""
    out = tmp_path / "gh_output"
    out.write_text("", encoding="utf-8")
    full = {"PATH": "/usr/bin:/bin", "GITHUB_OUTPUT": str(out), **{k: str(v) for k, v in env.items() if v is not None}}
    p = subprocess.run([BASH, "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]], env=full, cwd=tmp_path,
                       capture_output=True, text=True)
    kv = dict(line.split("=", 1) for line in out.read_text(encoding="utf-8").splitlines() if "=" in line)
    return p.returncode, kv


def watch_gate(tmp_path, **env):
    return run_step(tmp_path, _step("repo-watch.yml", "watch", sid="gate"), env)[1]


# --------------------------------------------------------------------------- watch gate


@pytest.mark.parametrize("notify, az, save", [
    ("0", "off", "true"), ("0", "success", "true"),
    ("2", "off", "false"), ("2", "success", "false"),
    ("0", "failure", "false"), ("0", "skipped", "false"),
    ("3", "off", "false"), ("", "off", "false"),
])
def test_watch_state_is_saved_only_when_everything_was_delivered(tmp_path, notify, az, save):
    assert watch_gate(tmp_path, WATCH_EXIT="0", NOTIFY=notify, AZ_TOKEN=az)["save"] == save


@pytest.mark.parametrize("watch, notify, alive", [
    ("0", "0", "true"), ("2", "0", "true"), ("0", "2", "true"), ("2", "2", "true"),
    ("3", "0", "false"),      # configuration error: the watch matched nothing
    ("1", "0", "false"),      # a crash
    ("0", "3", "false"),      # notify could not load its settings
    ("", "0", "false"), ("0", "", "false"),
])
def test_watch_heartbeat_only_when_the_watch_and_notify_ran(tmp_path, watch, notify, alive):
    assert watch_gate(tmp_path, WATCH_EXIT=watch, NOTIFY=notify, AZ_TOKEN="off")["alive"] == alive


def test_watch_steps_use_the_gate():
    hb = _step("repo-watch.yml", "watch", name="Heartbeat (only when the watch and notify ran)")
    save = _step("repo-watch.yml", "watch", name="Save watch state")
    names = [s.get("id") or s.get("name") for s in _steps("repo-watch.yml", "watch")]
    assert names.index("notify") < names.index("gate") < names.index(hb["name"]) < names.index("Save watch state")
    assert "steps.gate.outputs.alive == 'true'" in hb["if"] and save["if"] == "always() && steps.gate.outputs.save == 'true'"
    assert _step("repo-watch.yml", "watch", sid="gate")["if"] == "always()"


# --------------------------------------------------------------------------- watch Result step


@pytest.mark.parametrize("watch, verdict, verdict_file, notify, az, red", [
    ("0", "0", False, "0", "off", False),
    ("0", "1", True, "0", "off", False),      # new matches, sent: green
    ("0", "5", False, "0", "off", False),     # a new feed's first run
    ("0", "1", False, "0", "off", True),      # exit 1 with no verdict.json: the aggregator crashed
    ("0", "2", True, "0", "off", True),
    ("0", "3", True, "0", "off", True),
    ("0", "4", True, "0", "off", True),       # nobody expects 4
    ("0", "", False, "0", "off", True),
    ("2", "0", True, "0", "off", True),
    ("0", "0", True, "2", "off", True),       # delivery failed, or a page reached no channel
    ("0", "0", True, "0", "failure", True),
    ("0", "0", True, "0", "success", False),
])
def test_watch_result_step(tmp_path, watch, verdict, verdict_file, notify, az, red):
    if verdict_file:
        (tmp_path / "harness-out" / "archive").mkdir(parents=True)
        (tmp_path / "harness-out" / "archive" / "verdict.json").write_text("{}", encoding="utf-8")
    code, _ = run_step(tmp_path, _step("repo-watch.yml", "watch", name="Result"),
                       {"WATCH_EXIT": watch, "VERDICT_EXIT": verdict, "NOTIFY": notify, "AZ_TOKEN": az})
    assert (code != 0) == red


# --------------------------------------------------------------------------- nightly heartbeat


@pytest.mark.parametrize("verdict, verdict_file, notify, alive", [
    ("0", True, "0", "true"), ("1", True, "0", "true"), ("2", True, "2", "true"), ("5", True, "0", "true"),
    ("1", False, "0", "false"),   # a crash, not a FAIL
    ("3", True, "0", "false"),    # configuration error
    ("0", True, "3", "false"),    # notify could not load its settings
    ("", False, "0", "false"),
])
def test_nightly_heartbeat_only_when_the_checks_and_notify_ran(tmp_path, verdict, verdict_file, notify, alive):
    if verdict_file:
        (tmp_path / "harness-out" / "archive").mkdir(parents=True)
        (tmp_path / "harness-out" / "archive" / "verdict.json").write_text("{}", encoding="utf-8")
    _, kv = run_step(tmp_path, _step("repo-nightly.yml", "estate", sid="gate"), {"VERDICT_EXIT": verdict, "NOTIFY": notify})
    assert kv["alive"] == alive
    hb = next(s for s in _steps("repo-nightly.yml", "estate") if str(s.get("name", "")).startswith("Heartbeat"))
    assert "steps.gate.outputs.alive == 'true'" in hb["if"]


# --------------------------------------------------------------------------- P4-E1


def _pulls_image(job: dict) -> bool:
    return any('docker pull -q "$HARNESS_IMAGE"' in str(s.get("run", "")) for s in job.get("steps") or [])


@pytest.mark.parametrize("workflow", ["repo-watch.yml", "repo-nightly.yml"])
def test_every_job_that_pulls_the_harness_image_can_read_packages(workflow):
    jobs = yaml.safe_load((WF / workflow).read_text(encoding="utf-8"))["jobs"]   # anchors resolved
    pulling = [name for name, job in jobs.items() if _pulls_image(job)]
    assert pulling, "no job pulls the image: the lint checks nothing"
    for name in pulling:
        assert (jobs[name].get("permissions") or {}).get("packages") == "read", f"{workflow} {name}"
    if workflow == "repo-nightly.yml":
        assert set(pulling) == {"estate", "rescan", "startup-smoke", "collect-prs", "collect-runs", "collect-send",
                                "finding-issues"}


# --------------------------------------------------------------------------- the I9 chain


def _aw_conftest():
    spec = importlib.util.spec_from_file_location("aw_conftest_final_d", AW / "tests" / "conftest.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


KEV_CVE = "CVE-2025-68686"


def _watch(tmp_path, n, http, comps, rules, now):
    out = tmp_path / f"alerts{n}.jsonl"
    run(comps, rules, tmp_path / "watch" / "state.json", [FileSink({"path": str(out), "routes": ["page", "teams", "status"]})],
        http, RunOptions(feeds={"cisa_kev": {"enabled": True}}, baseline_if_missing=True), now=now)
    return [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()] if out.exists() else []


def test_watch_kev_page_refused_by_azure_is_paged_by_the_next_run(tmp_path, monkeypatch):
    """I9 end to end, as the workflow runs it: watch -> notify (Azure 500) -> gate (state not saved)
    -> watch again -> notify (Azure 204). The second batch must hold the page row (R3-1 = F4-1)."""
    monkeypatch.setenv("HARNESS_CENTRAL", "0")
    aw = _aw_conftest()
    from advisory_watch.manifest import load_manifest, load_yaml
    from advisory_watch.rules import parse_rules
    comps = load_manifest(AW / "stack-manifest.yml")
    rules = parse_rules(load_yaml(aw.ALERT_ROUTES)["advisory_watch"])
    routes = N.load_routes(aw.ALERT_ROUTES)
    kev = json.loads((aw.FIX / "cisa_kev.json").read_text(encoding="utf-8"))
    without = {**kev, "vulnerabilities": [v for v in kev["vulnerabilities"] if v.get("cveID") != KEV_CVE]}
    _watch(tmp_path, 0, aw.FakeHttp({aw.KEV_URL: json.dumps(without)}), comps, rules, aw.NOW)   # seeds the state
    saved = tmp_path / "saved-state.json"
    shutil.copy(tmp_path / "watch" / "state.json", saved)
    env = {"TEAMS_WEBHOOK_URL": "https://prod-00.westeurope.logic.azure.com/workflows/x/triggers/manual/paths/invoke?sig=T",
           "AZURE_MONITOR_DCR_ENDPOINT": "https://dce.example", "AZURE_MONITOR_DCR_ID": "d", "AZURE_MONITOR_TOKEN": "t",
           "HARNESS_AZURE_SCHEMA": "3"}
    batches = []

    def azure(code):
        def post(url, body, headers=None):
            batches.append((code, body))
            return code
        return post

    for n, code in ((1, 500), (2, 204)):
        payloads = _watch(tmp_path, n, aw.FakeHttp(), comps, rules, aw.NOW)
        assert any(p.get("advisory_id") == KEV_CVE and p["page"] for p in payloads), f"run {n} did not emit the KEV page"
        r = N.notify(payloads, routes, "repo-watch", "schedule", tmp_path / f"arch{n}", N.NotifyState(tmp_path / "notify.json"),
                     env=env, teams_poster=lambda *a, **k: 200, azure_poster=azure(code))
        # The workflow's rule on both trees: save the watch state only when notify returned 0 and
        # the Azure token step worked (the gate step itself is tested above).
        if r.exit_code == 0:
            shutil.copy(tmp_path / "watch" / "state.json", saved)
        else:
            shutil.copy(saved, tmp_path / "watch" / "state.json")   # the cache keeps the older state
    assert batches[0][0] == 500
    pages = [row for row in batches[1][1] if row.get("RecordType") == "alert" and row.get("route") == "page"
             and row.get("advisory_id") == KEV_CVE]
    assert len(pages) == 1, "the KEV page never reached the W-6 rule"
