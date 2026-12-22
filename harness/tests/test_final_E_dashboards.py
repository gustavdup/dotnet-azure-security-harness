"""3.3.0 final, bucket E: dashboards, collectors and rule texts.

E-03 (R3-8): the harness repo's gate.yml runs are gate runs (written as pr-gate) there only; its
daily watch is not LATE (Grafana list from dashboard.bicep, HTML dashboard by paths.is_central).
E-04 (R3-9): "Open page alerts" reads the newest row of a paged alert over every route.
E-05 (R3-10): the HTML dashboard shows the verdict, not the raw result file, in a workflow run;
heartbeat column text; days_left escaped.
E-07 (R3-14): BASELINE is a completed run (Grafana twice, HTML once).
E-01, E-06, E-08, E-09, E-12: the rule texts (the KQL itself is proven read-only against fixture
rows on a workspace: scratchpad tool rules_fx.py, see the pull request)."""
from __future__ import annotations

import importlib.util
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from harnesslib import collect as C

ROOT = Path(__file__).resolve().parents[2]
AZ = ROOT / "harness" / "azure"
sys.path.insert(0, str(ROOT / "harness" / "report"))
import build_dashboard as H  # noqa: E402

spec = importlib.util.spec_from_file_location("build_dashboard_grafana_e", AZ / "dashboards" / "build_dashboard.py")
G = importlib.util.module_from_spec(spec)
spec.loader.exec_module(G)

from test_fix330_F_setup import setup_text  # noqa: E402

NOW = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
# 3.4.0: the rules move between templates (core/results.bicep -> github/alerts.bicep, the paging path
# estate/alerts.bicep -> notify/notify.bicep). The rule texts are checked wherever they now live.
HARNESS_RULE_FILES = (AZ / "core" / "results.bicep", AZ / "github" / "alerts.bicep")
PAGING_FILES = (AZ / "estate" / "alerts.bicep", AZ / "notify" / "notify.bicep")


def _src(files) -> str:
    return "\n".join(f.read_text() for f in files if f.exists())


def _file_with(files, text: str) -> str:
    found = [f.read_text() for f in files if f.exists() and text in f.read_text()]
    assert len(found) == 1, (text, len(found))
    return found[0]


def _rule(src: str, suffix: str) -> str:
    m = re.search(rf"suffix: '{suffix}'(.*?)\n  }}", src, re.S)
    assert m, suffix
    return m.group(1)


# ------------------------------------------------------------------------------------------- E-03 collect

def _run(path, event="push"):
    return {"id": 5, "path": path, "event": event, "run_attempt": 1, "run_started_at": "2026-12-16T10:00:00Z",
            "updated_at": "2026-12-16T10:05:00Z", "head_sha": "a" * 40, "html_url": "https://github.com/o/h/actions/runs/5"}


@pytest.mark.parametrize("central, want", [("1", True), ("0", False)])
def test_gate_yml_is_a_gate_run_in_the_harness_repo_only(monkeypatch, central, want):
    monkeypatch.setenv("HARNESS_CENTRAL", central)
    run = _run(".github/workflows/gate.yml")
    assert C._is_gate(run) is want
    row = C.workflow_run_row("o/h", run, [])
    assert row["workflow"] == ("pr-gate" if want else "gate")
    assert row["workflow_file"] == ".github/workflows/gate.yml"
    assert C._is_gate(_run(".github/workflows/pr-gate.yml")) is True


# ------------------------------------------------------------------------------------------- HTML dashboard

def _rec(overall, hours, wf="repo-nightly", run_id="1", checks=()):
    return {"workflow": wf, "run_id": run_id, "timestamp": (NOW - timedelta(hours=hours)).isoformat().replace("+00:00", "Z"),
            "overall": overall, "checks": list(checks)}


def _hist(tmp_path, recs):
    f = tmp_path / "h.json"
    f.write_text(json.dumps(recs))
    return [str(f)]


def test_a_workflow_run_shows_the_verdict_not_the_raw_result_file():
    hist = [_rec("FAIL", 0.1, wf="pr-gate", run_id="42", checks=[{"check_id": "PR-02", "outcome": "BLOCK", "reason": "result_tampered"}])]
    raw = {"PR-02": SimpleNamespace(status="PASS", not_configured=False, reason="ok", new_findings=0, backlog_findings=0)}
    shown = H.tile_latest(hist, raw, run_id="42")
    assert ">BLOCK<" in shown and ">PASS<" not in shown and "this run" not in shown
    local = H.tile_latest(hist, raw, run_id=None)          # a local run: its result files win
    assert ">PASS<" in local and "this run" in local


def test_build_takes_the_run_id_from_the_environment(tmp_path, monkeypatch):
    res = tmp_path / "res"
    res.mkdir()
    (res / "PR-02.result").write_text("STATUS=PASS\nREASON=ok\n")
    hist = _hist(tmp_path, [_rec("FAIL", 0.1, wf="pr-gate", run_id="42", checks=[{"check_id": "PR-02", "outcome": "BLOCK"}])])
    monkeypatch.setenv("GITHUB_RUN_ID", "42")
    page = H.build(res, hist, now=NOW)
    latest = page.split("Latest status per check", 1)[1].split("</table>", 1)[0]
    assert ">BLOCK<" in latest and "this run" not in latest


def test_a_baseline_run_is_completed_not_late(monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "0")
    hist = [_rec("PASS", 30), _rec("BASELINE", 2, run_id="2")]
    row = H.tile_heartbeat(hist, NOW)
    assert ">PASS<" in row and ">FAIL<" not in row and "2.0 h ago" in row


def test_the_harness_repo_watch_limit_is_a_day(monkeypatch):
    hist = [_rec("PASS", 20, wf="repo-watch")]
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    assert "limit 30 h" in H.tile_heartbeat(hist, NOW) and ">PASS<" in H.tile_heartbeat(hist, NOW)
    monkeypatch.setenv("HARNESS_CENTRAL", "0")
    assert "limit 10 h" in H.tile_heartbeat(hist, NOW) and ">FAIL<" in H.tile_heartbeat(hist, NOW)


def test_the_heartbeat_column_does_not_claim_nothing_was_sent():
    out = H.tile_heartbeat([_rec("PASS", 1)], NOW)
    assert "not sent (no HEARTBEAT_URL)" not in out and "sent after this page is built" in out


def test_days_left_is_escaped():
    evil = "<script>x</script>"
    exp = H.tile_expiring([{"expiring_soon": [{"id": "S1", "check": "PR-01", "finding": "f", "expires": "2027-01-01",
                                                "days_left": evil, "owner": "o"}]}])
    warn = H.tile_warn([{"warn_gates": [{"check_id": "PR-01", "mode": "warn", "flip_date": "2027-01-01", "days_left": evil, "owner": "o"}]}])
    assert evil not in exp and evil not in warn and "&lt;script&gt;" in exp and "&lt;script&gt;" in warn


def test_docstring_names_the_history_command():
    assert "harnesslib history" in H.__doc__ and "aggregate --history" not in H.__doc__


# ------------------------------------------------------------------------------------------- Grafana

def _q(dash_key: str, title: str) -> str:
    return next(q for k, t, kind, q in G.queries() if k == dash_key and t == title)


def test_baseline_counts_as_completed_in_both_grafana_places():
    assert G.COMPLETED == '("PASS", "FAIL", "BASELINE")'
    late = _q("health", "Late workflows")
    beat = _q("health", "Heartbeat: latest run and last success per workflow and repo")
    for q in (late, beat):
        assert 'in ("PASS", "FAIL", "BASELINE")' in q and 'in ("PASS", "FAIL"))' not in q


def test_daily_watch_repos_get_30_hours_in_grafana():
    for title in ("Late workflows", "Heartbeat: latest run and last success per workflow and repo"):
        q = _q("health", title)
        assert "iff(repo in~ (dynamic(['harness-daily-watch-repos'])), 30, 10)" in q, title
    health = (AZ / "dashboards" / "health.json").read_text()
    assert health.count("dynamic(['harness-daily-watch-repos'])") == 3
    # 3.4.0 (G10): setup replaces the marker (lib/dashboard_definition.py), not the template
    dspec = importlib.util.spec_from_file_location("dashboard_definition_e", AZ / "lib" / "dashboard_definition.py")
    dd = importlib.util.module_from_spec(dspec)
    dspec.loader.exec_module(dd)
    out = dd.definition(json.loads(health), tenant="t", subscription="s", resource_group="rg", workspace="w",
                        names={k: k for k in dd.KEYS}, daily_watch=["o/daily"])
    assert out.count("dynamic(['o/daily'])") == 3 and "harness-daily-watch-repos" not in out


def test_open_page_alerts_reads_the_newest_row_over_every_route():
    q = _q("action-needed", "Open page alerts")
    assert 'route == "page"\n' not in q.split("summarize", 1)[0]
    assert 'summarize arg_max(TimeGenerated, state), paged = countif(route == "page") by dedup_key' in q
    assert 'where paged > 0 and state == "Open"' in q


def test_committed_dashboards_are_the_generator_output():
    built = G.build_all()
    assert set(built) == set(G.DASHBOARDS)
    for key, dash in built.items():
        f = AZ / "dashboards" / G.DASHBOARDS[key]["file"]
        assert json.loads(f.read_text()) == dash, f.name


# ------------------------------------------------------------------------------------------- rule texts

def test_missed_run_rules_are_per_repo_with_a_two_day_window():
    # 3.4.0 (G2): the harness rules live in github/alerts.bicep and read the workflow keys repo-watch, repo-nightly.
    src = (AZ / "github" / "alerts.bicep").read_text()
    for suffix, wf in (("repo-watch-missed", "repo-watch"), ("repo-nightly-missed", "repo-nightly")):
        r = _rule(src, suffix)
        assert "window: 'P2D'" in r and "dimension: 'repo'" in r and "stateful: true" in r
        q = re.search(r"query: '(.*)'\n", r).group(1)
        assert f'RecordType == "check" and workflow == "{wf}"' in q and "TimeGenerated > ago(2d)" in q
        assert "by repo = tolower(repo)" in q and "max(newest) by repo" in q and "dynamic(${expectedList})" in q
        assert q.endswith("| extend TimeGenerated = now()")
        assert not re.search(r"\blast\s*=", q)              # a reserved word in KQL
    assert "dailyList" in _rule(src, "repo-watch-missed") and "30, 10" in _rule(src, "repo-watch-missed")
    assert "max_hours = 26" in _rule(src, "repo-nightly-missed")
    assert "name: r.dimension" in src and "values: [ '*' ]" in src
    assert "param expectedRepos array = []" in src and "param dailyWatchRepos array = []" in src


def test_finding_opened_takes_a_scheduled_check_in_error():
    r = _rule(_src(HARNESS_RULE_FILES), "finding-opened")
    assert '(severity in ("critical", "high") and status == "FAIL") or status == "ERROR"' in r
    assert 'route == "teams" and workflow != "pr-gate"' in r
    # Bucket D's one-off watch notices are ERROR alerts with an empty state: only an Open alert fires.
    assert 'state == "Open"' in r


def test_main_verdict_missing_covers_one_missed_collector_night():
    r = _rule(_src(HARNESS_RULE_FILES), "main-verdict-missing")
    assert "started_at > ago(47h)" in r and "window: 'P2D'" in r


def test_stale_schema_comments_are_gone():
    src = _src(HARNESS_RULE_FILES)
    assert "the schema level stays 2" not in src and "every 4 hours (finding issues" not in src
    assert "(schema 2," not in setup_text()


def test_escalation_wait_runs_after_every_status_and_failed_runs_page_the_backup():
    src = _file_with(PAGING_FILES, "resource escalationFailedAlert ")
    assert "Record_pending: [ 'Succeeded', 'Failed', 'TimedOut', 'Skipped' ]" in src
    m = re.search(r"resource escalationFailedAlert 'Microsoft.Insights/metricAlerts@[^']+' = if \(enableEscalation\) \{(.*?)\n\}", src, re.S)
    assert m
    body = m.group(1)
    assert "metricName: 'RunsFailed'" in body and "scopes: [ escalation.id ]" in body
    assert "actionGroupId: agBackup.id" in body and "tags: tags" in body
    rules = json.loads((AZ / "setup-questions.json").read_text())["rules"]
    assert "escalation-run-failed" in rules["core"]


def test_silent_source_windows_are_parameters_within_azures_limit():
    src = _file_with((AZ / "estate" / "alerts.bicep",), "var silentRules = [")
    for p in ("auditLogsSilentHours", "activityLogSilentHours"):
        assert re.search(rf"@minValue\(24\)\n@maxValue\(48\)\nparam {p} int = 48", src), p
        assert f"ago(${{{p}}}h)" in src
    silent = src.split("var silentRules = [", 1)[1].split("\n]", 1)[0]
    assert silent.count("window: 'P2D'") == 2 and "P1D" not in silent
