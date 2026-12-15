import json
from pathlib import Path

import pytest

from harnesslib import notify as N
from harnesslib import policy as P
from harnesslib.result import Result

TEAMS = "https://prod-00.westeurope.logic.azure.com/workflows/x/triggers/manual/paths/invoke?sig=TEST"


@pytest.fixture
def routes(config_dir):
    return N.load_routes(config_dir / "alert-routes.yml")


def pay(**kw):
    base = dict(check_id="EST-02", source="EST-02", severity="high", status="FAIL", confidence="high", title="t",
                summary="s", component_id=None, advisory_id=None, url=None, run_url=None,
                dedup_key="nightly-estate:EST-02", page=False, timestamp="2026-12-14T00:00:00Z")
    kw = {**base, **kw}
    return N.AWP.make(**kw)


def test_payload_validation_rejects_bad_payloads():
    with pytest.raises(N.AWP.PayloadError):
        pay(page=True, confidence="low")
    with pytest.raises(N.AWP.PayloadError):
        pay(page=True, status="PASS")
    with pytest.raises(N.AWP.PayloadError):
        N.AWP.validate({**pay(), "extra": 1})


def test_payload_from_result_matches_schema(config_dir):
    reg = P.load_registry(config_dir / "checks.yml")
    for status in ("PASS", "FAIL", "INFRA"):
        p = N.payload_from_result(Result("EST-01", status, "r", detail="d"), status, reg.find("EST-01"), "nightly-estate", None)
        N.AWP.validate(p)
        assert p["page"] == (status == "FAIL")


def test_routes(routes, monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "0")  # a product repo
    assert N.route_for(pay(), routes, "nightly-estate", "schedule") == "teams"
    assert N.route_for(pay(severity="low"), routes, "nightly-estate", "schedule") == "summary"
    assert N.route_for(pay(status="PASS", severity="info"), routes, "nightly-estate", "schedule") == "summary"
    assert N.route_for(pay(), routes, "pr-gate", "pull_request") == "summary"      # not wake-up, not even Teams
    assert N.route_for(pay(), routes, "pr-gate", "push") == "teams"
    kev = pay(check_id="advisory-watch", source="cisa_kev", page=True, severity="critical", dedup_key="advisory-watch:cisa_kev:CVE-1:fw")
    assert N.route_for(kev, routes, "advisory-watch", "schedule") == "page"
    msrc = pay(check_id="advisory-watch", source="msrc", page=True, severity="critical", dedup_key="advisory-watch:msrc:CVE-2:fw")
    assert N.route_for(msrc, routes, "advisory-watch", "schedule") == "teams"         # non-KEV never wakes anyone
    status = pay(check_id="advisory-watch", source="msrc", status="INFRA", dedup_key="advisory-watch:msrc:status:1")
    assert N.route_for(status, routes, "advisory-watch", "schedule") == "summary"


def test_harness_repo_never_pages(routes, monkeypatch):
    # 3.2.0: the harness repo's own watch reads the same feeds as the product repos; a KEV match
    # there goes to Teams, never a second page.
    kev = pay(check_id="advisory-watch", source="cisa_kev", page=True, severity="critical", dedup_key="advisory-watch:cisa_kev:CVE-1:fw")
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    assert N.route_for(kev, routes, "advisory-watch", "schedule") == "teams"
    monkeypatch.setenv("HARNESS_CENTRAL", "0")
    assert N.route_for(kev, routes, "advisory-watch", "schedule") == "page"


def _run(routes, tmp_path, payloads, env=None, poster=None, azure_poster=None, state=None, event="schedule"):
    st = state or N.NotifyState(tmp_path / "state.json")
    return N.notify(payloads, routes, "nightly-estate", event, tmp_path / "archive", st, env=env or {},
                    teams_poster=poster or (lambda u, b: 200), azure_poster=azure_poster or (lambda u, b, h=None: 204)), st


def test_no_teams_secret_means_summary_only(routes, tmp_path):
    run, _ = _run(routes, tmp_path, [pay()])
    d = [json.loads(x) for x in (tmp_path / "archive/deliveries.jsonl").read_text().splitlines()]
    assert run.exit_code == 0 and {x["channel"]: x["outcome"] for x in d} == {"teams": "skipped", "azure_monitor": "skipped"}


def test_delivery_records_and_state(routes, tmp_path):
    env = {"TEAMS_WEBHOOK_URL": TEAMS}
    run, st = _run(routes, tmp_path, [pay()], env=env)
    assert run.sent == 1 and "nightly-estate:EST-02" in st.data["open"]
    rows = [json.loads(x) for x in (tmp_path / "archive/deliveries.jsonl").read_text().splitlines()]
    teams = next(r for r in rows if r["channel"] == "teams")
    assert teams["outcome"] == "sent" and teams["http_status"] == 200 and teams["retry_count"] == 0
    env_rows = [json.loads(x) for x in (tmp_path / "archive/payloads.jsonl").read_text().splitlines()]
    assert env_rows[0]["state"] == "Open"
    # same finding next night: not reposted
    calls = []
    run2, st = _run(routes, tmp_path, [pay()], env=env, poster=lambda u, b: calls.append(1) or 200, state=st)
    assert calls == []
    # check passes again: Resolved, posted once
    run3, st = _run(routes, tmp_path, [pay(status="PASS", severity="info")], env=env, poster=lambda u, b: calls.append(b) or 200, state=st)
    assert len(calls) == 1 and "[RESOLVED]" in calls[0]["attachments"][0]["content"]["body"][0]["text"]
    assert "nightly-estate:EST-02" not in st.data["open"]


def test_failed_teams_post_retried_then_infra(routes, tmp_path):
    env = {"TEAMS_WEBHOOK_URL": TEAMS}
    st = N.NotifyState(tmp_path / "state.json")
    for attempt in range(1, 4):
        run, st = _run(routes, tmp_path, [pay()] if attempt == 1 else [], env=env, poster=lambda u, b: 500, state=st)
        st = N.NotifyState(tmp_path / "state.json")  # reload, as the next workflow run would
        if attempt < 3:
            assert run.exit_code == 0 and run.pending == 1
        else:
            assert run.exit_code == 2 and run.failed_final == 1
    rows = [json.loads(x) for x in (tmp_path / "archive/deliveries.jsonl").read_text().splitlines() if '"teams"' in x]
    assert [r["retry_count"] for r in rows] == [0, 1, 2]


def test_teams_host_allowlist(routes, tmp_path):
    run, _ = _run(routes, tmp_path, [pay()], env={"TEAMS_WEBHOOK_URL": "https://evil.example.com/hook"})
    assert run.exit_code == 2 and "misconfigured" in run.teams


def test_azure_monitor_sink_rows(routes, tmp_path):
    sent = {}

    def az_post(url, body, headers=None):
        sent.update(url=url, body=body, headers=headers)
        return 204
    env = {"AZURE_MONITOR_DCR_ENDPOINT": "https://dcr-x.westeurope-1.ingest.monitor.azure.com",
           "AZURE_MONITOR_DCR_ID": "dcr-0000", "AZURE_MONITOR_TOKEN": "t0k", "GITHUB_RUN_ID": "9"}
    run, _ = _run(routes, tmp_path, [pay()], env=env, azure_poster=az_post)
    assert sent["url"].endswith("/dataCollectionRules/dcr-0000/streams/Custom-HarnessResults_CL?api-version=2023-01-01")
    kinds = [r["RecordType"] for r in sent["body"]]
    assert "alert" in kinds and "delivery" in kinds and sent["headers"]["Authorization"] == "Bearer t0k"
    assert all("TimeGenerated" in r and r["run_id"] == "9" for r in sent["body"])


AZURE_ENV = {"AZURE_MONITOR_DCR_ENDPOINT": "https://dcr-x.westeurope-1.ingest.monitor.azure.com",
             "AZURE_MONITOR_DCR_ID": "dcr-0000", "AZURE_MONITOR_TOKEN": "t0k", "GITHUB_RUN_ID": "9"}


def _bicep_columns() -> dict:
    import re
    text = (Path(__file__).resolve().parents[1] / "azure" / "results" / "main.bicep").read_text(encoding="utf-8")
    return dict(re.findall(r"\{ name: '([A-Za-z_]+)', type: '([a-z]+)' \}", text))


def _sent_rows(routes, tmp_path, payloads, rows):
    sent = {}

    def az_post(url, body, headers=None):
        sent["body"] = json.loads(json.dumps(body))  # what goes on the wire
        return 204
    N.notify(payloads, routes, "nightly-estate", "schedule", tmp_path / "a", N.NotifyState(None), env=AZURE_ENV,
             teams_poster=lambda u, b: 200, azure_poster=az_post, out=open("/dev/null", "w"), extra_rows=rows)
    return sent["body"]


def test_azure_rows_have_no_none_values(routes, tmp_path):
    # Python None must arrive as a missing key (null column), never as null-looking text.
    rows = [{"RecordType": "check", "check_id": "EST-02", "title": "x", "outcome": "PASS", "new_findings": None,
             "backlog_findings": None, "days_left": None},
            {"RecordType": "version_component", "component_id": "c", "title": "C", "pinned": "1", "latest": None,
             "days_behind": None, "pending_pr": None}]
    body = _sent_rows(routes, tmp_path, [pay(component_id=None, url=None)], rows)
    for r in body:
        for k, v in r.items():
            assert v is not None and v != "None", (k, r)
    check = next(r for r in body if r["RecordType"] == "check")
    assert "new_findings" not in check and "days_left" not in check
    delivery = next(r for r in body if r["RecordType"] == "delivery")
    assert "http_status" not in delivery  # a skipped Teams send has no HTTP status


def test_azure_rows_use_table_column_names(routes, tmp_path):
    cols = _bicep_columns()
    assert "title" not in cols and "latest" not in cols and "group" not in cols and "scope" not in cols
    assert set(N.AZURE_COLUMN_RENAMES.values()) <= set(cols)
    assert cols["alert_title"] == "string" and cols["latest_version"] == "string"
    rows = [{"RecordType": "version_component", "component_id": "c", "title": "C", "pinned": "1", "latest": "2",
             "days_behind": 3, "status": "BEHIND"}]
    body = _sent_rows(routes, tmp_path, [pay()], rows)
    alert = next(r for r in body if r["RecordType"] == "alert")
    assert alert["alert_title"] == "t" and "title" not in alert
    ver = next(r for r in body if r["RecordType"] == "version_component")
    assert ver["latest_version"] == "2" and ver["alert_title"] == "C"
    for r in body:
        unknown = set(r) - set(cols)
        assert not unknown, f"{r['RecordType']} row has columns the table does not declare: {unknown}"
    # The archive keeps the payload contract's own names.
    arch = [json.loads(x) for x in (tmp_path / "a" / "payloads.jsonl").read_text().splitlines()]
    assert arch[0]["title"] == "t"


def test_azure_never_on_pull_request(routes, tmp_path):
    env = {"AZURE_MONITOR_DCR_ENDPOINT": "https://x", "AZURE_MONITOR_DCR_ID": "d", "AZURE_MONITOR_TOKEN": "t"}
    ok, why = N.azure_configured(env, "pull_request")
    assert not ok and "pull request" in why
    assert N.azure_configured({}, "schedule") == (False, "not_configured: AZURE_MONITOR_DCR_ENDPOINT, AZURE_MONITOR_DCR_ID, AZURE_MONITOR_TOKEN")


def test_heartbeat(tmp_path):
    d = N.heartbeat("https://heartbeat.uptimerobot.com/m123-abc", tmp_path, getter=lambda u: 200)
    assert d.outcome == "sent"
    d = N.heartbeat("https://example.com/ping", tmp_path, getter=lambda u: 200)
    assert d.outcome == "failed"
    assert len((tmp_path / "deliveries.jsonl").read_text().splitlines()) == 2


def test_verdict_payloads_keep_infra_without_results_dir(config_dir, monkeypatch):
    # Regression: notify used to rebuild rows from the results directory and turned a missing
    # INFRA result into PASS. It must use the verdict row's own status.
    import harnesslib.__main__ as cli
    monkeypatch.setattr(cli, "SETTINGS", config_dir)
    monkeypatch.setattr(cli, "CENTRAL", config_dir)
    v = {"rows": [
        {"check_id": "AW-HEARTBEAT", "status": "INFRA", "outcome": "INFRA", "reason": "check_started", "detail": "", "passed": 0, "total": 0},
        {"check_id": "EST-04", "status": "NOT_RUN", "outcome": "NOT_CONFIGURED", "reason": "not_configured", "detail": "", "passed": 0, "total": 0},
        {"check_id": "EST-06", "status": "FAIL", "outcome": "BLOCK", "reason": "x", "detail": "", "passed": 0, "total": 1},
    ]}
    out = {p["check_id"]: p["status"] for p in cli._verdict_payloads(v, "nightly-estate")}
    assert out == {"AW-HEARTBEAT": "INFRA", "EST-06": "FAIL"}


def test_summary_line_counts_azure_rows(routes, tmp_path):
    """3.1.2 printed "sent 0" when every row reached Azure Monitor (204): sent counted Teams only."""
    run, _ = _run(routes, tmp_path, [pay()], env=AZURE_ENV, azure_poster=lambda u, b, h=None: 204)
    line = run.summary(1)
    assert run.azure_rows > 0 and f"azure_monitor sent {run.azure_rows} rows (HTTP 204)" in line
    assert "teams sent 0 (not_configured)" in line
    failed, _ = _run(routes, tmp_path / "f", [pay()], env=AZURE_ENV, azure_poster=lambda u, b, h=None: 500)
    assert "azure_monitor FAILED (HTTP 500)" in failed.summary(1) and failed.azure_rows == 0
    off, _ = _run(routes, tmp_path / "o", [pay()], env={})
    assert "azure_monitor not sent (" in off.summary(1)


def test_est06_payload_carries_the_real_advisory_severity(config_dir, monkeypatch, tmp_path):
    """G8: a critical NuGet advisory found by EST-06 is sent as critical, not the registry's high.
    A lower finding severity never lowers the route."""
    import harnesslib.__main__ as cli
    from harnesslib import result as R
    monkeypatch.setattr(cli, "SETTINGS", config_dir)
    monkeypatch.setattr(cli, "CENTRAL", config_dir)
    monkeypatch.setattr(cli, "FINDINGS", tmp_path / "findings")
    row = {"check_id": "EST-06", "status": "FAIL", "outcome": "BLOCK", "reason": "x", "detail": "", "passed": 0, "total": 1}
    R.write_findings(tmp_path / "findings", "EST-06", [{"message": "a", "severity": "High"}, {"message": "b", "severity": "Critical"}])
    assert cli._verdict_payloads({"rows": [row]}, "nightly-estate")[0]["severity"] == "critical"
    R.write_findings(tmp_path / "findings", "EST-06", [{"message": "a", "severity": "Moderate"}])
    assert cli._verdict_payloads({"rows": [row]}, "nightly-estate")[0]["severity"] == "high"
    R.write_findings(tmp_path / "findings", "EST-06", [])
    assert cli._verdict_payloads({"rows": [row]}, "nightly-estate")[0]["severity"] == "high"
    assert N.finding_severity([{"severity": "Moderate"}, {"severity": "low"}]) == "medium"


def test_schema_level_defaults_to_1():
    assert N.schema_level({}) == 1
    assert N.schema_level({"HARNESS_AZURE_SCHEMA": ""}) == 1
    assert N.schema_level({"HARNESS_AZURE_SCHEMA": "two"}) == 1
    assert N.schema_level({"HARNESS_AZURE_SCHEMA": "0"}) == 1
    assert N.schema_level({"HARNESS_AZURE_SCHEMA": " 2 "}) == 2
    assert N.schema_level({"HARNESS_AZURE_SCHEMA": "3"}) == 3


def test_schema_1_rows_are_unchanged_by_the_new_renames(routes, tmp_path):
    rows = [{"RecordType": "check", "check_id": "EST-02", "title": "x", "outcome": "PASS"}]
    body = _sent_rows(routes, tmp_path, [pay()], rows)
    assert not any("update_group" in r or "dependency_scope" in r for r in body)
