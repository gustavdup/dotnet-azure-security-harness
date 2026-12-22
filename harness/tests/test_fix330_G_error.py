"""3.3.0 fix G: INFRA is called ERROR everywhere (stored, shown, routed), the payload contract is
2.0 and Azure rows need HARNESS_AZURE_SCHEMA 3. No compatibility: old names are refused by name."""
import json
import re
import subprocess
from pathlib import Path

import pytest
import yaml

from harnesslib import notify as N
from harnesslib import policy as P
from harnesslib import result as R

HARNESS = Path(__file__).resolve().parents[1]
REPO = HARNESS.parent
AW = HARNESS / "github" / "advisory-watch"
AZ = {"AZURE_MONITOR_DCR_ENDPOINT": "https://x.ingest.monitor.azure.com", "AZURE_MONITOR_DCR_ID": "dcr-0",
      "AZURE_MONITOR_TOKEN": "t", "GITHUB_RUN_ID": "9"}
LEAD_OWNED = {"harness/CHANGELOG.md"}  # release history keeps the old word


def pay(**kw):
    base = dict(check_id="EST-02", source="EST-02", severity="medium", status="ERROR", confidence="high", title="t",
                summary="s", component_id=None, advisory_id=None, url=None, run_url=None,
                dedup_key="repo-nightly:EST-02", page=False, timestamp="2026-12-14T00:00:00Z")
    return N.AWP.make(**{**base, **kw})


def test_no_infra_word_left_outside_lead_owned_history():
    files = subprocess.run(["git", "-C", str(REPO), "ls-files"], capture_output=True, text=True, check=True).stdout.split()
    hits = []
    for rel in files:
        if rel in LEAD_OWNED or rel.endswith("test_fix330_G_error.py"):
            continue
        try:
            text = (REPO / rel).read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
        if re.search(r"(?<![A-Za-z])INFRA(?![A-Za-z])", text.replace("APP_INFRA_DIR", "")):
            hits.append(rel)
    assert hits == []


def test_status_contract_says_error():
    assert "ERROR" in R.STATUSES and "INFRA" not in R.STATUSES
    assert R.Result("X").status == "ERROR"
    assert R.ERROR_TEXT == "ERROR: could not run, not a pass"
    with pytest.raises(R.ContractError):
        R.finish(Path("/nonexistent-never-written"), "X", "INFRA", "x")


def test_payload_contract_is_2_0_and_refuses_infra():
    schema = json.loads((AW / "alert-payload.schema.json").read_text())
    assert schema["properties"]["schema_version"]["const"] == "2.0" == N.AWP.SCHEMA_VERSION
    assert "INFRA" not in schema["properties"]["status"]["enum"] and "ERROR" in schema["properties"]["status"]["enum"]
    with pytest.raises(N.AWP.PayloadError):
        pay(status="INFRA")
    old = {**pay(), "schema_version": "1.0"}
    with pytest.raises(N.AWP.PayloadError):
        N.AWP.validate(old)


def test_error_card_title_carries_the_shown_text():
    r = R.Result(check_id="EST-02", status="ERROR", reason="token_cannot_read")
    p = N.payload_from_result(r, "ERROR", None, "repo-nightly", None)
    assert p["title"].startswith("EST-02 ERROR: could not run, not a pass")


def test_old_route_and_watch_keys_are_refused_by_name(tmp_path, config_dir):
    routes = config_dir / "alert-routes.yml"
    data = yaml.safe_load(routes.read_text())
    assert "error_route" in data["github"] and "error" in data["advisory_watch"]
    bad = {**data, "github": {**data["github"], "infra_route": "teams"}}
    p = tmp_path / "a.yml"
    p.write_text(yaml.safe_dump(bad))
    with pytest.raises(P.PolicyError, match="infra_route was renamed to github.error_route"):
        N.load_routes(p)
    import sys
    sys.path.insert(0, str(AW))
    from advisory_watch.manifest import ConfigError
    from advisory_watch.rules import parse_rules
    with pytest.raises(ConfigError, match="advisory_watch.infra was renamed"):
        parse_rules({**data["advisory_watch"], "infra": {"escalate_after_consecutive": 2}})


def test_error_routes_by_error_route(config_dir):
    r = N.load_routes(config_dir / "alert-routes.yml")
    assert N.route_for(pay(), r, "repo-nightly", "schedule") == r.error_route == "teams"


def test_azure_below_schema_3_is_a_named_failure_never_quiet(config_dir, tmp_path):
    routes = N.load_routes(config_dir / "alert-routes.yml")
    sent = []
    run = N.notify([pay()], routes, "repo-nightly", "schedule", tmp_path / "a", N.NotifyState(None),
                   env={**AZ, "HARNESS_AZURE_SCHEMA": "2"}, azure_poster=lambda *a: sent.append(a) or 204)
    assert sent == [] and run.failed_final == 1 and run.exit_code == 2
    d = [x for x in run.deliveries if x.channel == "azure_monitor"][-1]
    assert d.outcome == "failed" and "HARNESS_AZURE_SCHEMA is 2, this harness needs 3" in d.error
    run = N.notify([pay()], routes, "repo-nightly", "schedule", tmp_path / "b", N.NotifyState(None),
                   env={**AZ, "HARNESS_AZURE_SCHEMA": "3"}, azure_poster=lambda *a: sent.append(a) or 204)
    assert len(sent) == 1 and run.failed_final == 0
    assert all(r.get("status") != "INFRA" for r in sent[0][1])


def test_collector_below_schema_3_fails(monkeypatch):
    from harnesslib import collect as C
    code, msg = C.send([{"RecordType": "collector"}], {**AZ, "HARNESS_AZURE_SCHEMA": "2", "GITHUB_EVENT_NAME": "schedule"},
                       poster=lambda *a: 204)
    assert code == 2 and "needs 3" in msg
    assert C.send([], {"GITHUB_EVENT_NAME": "schedule"})[0] == 0   # Azure not set up: nothing to send


def test_pending_retry_from_an_older_harness_is_a_final_failure(config_dir, tmp_path):
    routes = N.load_routes(config_dir / "alert-routes.yml")
    st = N.NotifyState(None)
    old = {**pay(), "schema_version": "1.0", "status": "INFRA"}
    st.data["pending"]["repo-nightly:EST-02"] = {"payload": old, "attempts": 1}
    posted = []
    run = N.notify([], routes, "repo-nightly", "schedule", tmp_path / "a", st,
                   env={"TEAMS_WEBHOOK_URL": "https://prod-00.westeurope.logic.azure.com/workflows/x"},
                   teams_poster=lambda *a: posted.append(a) or 200)
    assert posted == [] and run.failed_final == 1 and st.data["pending"] == {}
    assert "not valid any more" in run.deliveries[0].error


def test_dashboards_have_no_display_map():
    import importlib.util
    spec = importlib.util.spec_from_file_location("bd", HARNESS / "azure" / "dashboards" / "build_dashboard.py")
    bd = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bd)
    assert not hasattr(bd, "DISPLAY")
    assert [k for k, o in bd.STATUS_MAPPINGS[0]["options"].items() if "text" in o] == ["BASELINE"]   # PR 2: "baseline recorded"
    dashes = list((HARNESS / "azure" / "dashboards").glob("*.json"))
    assert len(dashes) >= 3
    for f in dashes:
        assert "INFRA" not in f.read_text() and "stored as" not in f.read_text()


def test_azure_schema_level_is_4_in_template_and_setup():
    # 4.0.0 (Z1): the template is at schema 4 (the self-improvement columns) and setup sets
    # HARNESS_AZURE_SCHEMA only from 4; rows other than the self-improvement ones still need 3
    # (collect.SI_SCHEMA is 4).
    assert "output schemaVersion int = 4" in (HARNESS / "azure" / "core" / "results.bicep").read_text()
    import test_fix330_F_setup as S
    assert "\nSCHEMA_TARGET=4\n" in S.setup_text()
    assert N.MIN_SCHEMA == 3
