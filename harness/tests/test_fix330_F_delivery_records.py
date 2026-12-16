"""3.3.0 review, bucket F (part 2), M28: "Delivery failures" counts all three channels.

Teams records went with their own run's Azure batch; the batch's own record (a failed batch can not
carry itself) and the heartbeat's (sent after notify) never reached HarnessResults_CL. Both are now
kept in the notify state and go with the next run's batch."""
import json

import pytest

import harnesslib.__main__ as cli
from harnesslib import notify as N
from test_notify import TEAMS, pay

AZ = {"AZURE_MONITOR_DCR_ENDPOINT": "https://dce.westeurope-1.ingest.monitor.azure.com",
      "AZURE_MONITOR_DCR_ID": "dcr-0000", "AZURE_MONITOR_TOKEN": "t0k", "GITHUB_REPOSITORY": "o/r",
      "HARNESS_AZURE_SCHEMA": "3"}


@pytest.fixture
def routes(config_dir):
    return N.load_routes(config_dir / "alert-routes.yml")


class Azure:
    def __init__(self, status=204):
        self.status, self.batches = status, []

    def __call__(self, url, body, headers=None):
        self.batches.append(body)
        return self.status


def _run(routes, tmp_path, run_id, azure, env=None, teams_status=200):
    st = N.NotifyState(tmp_path / "state.json")
    N.notify([pay()], routes, "nightly-estate", "schedule", tmp_path / f"archive-{run_id}", st,
             env={**AZ, "TEAMS_WEBHOOK_URL": TEAMS, "GITHUB_RUN_ID": run_id, **(env or {})},
             teams_poster=lambda u, b: teams_status, azure_poster=azure)
    st.save()


def _deliveries(batch):
    return {(r["channel"], r["outcome"], r["run_id"]) for r in batch if r.get("RecordType") == "delivery"}


def test_each_channel_has_a_producer_that_reaches_azure(routes, tmp_path):
    """Teams, azure_monitor and heartbeat delivery rows all reach a batch that is sent."""
    _run(routes, tmp_path, "1", Azure(500), teams_status=500)          # Teams fails, the batch fails
    N.heartbeat("https://heartbeat.uptimerobot.com/x", tmp_path / "archive-1", getter=lambda u: 503,
                state=N.NotifyState(tmp_path / "state.json"), workflow="nightly-estate", env={**AZ, "GITHUB_RUN_ID": "1"})
    az = Azure(204)
    _run(routes, tmp_path, "2", az)
    got = _deliveries(az.batches[-1])
    assert ("azure_monitor", "failed", "1") in got
    assert ("heartbeat", "failed", "1") in got
    assert ("teams", "sent", "2") in got
    assert N.NotifyState(tmp_path / "state.json").data["carried"] == []   # sent once


def test_carried_records_stay_until_a_batch_is_sent(routes, tmp_path):
    _run(routes, tmp_path, "1", Azure(500))
    _run(routes, tmp_path, "2", Azure(500))
    carried = N.NotifyState(tmp_path / "state.json").data["carried"]
    assert [(r["channel"], r["run_id"]) for r in carried] == [("azure_monitor", "1"), ("azure_monitor", "2")]
    az = Azure(204)
    _run(routes, tmp_path, "3", az)
    assert {("azure_monitor", "failed", "1"), ("azure_monitor", "failed", "2")} <= _deliveries(az.batches[-1])


def test_carried_records_are_bounded(tmp_path):
    st = N.NotifyState(tmp_path / "state.json")
    for i in range(N.CARRIED_MAX + 50):
        st.carry({"RecordType": "delivery", "channel": "heartbeat", "run_id": str(i)})
    st.save()
    carried = N.NotifyState(tmp_path / "state.json").data["carried"]
    assert len(carried) == N.CARRIED_MAX and carried[-1]["run_id"] == str(N.CARRIED_MAX + 49)


def test_a_bad_carried_list_is_dropped_not_fatal(tmp_path):
    (tmp_path / "state.json").write_text(json.dumps({"open": {}, "pending": {}, "carried": "x"}))
    assert N.NotifyState(tmp_path / "state.json").data["carried"] == []


def test_heartbeat_command_carries_its_record(tmp_path, monkeypatch):
    monkeypatch.setenv("HEARTBEAT_URL", "https://example.com/not-uptimerobot")
    code = cli.main(["heartbeat", "--archive", str(tmp_path / "a"), "--state", str(tmp_path / "state.json"),
                     "--workflow", "advisory-watch"])
    assert code == 2
    (r,) = N.NotifyState(tmp_path / "state.json").data["carried"]
    assert r["channel"] == "heartbeat" and r["outcome"] == "failed" and r["workflow"] == "advisory-watch"


def test_workflows_pass_the_notify_state_to_the_heartbeat():
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    for wf in ("advisory-watch", "nightly-estate"):
        text = (root / ".github" / "workflows" / f"{wf}.yml").read_text(encoding="utf-8")
        line = next(x for x in text.splitlines() if "harnesslib heartbeat" in x)
        assert f"--state harness-state/notify/state.json --workflow {wf}" in line
        assert text.index("harnesslib heartbeat") < text.index("name: Save notify state")
