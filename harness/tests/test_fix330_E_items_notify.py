"""I13 (3.3.0 review), notify side: the watch's open advisory items reach HarnessResults_CL as
advisory_item rows that the overdue rule (overdueBase) escalates; a bad items file fails closed."""
import json
from datetime import datetime, timedelta, timezone

import pytest

import harnesslib.__main__ as cli
from harnesslib import notify
from test_vuln_alert_rows import _overdue_base

KEY = "repo-watch:msrc:CVE-2026-109490:entra-id"
T0 = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)


def _doc(state="Open", **kw):
    it = {"dedup_key": KEY, "check_id": "repo-watch", "state": state, "due": "2026-12-15T12:00:00Z",
          "severity": "critical", "advisory_id": "CVE-2026-109490", "component_id": "entra-id", "feed": "msrc",
          "title": "t", "summary": "s", **kw}
    return {"schema": 1, "items": [it]}


def _notify(tmp_path, monkeypatch, body, schema="3"):
    arch = tmp_path / "archive"
    arch.mkdir(parents=True, exist_ok=True)
    if body is not None:
        (arch / "advisory-open-items.json").write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")
    for k in ("AZURE_MONITOR_DCR_ENDPOINT", "AZURE_MONITOR_DCR_ID", "AZURE_MONITOR_TOKEN", "TEAMS_WEBHOOK_URL"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("HARNESS_AZURE_SCHEMA", schema)
    code = cli.main(["notify", "--workflow", "repo-watch", "--event", "schedule", "--archive", str(arch),
                     "--state", str(tmp_path / "state.json")])
    rec = arch / "records.jsonl"
    rows = [json.loads(x) for x in rec.read_text().splitlines()] if rec.exists() else []
    return code, [r for r in rows if r.get("RecordType") == "advisory_item"]


def test_the_items_are_sent(tmp_path, monkeypatch):
    code, rows = _notify(tmp_path, monkeypatch, _doc())
    assert code == 0 and len(rows) == 1 and rows[0]["due"] == "2026-12-15T12:00:00Z" and rows[0]["state"] == "Open"


@pytest.mark.parametrize("body", [
    "{not json",
    {"schema": 2, "items": []},
    _doc(due="tomorrow"),
    _doc(state="Closed"),
    _doc(check_id="EST-07"),                                   # not the watch's
    _doc(dedup_key="EST-07:dependabot:1"),
    {"schema": 1, "items": _doc()["items"] * 2001},            # over ITEMS_MAX
])
def test_bad_items_file_fails_closed_with_a_named_error(tmp_path, monkeypatch, capsys, body):
    code, rows = _notify(tmp_path, monkeypatch, body)
    assert code == 2 and rows == []
    assert "advisory_items_unreadable" in capsys.readouterr().out


def test_oversized_items_file_fails_closed(tmp_path, monkeypatch, capsys):
    code, rows = _notify(tmp_path, monkeypatch, '{"schema": 1, "items": []}' + " " * (4 * 1024 * 1024))
    assert code == 2 and rows == [] and "over the" in capsys.readouterr().out


def test_items_come_only_from_the_archive():
    """No option names another items file: the notify step reads the watch's own archive only."""
    with pytest.raises(SystemExit):
        cli.main(["notify", "--workflow", "x", "--archive", "a", "--open-items", "elsewhere.json"])
    import inspect
    assert 'Path(a.archive) / "advisory-open-items.json"' in inspect.getsource(cli.cmd_notify)


def _table_rows(doc, at):
    from advisory_watch.tracking import open_item_rows
    out = []
    for r in open_item_rows(doc):
        az = notify.azure_row({"TimeGenerated": at, "repo": "o/r", **r})
        az["due"] = datetime.strptime(az["due"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        az["ingested"] = at + timedelta(minutes=2)
        out.append(az)
    return out


def test_overdue_rule_escalates_an_undecided_item_once():
    """Hourly watch runs send the item with the same due; the hourly overdue rule fires once, in
    the hour after due passes."""
    from test_vuln_alert_rows import stateful_fired
    table, runs = [], []
    for h in range(48):
        at = T0 + timedelta(hours=h)
        table += _table_rows(_doc(), at)
        now = at + timedelta(minutes=10)
        runs.append((now, ("o/r", KEY) in _overdue_base(table, now)))
    fired = stateful_fired(runs)          # 4.0.0-beta.5: stateful by item, returned for the 4-hour hold
    assert len(fired) == 1 and T0 + timedelta(hours=24) < fired[0] <= T0 + timedelta(hours=25, minutes=10)


def test_decided_item_never_escalates():
    table = []
    for h in range(10):
        table += _table_rows(_doc(), T0 + timedelta(hours=h))
    table += _table_rows(_doc(state="Resolved"), T0 + timedelta(hours=10))
    for h in range(11, 48):
        assert ("o/r", KEY) not in _overdue_base(table, T0 + timedelta(hours=h))
