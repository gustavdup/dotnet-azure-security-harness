"""EST-07 vuln_alert rows (Azure schema 2): shape, stable dedup_key, schema gating, and the
overdue rule's once-only behaviour over nightly snapshots."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import harnesslib.__main__ as cli
from harnesslib import estate, notify

FIX = Path(__file__).parent / "fixtures"
DETECTED = datetime(2026, 12, 15, 9, 48, tzinfo=timezone.utc)
SCHEMA2_COLUMNS = {"RecordType", "check_id", "repo", "dedup_key", "state", "severity", "kev", "due", "package", "ecosystem",
                   "ghsa", "cve", "dependency_scope", "fix_version", "age_days", "update_error", "pr_number", "url"}


def _load(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def _report(now, gq=None, kev=None):
    alerts = _load("est07-dependabot-alerts.json")
    rep: dict = {}
    estate.github_alerts(lambda p: (200, alerts) if "dependabot" in p else (200, []), "o/r", {}, now, {}, set(),
                         gh_graphql=lambda q, v: (200, gq or _load("est07-graphql-alerts.json")), kev_json=kev, report=rep)
    return rep


def _bicep_columns():
    text = (Path(__file__).parents[1] / "azure" / "core" / "results.bicep").read_text(encoding="utf-8")
    import re
    return set(re.findall(r"\{ name: '([A-Za-z_]+)', type: '", text))


def test_row_shape_matches_the_table():
    now = DETECTED + timedelta(hours=15)
    rows, note = cli._vuln_alert_rows(_report(now), now)
    assert note == "" and len(rows) == 11
    declared = _bicep_columns()
    for r in rows:
        az = notify.azure_row(r)
        assert az["RecordType"] == "vuln_alert" and az["repo"] == "o/r" and az["state"] == "Open"
        assert az["dedup_key"] == f"EST-07:dependabot:{int(az['dedup_key'].rsplit(':', 1)[1])}"
        assert set(az) <= SCHEMA2_COLUMNS and set(az) <= declared | {"TimeGenerated"}
        assert isinstance(az["kev"], bool) and isinstance(az["age_days"], int)
        assert "scope" not in az
    by = {r["dedup_key"]: r for r in rows}
    r11 = notify.azure_row(by["EST-07:dependabot:11"])
    assert r11["update_error"] == "security_update_not_possible" and r11["package"] and r11["ecosystem"] == "npm"
    assert r11["ghsa"].startswith("GHSA-") and r11["dependency_scope"] in ("runtime", "development")
    # high, detected 2026-12-15: due date 2027-01-14 (30 days), so overdue from 2027-01-15T00:00Z
    assert r11["severity"] == "high" and r11["due"] == "2027-01-15T00:00:00Z"


def test_linked_pull_request_is_carried():
    gq = _load("est07-graphql-alerts.json")
    gq["data"]["repository"]["vulnerabilityAlerts"]["nodes"][0]["dependabotUpdate"] = {"error": None, "pullRequest": {"number": 42}}
    now = DETECTED + timedelta(hours=15)
    rows, _ = cli._vuln_alert_rows(_report(now, gq), now)
    by = {r["dedup_key"]: r for r in rows}
    assert by["EST-07:dependabot:1"]["pr_number"] == 42 and by["EST-07:dependabot:1"]["update_error"] is None
    assert by["EST-07:dependabot:2"]["pr_number"] is None


def test_dedup_key_is_stable_across_runs():
    a = DETECTED + timedelta(hours=15)
    b = a + timedelta(days=3)
    k1 = sorted(r["dedup_key"] for r in cli._vuln_alert_rows(_report(a), a)[0])
    k2 = sorted(r["dedup_key"] for r in cli._vuln_alert_rows(_report(b), b)[0])
    assert k1 == k2 and len(set(k1)) == 11


def test_suppressed_alert_is_acknowledged_not_open():
    now = DETECTED + timedelta(hours=15)
    rep = _report(now)
    rep["dependabot_alerts"][0]["suppressed"] = True
    rows, _ = cli._vuln_alert_rows(rep, now)
    assert [r["state"] for r in rows].count("Acknowledged") == 1 and rows[-1]["state"] == "Acknowledged"


def test_cap_keeps_the_most_urgent_and_says_so():
    now = DETECTED + timedelta(days=40)
    base = _report(now)["dependabot_alerts"][0]
    many = [dict(base, number=i, due="2027-06-01", kev=False) for i in range(1, cli.MAX_VULN_ROWS + 50)]
    many.append(dict(base, number=99999, due="2027-01-01", kev=False))   # overdue at now
    many.append(dict(base, number=99998, due="2027-03-01", kev=True))
    rows, note = cli._vuln_alert_rows({"repository": "o/r", "dependabot_alerts": many}, now)
    assert len(rows) == cli.MAX_VULN_ROWS and "most urgent" in note
    assert rows[0]["dedup_key"] == "EST-07:dependabot:99999" and rows[1]["dedup_key"] == "EST-07:dependabot:99998"


def _run_notify(tmp_path, monkeypatch, schema):
    arch = tmp_path / "archive"
    arch.mkdir(parents=True)
    now = DETECTED + timedelta(hours=15)
    (arch / "dependabot-alerts.json").write_text(json.dumps(_report(now)), encoding="utf-8")
    for k in ("AZURE_MONITOR_DCR_ENDPOINT", "AZURE_MONITOR_DCR_ID", "AZURE_MONITOR_TOKEN", "TEAMS_WEBHOOK_URL"):
        monkeypatch.delenv(k, raising=False)
    if schema is None:
        monkeypatch.delenv("HARNESS_AZURE_SCHEMA", raising=False)
    else:
        monkeypatch.setenv("HARNESS_AZURE_SCHEMA", schema)
    cli.main(["notify", "--workflow", "repo-nightly", "--event", "schedule", "--archive", str(arch),
              "--state", str(tmp_path / "state.json")])
    rec = arch / "records.jsonl"
    rows = [json.loads(x) for x in rec.read_text().splitlines()] if rec.exists() else []
    return [r for r in rows if r.get("RecordType") == "vuln_alert"]


def test_schema_2_sends_one_row_per_alert(tmp_path, monkeypatch):
    rows = _run_notify(tmp_path, monkeypatch, "2")
    assert len(rows) == 11 and len({r["dedup_key"] for r in rows}) == 11 and all(r["repo"] == "o/r" for r in rows)


# --------------------------------------------------------------------------- overdue rule


def _overdue_base(table: list[dict], now: datetime) -> list[tuple[str, str]]:
    """Python copy of overdueBase in harness/azure/core/results.bicep:
      where TimeGenerated > ago(2d) and isnotempty(dedup_key) and isnotnull(due)
      | extend ingested = ingestion_time(), overdue_when_sent = due < TimeGenerated
      | summarize arg_max(TimeGenerated, state, due, ...), first_seen = minif(ingested, overdue_when_sent)
          by repo, dedup_key
      | where state == "Open" and due < now() and first_seen > ago(240m) and first_seen <= ago(5m)
        (the hold, 4.0.0-beta.5: the rule is stateful by repo and dedup_key, so Azure fires a key once)
    Keep the two in step if the query changes."""
    groups: dict[tuple[str, str], list[dict]] = {}
    for r in table:
        if r["TimeGenerated"] > now - timedelta(days=2) and r.get("dedup_key") and r.get("due"):
            groups.setdefault((r["repo"], r["dedup_key"]), []).append(r)
    hits = []
    for key, rs in groups.items():
        latest = max(rs, key=lambda r: r["TimeGenerated"])
        sent_overdue = [r["ingested"] for r in rs if r["due"] < r["TimeGenerated"]]
        first_overdue = min(sent_overdue) if sent_overdue else None
        if latest["state"] == "Open" and latest["due"] < now and first_overdue and now - timedelta(minutes=240) < first_overdue <= now - timedelta(minutes=5):
            hits.append(key)
    return hits


def stateful_fired(runs: list[tuple[datetime, bool]], resolve_after: int = 2) -> list[datetime]:
    """Azure's stateful alert on one key (4.0.0-beta.5): Fired when a run returns the key and it is not
    fired; resolved after resolve_after runs in a row without it."""
    fired, on, absent = [], False, 0
    for now, present in runs:
        if present:
            if not on:
                fired.append(now)
            on, absent = True, 0
        elif on:
            absent += 1
            if absent >= resolve_after:
                on = False
    return fired


def test_overdue_rule_fires_once_per_alert_over_nightly_snapshots():
    """Nightly runs at 02:10Z send a snapshot row per alert; the rule runs hourly. An alert whose
    due date is 2027-01-14 (due column 2027-01-15T00:00Z) is flagged in the hour after the
    2027-01-15 nightly, and never again while it stays open."""
    table: list[dict] = []
    fired: list[datetime] = []
    absent_runs = 2          # stateful model: a key fires when returned after 2 runs without it (resolved)
    start = datetime(2026, 12, 16, 2, 10, tzinfo=timezone.utc)
    for night in range(45):
        run_at = start + timedelta(days=night)
        rows, _ = cli._vuln_alert_rows(_report(run_at), run_at)
        for r in rows:
            az = notify.azure_row({"TimeGenerated": run_at, **r})
            az["due"] = datetime.strptime(az["due"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) if az.get("due") else None
            az["ingested"] = run_at + timedelta(minutes=3)
            table.append(az)
        for h in range(24):
            now = run_at + timedelta(minutes=5) + timedelta(hours=h)
            present = ("o/r", "EST-07:dependabot:11") in _overdue_base(table, now)
            if present and absent_runs is not None and absent_runs >= 2:      # Azure: Fired (resolved before)
                fired.append(now)
            absent_runs = 0 if present else (absent_runs or 0) + 1
            if absent_runs >= 2:
                absent_runs = 2
    # Exactly once: the key is returned for the hold (4 hourly runs) and is stateful, so it fires once.
    assert len(fired) == 1
    assert fired[0].date().isoformat() == "2027-01-15"
    # the same row was not overdue when the 2027-01-14 nightly sent it
    assert all(r["due"] >= r["TimeGenerated"] for r in table
               if r["dedup_key"] == "EST-07:dependabot:11" and r["TimeGenerated"].date().isoformat() <= "2027-01-14")


def test_full_batch_stays_under_the_ingestion_limit():
    """notify sends every Azure row in one Logs Ingestion call (1 MB limit). Worst case vuln_alert
    rows at the cap plus a generous allowance for the other nightly rows stay under 900 KB."""
    now = DETECTED + timedelta(days=40)
    worst = {"number": 123456, "ghsa": "GHSA-xxxx-xxxx-xxxx", "cves": ["CVE-2026-1234567"], "package": "@scope/" + "p" * 200,
             "ecosystem": "npm", "scope": "development", "severity": "critical", "kev": True, "due": "2027-01-01",
             "first_detected": "2026-01-01T00:00:00Z", "fixed_version": "1" * 40, "suppressed": False,
             "url": "https://github.com/" + "o" * 39 + "/" + "r" * 100 + "/security/dependabot/123456",
             "update_error": "security_update_not_possible_" + "x" * 31, "pr_number": 123456}
    rows, _ = cli._vuln_alert_rows({"repository": "o" * 39 + "/" + "r" * 100,
                                    "dependabot_alerts": [dict(worst, number=i) for i in range(cli.MAX_VULN_ROWS + 5)]}, now)
    envelope = {"workflow": "repo-nightly", "run_id": "12345678901", "repo": "o" * 39 + "/" + "r" * 100, "commit": "f" * 40}
    body = [notify.azure_row({"TimeGenerated": "2027-01-01T00:00:00Z", **envelope, **r}) for r in rows]
    size = len(json.dumps(body).encode()) + 150_000  # check, versions, delivery and alert rows of a large run
    assert size < 900_000, size
