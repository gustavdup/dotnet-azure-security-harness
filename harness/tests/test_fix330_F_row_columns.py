"""3.3.0 review, bucket F (part 2), I13 follow-up: every row the harness sends is in the table.

The Logs Ingestion stream drops a column HarnessResults_CL does not declare, silently: advisory_item
rows sent "title" (renamed on the wire) and no kev, so a KEV item could never reach overdue-kev.
This test reads every row builder in the harness code (any dict literal with a RecordType key) and
checks each key, after the wire renames, against the columns in harness/azure/core/results.bicep."""
from __future__ import annotations

import ast
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from harnesslib import notify

ROOT = Path(__file__).resolve().parents[2]
BICEP = ROOT / "harness" / "azure" / "core" / "results.bicep"


def declared() -> set[str]:
    return set(re.findall(r"\{ name: '([A-Za-z_]+)', type: '", BICEP.read_text(encoding="utf-8"))) | {"TimeGenerated"}


def row_builders():
    files = sorted(ROOT.glob("harness/lib/harnesslib/*.py")) + sorted(ROOT.glob("harness/github/**/*.py"))
    for f in files:
        if "tests" in f.parts:
            continue
        for n in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            if isinstance(n, ast.Dict):
                keys = [k.value for k in n.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)]
                if "RecordType" in keys:
                    yield f.relative_to(ROOT), n.lineno, keys


def test_every_row_builder_sends_only_declared_columns():
    cols = declared()
    found = list(row_builders())
    assert len(found) >= 10   # the scan sees the builders (notify, collect, access, estate, the watch, ...)
    assert any(str(f).endswith("tracking.py") for f, _, _ in found)
    bad = [(str(f), line, k) for f, line, keys in found for k in keys
           if notify.AZURE_COLUMN_RENAMES.get(k, k) not in cols]
    assert not bad, f"keys that HarnessResults_CL does not declare (the stream drops them): {bad}"


def test_the_scan_catches_an_undeclared_key(tmp_path):
    """The check itself: a builder with an unknown key is reported."""
    tree = ast.parse('row = {"RecordType": "x", "titel": "typo", "kev": True}')
    d = next(n for n in ast.walk(tree) if isinstance(n, ast.Dict))
    keys = [k.value for k in d.keys]
    assert [k for k in keys if notify.AZURE_COLUMN_RENAMES.get(k, k) not in declared()] == ["titel"]


# --- advisory_item rows: what they send, and a KEV item reaching overdue-kev -------------------

KEY = "repo-watch:cisa_kev:CVE-2026-0001:fw"
T0 = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)


def _doc(kev, state="Open"):
    return {"schema": 1, "items": [{
        "dedup_key": KEY, "check_id": "repo-watch", "state": state, "due": "2026-12-15T12:00:00Z",
        "severity": "critical", "advisory_id": "CVE-2026-0001", "component_id": "fw", "feed": "cisa_kev",
        "title": "Firewall RCE", "summary": "s", "url": "https://example.org/a", "kev": kev}]}


def _wire(doc, at):
    from advisory_watch.tracking import open_item_rows
    out = []
    for r in open_item_rows(doc):
        az = notify.azure_row({"TimeGenerated": at, "repo": "o/r", "workflow": "repo-watch", "run_id": "1", **r})
        az = {k: v for k, v in az.items() if k in declared()}   # what the stream keeps
        az["due"] = datetime.strptime(az["due"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        az["ingested"] = at + timedelta(minutes=2)
        out.append(az)
    return out


def test_advisory_item_rows_carry_alert_title_and_kev():
    (r,) = _wire(_doc(True), T0)
    assert r["alert_title"] == "Firewall RCE" and r["kev"] is True and r["RecordType"] == "advisory_item"
    (r,) = _wire(_doc(None), T0)
    assert r["kev"] is False   # an item from before 3.3.0 (no kev) goes to the notify rule, never the page


def _rule_hits(kev_rule: bool, doc) -> list[datetime]:
    """overdueBase plus each rule's own filter: overdue-kev `kev == true`, overdue
    `isnull(kev) or kev == false`."""
    from test_vuln_alert_rows import _overdue_base, stateful_fired
    table, runs = [], []
    for h in range(48):
        at = T0 + timedelta(hours=h)
        table += _wire(doc, at)
        now = at + timedelta(minutes=10)
        hit = False
        if ("o/r", KEY) in _overdue_base(table, now):
            latest = max((r for r in table if r["dedup_key"] == KEY), key=lambda r: r["TimeGenerated"])
            hit = (latest.get("kev") is True) == kev_rule
        runs.append((now, hit))
    return stateful_fired(runs)            # 4.0.0-beta.5: stateful by item, returned for the 4-hour hold


def test_a_kev_item_reaches_overdue_kev_and_not_overdue():
    assert len(_rule_hits(True, _doc(True))) == 1
    assert _rule_hits(False, _doc(True)) == []
    assert len(_rule_hits(False, _doc(False))) == 1
    assert _rule_hits(True, _doc(False)) == []


def test_the_rule_filters_are_the_ones_this_test_models():
    # 3.4.0: the harness-row rules moved from core/results.bicep to github/alerts.bicep (step github-alerts).
    rules = ROOT / "harness" / "azure" / "github" / "alerts.bicep"
    if not rules.exists():
        import pytest
        pytest.skip("github/alerts.bicep arrives with the github-alerts step")
    text = rules.read_text(encoding="utf-8")
    assert "query: '${overdueBase} | where kev == true ${capKeysHourly}'" in text
    assert "query: '${overdueBase} | where isnull(kev) or kev == false ${capKeysHourly}'" in text
    assert re.search(r"summarize arg_max\(TimeGenerated, state, due, kev,", text)


def test_the_watch_records_kev_on_a_tracked_item():
    import inspect
    from advisory_watch import runner
    assert '"kev": bool(m.advisory.kev)' in inspect.getsource(runner)
