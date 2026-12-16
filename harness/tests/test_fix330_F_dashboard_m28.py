"""3.3.0 review, bucket F (part 2), M28: tiles and columns that can show what their text says."""
from __future__ import annotations

import re

from test_fix330_F_dashboard import DASHES, B, panel, panels, query


def _stats():
    return [p for d in DASHES.values() for p in panels(d) if p["type"] == "stat"]


def test_every_word_a_query_writes_to_a_status_column_has_a_colour():
    """A word with no colour shows uncoloured next to a green PASS (the Gate column wrote BLOCKED,
    ERROR and PASS with warnings, the map knew BLOCK)."""
    status_cols = re.compile(B.STATUS_COLUMNS.strip("/"))
    missing = set()
    for d in DASHES.values():
        for p in panels(d):
            if p["type"] != "table" or "azureLogAnalytics" not in p["targets"][0]:
                continue
            q = query(p)
            # Column = case(...) / iff(...) with quoted results, and ["Column"] = case(...)
            for m in re.finditer(r'(?:\["([^"]+)"\]|\b(\w+))\s*=\s*(case|iff)\((.*?)\)\s*(?:,\s*\n|\n|$)', q, re.S):
                col = m.group(1) or m.group(2)
                if not status_cols.match(col):
                    continue
                for word in re.findall(r'(?<![=!]=\s)"([^"]*)"\s*(?:,|\))', m.group(4)):
                    if word and "/" not in word and word not in B.STATUS_COLOURS and word not in B.DISPLAY.values():
                        missing.add((p["title"], col, word))
    assert not missing, missing
    for w in ("BLOCKED", "ERROR", "PASS with warnings"):
        assert w in B.STATUS_COLOURS


def test_no_state_tile_reads_a_green_zero_when_it_has_no_data():
    state = [p for p in _stats() if "azureLogAnalytics" in p["targets"][0]
             and not p["targets"][0]["azureLogAnalytics"]["dashboardTime"]]
    assert len(state) >= 9
    for p in state:
        d = p["fieldConfig"]["defaults"]
        assert d["noValue"] == B.NO_DATA, p["title"]
        assert any(m["type"] == "special" and m["options"]["match"] == "null" and m["options"]["result"]["color"] == "text"
                   for m in d["mappings"]), p["title"]


def test_late_workflows_starts_from_the_expected_workflows_of_every_repo():
    q = query(panel("health", "Late workflows"))
    assert "$__timeFilter" not in q
    for w, h in B.SCHEDULED:
        assert f'print workflow = "{w}", ExpectedHours = {h}' in q
    assert "let repos" in q and "join kind=inner (expected" in q and "coalesce(LastCompleted, datetime(2000-01-01))" in q
    assert {w for w, _ in B.SCHEDULED} == {"advisory-watch", "nightly-estate"}


def test_heartbeat_lists_a_scheduled_workflow_that_never_sent_a_row():
    p = panel("health", "Heartbeat: latest run and last success per workflow and repo")
    q = query(p)
    assert "$__timeFilter" not in q and p["targets"][0]["azureLogAnalytics"]["dashboardTime"] is False
    assert '| union (expectedRuns | where isnull(LastCompleted) | extend Freshness = "LATE")' in q


def test_open_alerts_keep_an_undecided_advisory_item_past_seven_days():
    """I13: an advisory item stays until its advisory_item row says Resolved, one row per dedup_key."""
    q = query(panel("action", "Open alerts (pages first)"))
    assert B.OPEN_ITEMS in q and f"{B.STATE_TIME}\n| where RecordType == \"advisory_item\"" in q
    assert "| union (items | join kind=leftanti alerts on dedup_key" in q
    assert "| extend state = coalesce(ItemState, state)" in q
    assert q.index("coalesce(ItemState, state)") < q.index('"$state" == "All" or state == "$state"')
