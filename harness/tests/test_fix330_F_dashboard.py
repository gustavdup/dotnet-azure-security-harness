"""v3.3.0 fix bucket F, dashboards (harness/azure/grafana/build_dashboard.py and its JSON).

M13: the open-work tiles built on a check's rows (EST-07 for Dependabot alerts, the pull request
collector) never read a quiet 0 while their source is in ERROR or stale: the query turns Value
into ERROR_VALUE, which the tile maps to an orange ERROR text, and links to the nightly runs.
M14: state tiles and tables ("Main blocked", "what blocks the latest gate run", open pages, ...)
take "latest" in a fixed lookback, never inside the time picker's range."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

GRAFANA = Path(__file__).resolve().parents[1] / "azure" / "grafana"
spec = importlib.util.spec_from_file_location("build_dashboard_f", GRAFANA / "build_dashboard.py")
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)

DASHES = {k: json.loads((GRAFANA / d["file"]).read_text(encoding="utf-8")) for k, d in B.DASHBOARDS.items()}


def panels(dash):
    def walk(ps):
        for p in ps:
            yield p
            yield from walk(p.get("panels", []))
    return list(walk(dash["panels"]))


def panel(key, title):
    return next(p for p in panels(DASHES[key]) if p["title"] == title)


def query(p):
    return p["targets"][0]["azureLogAnalytics"]["query"]


STATE_PANELS = {
    "action": ["Open page alerts", "Main blocked", "Overdue Dependabot alerts", "Critical and high alerts",
               "Security PRs waiting", "Suppressions expiring", "Main branch: what blocks the latest gate run",
               "Suppressions expiring in 14 days"],
    "health": ["Checks in ERROR", "Tokens expiring", "Components behind"],
}
SOURCE_TILES = {"Overdue Dependabot alerts": ["est07Error"], "Critical and high alerts": ["est07Error"],
                "Security PRs waiting": ["prsError", "est07Error"]}


@pytest.mark.parametrize("key, title", [(k, t) for k, ts in STATE_PANELS.items() for t in ts])
def test_state_panels_ignore_the_time_picker(key, title):
    p = panel(key, title)
    q = query(p)
    assert "$__timeFilter" not in q, title
    assert p["targets"][0]["azureLogAnalytics"]["dashboardTime"] is False, title
    assert f"ago({B.STATE_DAYS}d)" in q or "ago(3d)" in q or "ago(7d)" in q, title


def test_main_blocked_takes_the_latest_main_result_in_a_fixed_lookback():
    q = query(panel("action", "Main blocked"))
    assert f"| where TimeGenerated > ago({B.STATE_DAYS}d)\n| where RecordType == \"check\" and workflow == \"pr-gate\"" in q
    assert "arg_max(TimeGenerated, overall" in q and 'overall in ("FAIL", "ERROR", "CONFIG_ERROR")' in q
    assert B.STATE_DAYS >= 30


@pytest.mark.parametrize("title, sources", SOURCE_TILES.items())
def test_open_work_tiles_show_error_instead_of_a_quiet_zero(title, sources):
    p = panel("action", title)
    q = query(p)
    for name in sources:
        assert f"let {name} = " in q
    # The error branch overrides the count and the link.
    assert f"iff(isnotempty(link_error), {B.ERROR_VALUE}, Value)" in q
    assert "link_value = iff(isnotempty(link_error), link_error, link_value)" in q
    maps = p["fieldConfig"]["defaults"]["mappings"]
    m = maps[0]["options"][str(B.ERROR_VALUE)]
    assert m["text"].startswith("ERROR") and m["color"] == "orange"
    # Thresholds alone would paint -1 green (below the first step): the mapping colour wins.
    assert p["fieldConfig"]["defaults"]["thresholds"]["steps"][0]["color"] == "green"


def test_source_error_reads_the_newest_row_of_any_outcome_over_more_than_three_days():
    """The newest EST-07 row in ERROR flags the tile at once (not only after the 3-day window), and a
    repo whose nightly stopped (newest good row older than 3 days) too; a repo with no EST-07 at all in
    30 days is not one this tile can speak for."""
    e = B.EST07_ERROR
    assert "ago(30d)" in e and 'check_id == "EST-07"' in e
    assert 'arg_max(TimeGenerated, outcome), LastGood = maxif(TimeGenerated, outcome != "ERROR") by repo' in e
    assert 'where not(outcome != "ERROR") or isnull(LastGood) or LastGood < ago(3d)' in e
    p = B.PRS_ERROR
    assert 'source == "security_pr"' in p and 'not(outcome == "PASS")' in p      # the latest snapshot, not the latest PASS


def test_error_branch_queries_pass_the_offline_syntax_check():
    bad = {t: B.lint(q) for k, t, _, q in B.queries() if t in SOURCE_TILES and B.lint(q)}
    assert not bad, bad
