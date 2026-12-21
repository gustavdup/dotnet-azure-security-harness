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
    for w, h, scope in B.SCHEDULED:
        assert f'print workflow = "{w}", ExpectedHours = {h}, Scope = "{scope}"' in q
    assert "let repos" in q and "join kind=inner (expected" in q and "coalesce(LastCompleted, datetime(2000-01-01))" in q


def test_scheduled_lists_the_five_workflows_with_their_limits():
    """3.4.0 (S1, S2): workflows named by what they do; watches 10 hours, nightlies 26."""
    assert B.SCHEDULED == (("repo-watch", 10, "repo"), ("repo-nightly", 26, "repo"), ("estate-github", 26, "estate"),
                           ("estate-azure", 26, "estate"), ("estate-watch", 10, "estate"))
    src = (B.Path(B.__file__)).read_text(encoding="utf-8")
    for old in ("nightly-estate", '"advisory-watch"'):
        assert old not in src, old
    for d in DASHES.values():
        raw = __import__("json").dumps(d)
        assert "nightly-estate" not in raw and 'workflow == \\"advisory-watch\\"' not in raw


def test_estate_jobs_are_expected_only_in_the_repo_that_runs_them():
    """A product repo never runs estate-github, estate-azure or estate-watch: they are expected only
    in ESTATE_REPO (a marker G2's github/dashboards.bicep replaces) or a repo that sent their rows."""
    q = query(panel("health", "Late workflows"))
    assert ('| where Scope == "repo" or repo in~ (dynamic([\'harness-estate-repo\'])) '
            'or set_has_element(estateSent, tolower(repo))') in q
    assert 'where workflow in ("estate-github", "estate-azure", "estate-watch")' in q
    assert q.index("set_has_element(estateSent") < q.index("join kind=leftouter completed")
    health = (B.Path(B.__file__).with_name("health.json")).read_text(encoding="utf-8")
    assert health.count(B.ESTATE_REPO_MARKER) == 2       # Late workflows and the Heartbeat table
    for f in ("action-needed.json", "prs-actions.json", "azure-entra.json"):
        assert B.ESTATE_REPO_MARKER not in (B.Path(B.__file__).with_name(f)).read_text(encoding="utf-8")


def test_heartbeat_hours_come_from_the_scheduled_list():
    """3.3.1 gave every workflow but the watch 26 hours: estate-watch must get 10, pr-gate none."""
    q = query(panel("health", "Heartbeat: latest run and last success per workflow and repo"))
    assert ('| extend ExpectedHours = case(workflow == "repo-watch", iff(repo in~ (dynamic([\'harness-daily-watch-repos\'])), 30, 10), '
            'workflow == "repo-nightly", 26, workflow == "estate-github", 26, workflow == "estate-azure", 26, '
            'workflow == "estate-watch", 10, int(null))') in q
    # the 30 hour daily-watch limit is the repo watch's only
    assert q.count("harness-daily-watch-repos") == 2 and 'iff(workflow == "repo-watch", iff(repo in~' in q


def test_nightly_links_name_the_repo_nightly_workflow():
    for title in ("Collectors failing", "Overdue alerts"):
        key = "health" if title == "Collectors failing" else "action-needed"
        q = query(panel(key, title))
        assert "/actions/workflows/repo-nightly.yml" in q, title


def test_heartbeat_lists_a_scheduled_workflow_that_never_sent_a_row():
    p = panel("health", "Heartbeat: latest run and last success per workflow and repo")
    q = query(p)
    assert "$__timeFilter" not in q and p["targets"][0]["azureLogAnalytics"]["dashboardTime"] is False
    assert '| union (expectedRuns | where isnull(LastCompleted) | extend Freshness = "LATE")' in q


def test_open_alerts_keep_an_undecided_advisory_item_past_seven_days():
    """I13: an advisory item stays until its advisory_item row says Resolved, one row per dedup_key."""
    q = query(panel("action-needed", "Open alerts (pages first)"))
    assert B.OPEN_ITEMS in q and f"{B.STATE_TIME}\n| where RecordType == \"advisory_item\"" in q
    assert "| union (items | join kind=leftanti alerts on dedup_key" in q
    assert "| extend state = coalesce(ItemState, state)" in q
    assert q.index("coalesce(ItemState, state)") < q.index('"$state" == "All" or state == "$state"')
