"""I13 (3.3.0 review): a critical advisory on an internet-facing component (N-9) stays open, with
a fixed due time, until advisory-decisions.yml decides it; then it is Resolved once."""
import json
from datetime import date, timedelta

import pytest

from advisory_watch.manifest import ConfigError
from advisory_watch.tracking import load_decisions, open_item_rows

from .conftest import NOW
from .test_runner import go

GHSA = ("GHSA-xgmw-vgg5-rr4v", "dotnet-runtime")


def _items(tmp_path):
    return {i["advisory_id"]: i for i in json.loads((tmp_path / "items.json").read_text())["items"]}


def test_undecided_match_is_open_with_a_fixed_due(tmp_path, components, rules):
    go(tmp_path, components, rules, open_items_file=tmp_path / "items.json")
    first = _items(tmp_path)[GHSA[0]]
    assert first["state"] == "Open" and first["due"] == "2026-12-15T12:00:00Z"
    assert first["dedup_key"] == f"advisory-watch:github_advisories:{GHSA[0]}:{GHSA[1]}"
    # An hour later: same key, same due (a due that slides with each run never becomes overdue).
    go(tmp_path, components, rules, now=NOW + timedelta(hours=1), open_items_file=tmp_path / "items.json")
    assert _items(tmp_path)[GHSA[0]]["due"] == first["due"]
    # 25 hours later it is still sent, now past due, so the overdue rule escalates it.
    go(tmp_path, components, rules, now=NOW + timedelta(hours=25), open_items_file=tmp_path / "items.json")
    later = _items(tmp_path)[GHSA[0]]
    assert later["state"] == "Open" and later["due"] < (NOW + timedelta(hours=25)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_item_stays_open_after_the_feed_stops_listing_it(tmp_path, components, rules):
    go(tmp_path, components, rules, feeds={"github_advisories": {"enabled": True}}, open_items_file=tmp_path / "items.json")
    # Next run: only KEV is read, the GHSA advisory is out of sight. It is still open.
    go(tmp_path, components, rules, now=NOW + timedelta(hours=2), feeds={"cisa_kev": {"enabled": True}},
       open_items_file=tmp_path / "items.json")
    assert _items(tmp_path)[GHSA[0]]["state"] == "Open"


def test_decision_resolves_once_then_drops(tmp_path, components, rules):
    go(tmp_path, components, rules, open_items_file=tmp_path / "items.json")
    dec = {GHSA: {"decision": "not_affected", "owner": "sec", "approved_by": "lead", "date": "2026-12-14", "expires": "2027-06-14",
                  "note": ""}}
    go(tmp_path, components, rules, now=NOW + timedelta(hours=1), decisions=dec, open_items_file=tmp_path / "items.json")
    res = _items(tmp_path)[GHSA[0]]
    assert res["state"] == "Resolved" and res["due"] == "2026-12-15T12:00:00Z"   # due kept: overdueBase needs it
    assert "not_affected by sec" in res["summary"]
    go(tmp_path, components, rules, now=NOW + timedelta(hours=2), decisions=dec, open_items_file=tmp_path / "items.json")
    assert GHSA[0] not in _items(tmp_path)   # decided: quiet while the decision holds (kept in tracked.json, 3.3.1 W3)
    assert GHSA[0] in json.dumps(json.loads((tmp_path / "state.json").read_text())["feeds"]["github_advisories"]["seen"])


def test_escalating_match_is_never_absorbed_by_a_baseline(tmp_path, components, rules):
    code, summary, sink = go(tmp_path, components, rules, baseline=True, open_items_file=tmp_path / "items.json")
    assert any(p.get("advisory_id") == GHSA[0] for _, p in sink.got if p["status"] == "FAIL")
    assert not any(GHSA[0] in x for x in summary["baseline_absorbed"])
    assert _items(tmp_path)[GHSA[0]]["state"] == "Open"


def test_already_seen_match_is_tracked_from_now(tmp_path, components, rules):
    go(tmp_path, components, rules)
    (tmp_path / "tracked.json").unlink()   # a state from before tracking existed
    _, _, sink = go(tmp_path, components, rules, now=NOW + timedelta(hours=3), open_items_file=tmp_path / "items.json")
    it = _items(tmp_path)[GHSA[0]]
    assert it["state"] == "Open" and it["due"] == "2026-12-15T15:00:00Z"
    assert not [p for _, p in sink.got if p["status"] == "FAIL"]   # no second Teams card


def test_card_says_how_to_close(tmp_path, components, rules):
    _, _, sink = go(tmp_path, components, rules)
    p = next(p for _, p in sink.got if p.get("advisory_id") == GHSA[0])
    assert "advisory-decisions.yml" in p["summary"]


def test_rows_carry_due_and_state():
    rows = open_item_rows({"schema": 1, "items": [{"dedup_key": "advisory-watch:msrc:A:c", "check_id": "advisory-watch", "state": "Open", "due": "2026-12-15T12:00:00Z",
                                                   "severity": "critical", "advisory_id": "A", "component_id": "c"}]})
    assert rows[0]["RecordType"] == "advisory_item" and rows[0]["due"] and rows[0]["state"] == "Open"
    with pytest.raises(ValueError):
        open_item_rows({"schema": 1, "items": [{"dedup_key": "k", "state": "Open"}]})


@pytest.mark.parametrize("body", [
    "decisions: {a: 1}",
    "decisions:\n  - {advisory_id: A, component_id: c, decision: maybe, owner: x, approved_by: y, date: 2026-12-01, expires: 2027-03-01}",
    "decisions:\n  - {advisory_id: A, component_id: c, decision: affected, approved_by: y, date: 2026-12-01, expires: 2027-03-01}",
    "decisions:\n  - {advisory_id: A, component_id: c, decision: affected, owner: x, approved_by: y, date: 2027-01-01, expires: 2027-03-01}",
    "decisions:\n  - {advisory_id: A, component_id: c, decision: affected, owner: x, approved_by: y, date: 2026-02-30, expires: 2027-03-01}",
    "decisions:\n  - {advisory_id: A, decision: affected, owner: x, approved_by: y, date: 2026-12-01, expires: 2027-03-01}",
    "decisions:\n  - {advisory_id: A, component_id: c, decision: affected, owner: x, approved_by: y, date: 2026-12-01, expires: 2027-03-01, by: y}",
    "other: []",
])
def test_malformed_decisions_fail_closed(tmp_path, body):
    f = tmp_path / "advisory-decisions.yml"
    f.write_text(body)
    with pytest.raises(ConfigError):
        load_decisions(f, date(2026, 12, 14))


def test_missing_decisions_file_is_an_error_and_shipped_files_load(tmp_path):
    with pytest.raises(ConfigError):
        load_decisions(tmp_path / "nope.yml", date(2026, 12, 14))
    from .conftest import ROOT
    for f in (ROOT.parents[1] / "config" / "advisory-decisions.yml", ROOT.parents[1] / "templates/settings/advisory-decisions.yml"):
        assert load_decisions(f, date(2026, 12, 14)) == {}
