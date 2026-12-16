"""3.3.1 group W: the escalation clock survives a watch state that was not saved (W2), and an
advisory decision needs an approver and an expiry, after which the item is open again (W3)."""
import json
from datetime import date, timedelta

import pytest

from advisory_watch.manifest import ConfigError
from advisory_watch.tracking import load_decisions, load_tracked

from .conftest import NOW
from .test_runner import go

GHSA = ("GHSA-xgmw-vgg5-rr4v", "dotnet-runtime")
TODAY = date(2026, 12, 14)


def _items(tmp_path):
    return {i["advisory_id"]: i for i in json.loads((tmp_path / "items.json").read_text())["items"]}


# --------------------------------------------------------------------------- W2


def test_due_is_fixed_when_the_watch_state_is_restored_from_before(tmp_path, components, rules):
    """The workflow saves state.json only when notify exits 0. While delivery keeps failing every run
    restores the same older state.json: the due must not slide with each run."""
    go(tmp_path, components, rules, now=NOW - timedelta(hours=4), feeds={"cisa_kev": {"enabled": True}})
    saved = (tmp_path / "state.json").read_text()
    dues = []
    for h in (0, 4, 8, 28):
        (tmp_path / "state.json").write_text(saved)   # the cache keeps the older state: nothing saved since
        go(tmp_path, components, rules, now=NOW + timedelta(hours=h), feeds={"github_advisories": {"enabled": True}},
           open_items_file=tmp_path / "items.json")
        dues.append(_items(tmp_path)[GHSA[0]]["due"])
    assert dues == ["2026-12-15T12:00:00Z"] * 4
    assert dues[-1] < (NOW + timedelta(hours=28)).strftime("%Y-%m-%dT%H:%M:%SZ")   # overdue, so the rule escalates


def test_tracked_items_are_not_in_the_dedup_state(tmp_path, components, rules):
    go(tmp_path, components, rules, open_items_file=tmp_path / "items.json")
    assert "tracked" not in json.loads((tmp_path / "state.json").read_text())
    items, note = load_tracked(tmp_path / "tracked.json")
    assert note == "" and any(GHSA[0] in k for k in items)


def test_a_tracked_file_elsewhere(tmp_path, components, rules):
    go(tmp_path, components, rules, tracked_file=tmp_path / "other" / "t.json")
    assert (tmp_path / "other" / "t.json").is_file() and not (tmp_path / "tracked.json").exists()


def test_an_unusable_tracked_file_is_moved_aside_and_named(tmp_path, capsys):
    f = tmp_path / "tracked.json"
    f.write_text("{not json")
    items, note = load_tracked(f)
    assert items == {} and "unusable" in note and (tmp_path / "tracked.json.corrupt").exists()
    f.write_text(json.dumps({"schema": 1, "items": {"k": {"due": "soon"}}}))
    assert load_tracked(f)[0] == {}


def test_cli_passes_the_tracked_file():
    from advisory_watch.cli import parse_args
    assert parse_args(["--tracked-file", "x/t.json"]).tracked_file == "x/t.json"


# --------------------------------------------------------------------------- W3


GOOD = ("decisions:\n  - {advisory_id: A, component_id: c, decision: not_affected, owner: alice, approved_by: bob, "
        "date: 2026-12-01, expires: 2027-06-01}\n")


def _load(tmp_path, body, today=TODAY):
    f = tmp_path / "advisory-decisions.yml"
    f.write_text(body)
    return load_decisions(f, today)


def test_a_decision_with_approver_and_expiry_loads(tmp_path):
    got = _load(tmp_path, GOOD)[("A", "c")]
    assert got["approved_by"] == "bob" and got["expires"] == "2027-06-01"


@pytest.mark.parametrize("edit, why", [
    (", approved_by: bob", "approved_by is required"),
    ("approved_by: bob", "approved_by: Alice"),
    (", expires: 2027-06-01", "expires is required"),
    ("expires: 2027-06-01", "expires: 2027-12-02"),
    ("expires: 2027-06-01", "expires: 2026-11-30"),
    ("expires: 2027-06-01", "expires: never"),
])
def test_a_decision_without_a_second_person_or_a_bounded_expiry_is_refused(tmp_path, edit, why):
    body = GOOD.replace(edit, "" if why.endswith("required") else why)
    with pytest.raises(ConfigError):
        _load(tmp_path, body)


def test_an_expired_decision_is_left_out(tmp_path):
    assert _load(tmp_path, GOOD, today=date(2027, 6, 2)) == {}
    assert ("A", "c") in _load(tmp_path, GOOD, today=date(2027, 6, 1))   # the last day still holds


def test_an_expired_decision_opens_the_item_again_with_a_new_due(tmp_path, components, rules):
    dec = {GHSA: {"decision": "not_affected", "owner": "sec", "approved_by": "lead", "date": "2026-12-14",
                  "expires": "2027-01-14", "note": ""}}
    go(tmp_path, components, rules, open_items_file=tmp_path / "items.json")
    go(tmp_path, components, rules, now=NOW + timedelta(hours=1), decisions=dec, open_items_file=tmp_path / "items.json")
    assert _items(tmp_path)[GHSA[0]]["state"] == "Resolved"
    # The feed no longer lists the advisory: a decided item is quiet while the decision holds...
    go(tmp_path, components, rules, now=NOW + timedelta(days=10), decisions=dec, feeds={"cisa_kev": {"enabled": True}},
       open_items_file=tmp_path / "items.json")
    assert GHSA[0] not in _items(tmp_path)
    # ...and open again, with a new due, once it expired (load_decisions leaves it out).
    later = NOW + timedelta(days=40)
    go(tmp_path, components, rules, now=later, decisions={}, feeds={"cisa_kev": {"enabled": True}},
       open_items_file=tmp_path / "items.json")
    it = _items(tmp_path)[GHSA[0]]
    assert it["state"] == "Open" and it["due"] == (later + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert "expired or was removed" in it["summary"]
    # The next run keeps that due.
    go(tmp_path, components, rules, now=later + timedelta(hours=4), decisions={}, feeds={"cisa_kev": {"enabled": True}},
       open_items_file=tmp_path / "items.json")
    assert _items(tmp_path)[GHSA[0]]["due"] == it["due"]
