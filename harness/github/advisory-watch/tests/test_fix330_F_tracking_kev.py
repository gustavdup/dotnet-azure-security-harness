"""3.3.0 review, bucket F (part 2): a tracked advisory item says whether it is on the KEV list, so
its advisory_item row reaches overdue-kev (page) or overdue (notify)."""
import json

from advisory_watch.tracking import open_item_rows

from .test_runner import go


def test_tracked_items_record_kev(tmp_path, components, rules):
    go(tmp_path, components, rules, open_items_file=tmp_path / "items.json")
    doc = json.loads((tmp_path / "items.json").read_text())
    assert doc["items"]
    for it in doc["items"]:
        assert isinstance(it["kev"], bool), it
    ghsa = next(i for i in doc["items"] if i["advisory_id"] == "GHSA-xgmw-vgg5-rr4v")
    assert ghsa["kev"] is False
    rows = {r["advisory_id"]: r for r in open_item_rows(doc)}
    assert rows["GHSA-xgmw-vgg5-rr4v"]["kev"] is False and "title" not in rows["GHSA-xgmw-vgg5-rr4v"]


def test_a_kev_match_that_does_not_page_is_tracked_with_kev_true(tmp_path, components):
    """A KEV advisory that no page rule takes (here: the page rules removed) but an escalating
    notify rule does is tracked with kev true, so its overdue row pages through overdue-kev."""
    from advisory_watch.rules import parse_rules
    from advisory_watch.manifest import load_yaml
    from .conftest import ALERT_ROUTES
    raw = load_yaml(ALERT_ROUTES)["advisory_watch"]
    rules = parse_rules({**raw, "page_when": [{"name": "never", "feeds": ["none"], "kev": True}]})
    go(tmp_path, components, rules, open_items_file=tmp_path / "items.json")
    items = json.loads((tmp_path / "items.json").read_text())["items"]
    kev = [i for i in items if i["kev"]]
    assert kev, "expected a tracked KEV item from the fixtures"
    rows = open_item_rows({"schema": 1, "items": kev})
    assert all(r["kev"] is True and r["state"] == "Open" for r in rows)
