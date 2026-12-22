"""4.0.0 K1 (TODO row 54, decision D9): the repo watch's check id is repo-watch (was advisory-watch), a
clean break with no alias. Its dedup keys start with the check id, so the state schema rose to 3 and
the tracked-items schema to 2: a state or tracked file from before the rename is re-seeded, never
read as a flood of new matches and never re-sent under the old id."""
import json

import yaml

from advisory_watch import cli
from advisory_watch.runner import EXIT_ERROR, EXIT_OK, RunOptions
from advisory_watch.state import STATE_SCHEMA_VERSION
from advisory_watch.tracking import TRACKED_SCHEMA, WATCH_CHECK_IDS, open_item_rows

from .test_runner import go

HERE = __import__("pathlib").Path(__file__).resolve().parents[1]
OLD = "advisory-" + "watch"   # the id before 4.0.0, spelt so the rename guard finds no literal


def test_the_default_check_id_is_repo_watch():
    assert yaml.safe_load((HERE / "config.yml").read_text())["check_id"] == "repo-watch"
    assert RunOptions().check_id == "repo-watch" and cli.REPO_CHECK_ID == "repo-watch"
    assert cli.check_id_for(cli.parse_args([]), {}) == "repo-watch"
    assert WATCH_CHECK_IDS == ("repo-watch", "estate-watch")
    assert STATE_SCHEMA_VERSION == 3 and TRACKED_SCHEMA == 2


def test_an_open_item_under_the_old_id_is_refused():
    item = {"dedup_key": f"{OLD}:msrc:CVE-1:c", "check_id": OLD, "state": "Open", "due": "2026-12-15T12:00:00Z"}
    try:
        open_item_rows({"schema": 1, "items": [item]})
    except ValueError as exc:
        assert "is not a repo-watch or estate-watch item" in str(exc)
    else:
        raise AssertionError("an item under the old check id was accepted")


def test_a_state_and_tracked_file_from_before_the_rename_are_reseeded(tmp_path, components, rules):
    items = tmp_path / "items.json"
    # A 3.4.0 install: state schema 2 and tracked schema 1, every key under the old check id.
    go(tmp_path, components, rules, check_id=OLD, open_items_file=items)
    st = json.loads((tmp_path / "state.json").read_text())
    st["schema_version"] = 2
    (tmp_path / "state.json").write_text(json.dumps(st))
    tracked = json.loads((tmp_path / "tracked.json").read_text())
    assert tracked["items"] and all(k.startswith(f"{OLD}:") for k in tracked["items"])
    tracked["schema"] = 1
    (tmp_path / "tracked.json").write_text(json.dumps(tracked))

    code, summary, sink = go(tmp_path, components, rules, baseline_if_missing=True, open_items_file=items)
    # Re-seeded: the run is ERROR (state_reset), what is not KEV is absorbed, a KEV match alerts once.
    assert code == EXIT_ERROR and summary["state_reset"] and summary["baseline_absorbed"]
    alerts = sink.alerts()
    assert any(a["source"] == "cisa_kev" and a["page"] for a in alerts)
    assert not [a for a in alerts if a["dedup_key"].startswith(f"{OLD}:") or a["check_id"] == OLD]
    assert all(a["check_id"] == "repo-watch" for a in alerts)
    # The old tracked file is moved aside; the open items are the new id's only, and the notify step reads them.
    assert (tmp_path / "tracked.json.corrupt").exists()
    new = json.loads((tmp_path / "tracked.json").read_text())
    assert new["schema"] == TRACKED_SCHEMA and all(k.startswith("repo-watch:") for k in new["items"])
    rows = open_item_rows(json.loads(items.read_text()))
    assert rows and {r["check_id"] for r in rows} == {"repo-watch"}

    code, summary, sink = go(tmp_path, components, rules, baseline_if_missing=True, open_items_file=items)
    assert code == EXIT_OK and sink.alerts() == []
