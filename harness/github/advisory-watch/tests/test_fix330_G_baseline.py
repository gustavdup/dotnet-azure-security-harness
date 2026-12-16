"""3.3.0 fix G (review A1): BASELINE never hides a FAIL or an ERROR in the advisory watch."""
from advisory_watch.runner import EXIT_ERROR, EXIT_OK

from .test_runner import default_feeds, go


def test_new_kev_feed_first_run_with_a_kev_match_is_fail_not_baseline(tmp_path, components, rules):
    feeds = default_feeds()
    feeds["cisa_kev"]["enabled"] = False
    go(tmp_path, components, rules, feeds=feeds)
    rf = tmp_path / "r.env"
    code, summary, sink = go(tmp_path, components, rules, baseline_if_missing=True, result_file=rf)
    assert summary["feeds"]["cisa_kev"]["new_alerts"] > 0           # KEV is never absorbed (bucket E)
    assert code == EXIT_OK and summary["overall"] == "FAIL" and "STATUS=FAIL" in rf.read_text()
    assert any(a["source"] == "cisa_kev" for a in sink.alerts())


def test_lost_state_stays_error_with_a_teams_post(tmp_path, components, rules):
    go(tmp_path, components, rules)
    (tmp_path / "state.json").write_text("{not json")
    rf = tmp_path / "r.env"
    code, summary, sink = go(tmp_path, components, rules, baseline_if_missing=True, result_file=rf)
    assert code == EXIT_ERROR and "STATUS=ERROR" in rf.read_text() and "REASON=state_reset" in rf.read_text()
    assert [a["status"] for a in sink.alerts() if a["source"] == "state"] == ["ERROR"]


def test_manual_baseline_stays_error(tmp_path, components, rules):
    rf = tmp_path / "r.env"
    code, summary, _ = go(tmp_path, components, rules, baseline=True, result_file=rf)
    assert code == EXIT_ERROR and "REASON=baseline_run" in rf.read_text()
