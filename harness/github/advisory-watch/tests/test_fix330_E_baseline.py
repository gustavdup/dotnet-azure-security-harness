"""I5 (3.3.0 review): a baseline run (manual, lost state, a new feed) never silently absorbs a KEV
or paging match; what it does absorb is kept apart from alerted matches and named; the run is
never a pass."""
import json

from advisory_watch.runner import EXIT_ERROR, EXIT_OK, RunOptions, run
from advisory_watch.state import STATE_SCHEMA_VERSION

from .conftest import NOW, FakeHttp
from .test_runner import Collect, default_feeds, go

KEV_KEY = "advisory-watch:cisa_kev:CVE-2025-68686:fortigate-vpn"


def _state(tmp_path):
    return json.loads((tmp_path / "state.json").read_text())


def test_manual_baseline_alerts_kev_names_the_rest_and_is_error(tmp_path, components, rules):
    rf = tmp_path / "r.env"
    code, summary, sink = go(tmp_path, components, rules, baseline=True, result_file=rf)
    assert code == EXIT_ERROR
    text = rf.read_text()
    assert "STATUS=ERROR" in text and "REASON=baseline_run" in text
    kev = [a for a in sink.alerts() if a["advisory_id"] == "CVE-2025-68686" and a["component_id"] == "fortigate-vpn"]
    assert kev and kev[0]["page"] and kev[0]["status"] == "FAIL", "a KEV match is alerted (and pages) on a baseline run"
    st = _state(tmp_path)
    assert KEV_KEY in st["feeds"]["cisa_kev"]["seen"] and KEV_KEY not in st["feeds"]["cisa_kev"]["seen_baseline"]
    # Every absorbed match is in seen_baseline, never in seen, and the one baseline post names them.
    absorbed = summary["baseline_absorbed"]
    assert absorbed
    for item in absorbed:
        feed, adv, comp = item.split(" ")
        key = f"advisory-watch:{feed}:{adv}:{comp}"
        assert key in st["feeds"][feed]["seen_baseline"] and key not in st["feeds"][feed]["seen"]
    posts = [a for a in sink.alerts() if a["source"] == "state"]
    assert len(posts) == 1 and posts[0]["title"] == "Advisory watch baseline run (manual)"
    assert absorbed[0] in posts[0]["summary"] and posts[0]["status"] == "ERROR"


def test_absorbed_matches_do_not_alert_on_the_next_run(tmp_path, components, rules):
    go(tmp_path, components, rules, baseline=True)
    code, summary, sink = go(tmp_path, components, rules, baseline_if_missing=True)
    assert code == EXIT_OK and sink.alerts() == [] and summary["overall"] == "PASS"


def test_a_kev_match_absorbed_earlier_alerts(tmp_path, components, rules):
    """A state that holds a KEV match only as absorbed (an older run, or a hand-edited cache):
    the next run alerts it."""
    go(tmp_path, components, rules)
    st = _state(tmp_path)
    f = st["feeds"]["cisa_kev"]
    f["seen_baseline"] = dict(f["seen"])
    f["seen"] = {}
    (tmp_path / "state.json").write_text(json.dumps(st))
    _, _, sink = go(tmp_path, components, rules)
    assert any(a["advisory_id"] == "CVE-2025-68686" and a["page"] for a in sink.alerts())


def test_lost_state_names_what_it_absorbed_and_what_it_could_not_compare(tmp_path, components, rules):
    from advisory_watch.http import FeedError

    msrc = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
    rf = tmp_path / "r.env"
    code, summary, sink = go(tmp_path, components, rules, baseline_if_missing=True, result_file=rf,
                             http=FakeHttp({msrc: FeedError("HTTP 503")}))
    assert code == EXIT_ERROR
    posts = [a for a in sink.alerts() if a["source"] == "state"]
    assert len(posts) == 1 and posts[0]["title"] == "Advisory watch state was missing and has been re-seeded"
    body = posts[0]["summary"]
    assert "Not compared at all (feed could not be read): msrc" in body
    assert summary["baseline_absorbed"] and summary["baseline_absorbed"][0] in body
    assert any(a["source"] == "cisa_kev" and a["page"] for a in sink.alerts()), "KEV still alerts on a re-seed"


def test_schema_1_state_is_reseeded(tmp_path, components, rules):
    """Before 3.3.0 "seen" mixed alerted and absorbed matches: such a state is not trusted."""
    go(tmp_path, components, rules, baseline=True)
    st = _state(tmp_path)
    st["schema_version"] = 1
    for f in st["feeds"].values():
        f["seen"].update(f.pop("seen_baseline", {}))
    (tmp_path / "state.json").write_text(json.dumps(st))
    code, summary, sink = go(tmp_path, components, rules, baseline_if_missing=True)
    assert code == EXIT_ERROR and summary["state_reset"]
    assert any(a["advisory_id"] == "CVE-2025-68686" for a in sink.alerts())
    assert _state(tmp_path)["schema_version"] == STATE_SCHEMA_VERSION == 2


def test_new_feed_baseline_is_named_and_not_a_pass(tmp_path, components, rules):
    """3.3.0 fix G (review A1): a new feed's first run is BASELINE: quiet (a status record, no Teams
    post, exit 0), never PASS, and the absorbed list is still named."""
    feeds = default_feeds()
    feeds["nvd"]["enabled"] = False
    go(tmp_path, components, rules, feeds=feeds)
    rf = tmp_path / "r.env"
    code, summary, sink = go(tmp_path, components, rules, baseline_if_missing=True, result_file=rf)
    assert summary["feeds"]["nvd"]["baseline_seeded"] > 0
    text = rf.read_text()
    assert code == EXIT_OK and "STATUS=BASELINE" in text and "REASON=baseline_absorbed" in text and summary["overall"] == "BASELINE"
    assert [a for a in sink.alerts() if a["source"] == "state"] == []
    posts = [a for a in sink.statuses() if a["source"] == "state"]
    assert len(posts) == 1 and posts[0]["title"] == "Advisory watch baseline for a new feed" and posts[0]["status"] == "BASELINE"
    assert any(x.startswith("nvd ") for x in summary["baseline_absorbed"])


def test_named_list_is_bounded(tmp_path, components, rules):
    import advisory_watch.runner as R

    old = R.NAMED_MAX
    R.NAMED_MAX = 1
    try:
        _, summary, sink = go(tmp_path, components, rules, baseline=True)
    finally:
        R.NAMED_MAX = old
    n = len(summary["baseline_absorbed"])
    post = [a for a in sink.alerts() if a["source"] == "state"][0]
    assert n > 1, "the fixture must absorb more than one match, or this test checks nothing (3.3.0 final review T3)"
    assert f"(+{n - 1} more)" in post["summary"]


def test_run_without_baseline_is_unchanged(tmp_path, components, rules):
    sink = Collect()
    code, summary = run(components, rules, tmp_path / "state.json", [sink], FakeHttp(), RunOptions(feeds=default_feeds()), now=NOW)
    assert code == EXIT_OK and summary["baseline_absorbed"] == [] and summary["overall"] == "FAIL"
    assert not [a for a in sink.alerts() if a["source"] == "state"]
