"""End-to-end runs over fixtures: dedup, baseline, ERROR, escalation, paging, delivery."""
import json
from datetime import timedelta

import pytest

from advisory_watch import payload as P
from advisory_watch.http import FeedError
from advisory_watch.manifest import load_yaml
from advisory_watch.runner import EXIT_ERROR, EXIT_OK, RunOptions, run
from advisory_watch.sinks.base import Sink, SinkError
from advisory_watch.sinks.file import FileSink

from .conftest import KEV_URL, NOW, ROOT, FakeHttp

ALL_FEEDS = {k: {**v, "enabled": True} for k, v in load_yaml(ROOT / "config.yml")["feeds"].items()}
ALL_FEEDS["nvd"]["options"] = {"request_delay_seconds": 0}


def default_feeds():
    return {k: dict(v) for k, v in ALL_FEEDS.items()}


class Collect(Sink):
    name = "collect"

    def __init__(self, routes=("page", "teams", "status"), fail=False):
        super().__init__({"routes": list(routes)})
        self.got = []
        self.fail = fail

    def emit(self, payload, route):
        if self.fail and route != "status":
            raise SinkError("down")
        P.validate(payload)
        self.got.append((route, payload))

    def alerts(self):
        return [p for r, p in self.got if r in ("page", "teams")]

    def statuses(self):
        return [p for r, p in self.got if r == "status"]


def go(tmp_path, components, rules, http=None, sink=None, now=NOW, **opt):
    sink = sink or Collect()
    feeds = opt.pop("feeds", None) or default_feeds()
    code, summary = run(components, rules, tmp_path / "state.json", [sink], http or FakeHttp(), RunOptions(feeds=feeds, **opt), now=now)
    return code, summary, sink


def test_first_run_without_state_alerts_everything(tmp_path, components, rules):
    code, summary, sink = go(tmp_path, components, rules)
    assert code == EXIT_OK
    alerts = sink.alerts()
    assert alerts, "expected matches from fixtures"
    keys = [a["dedup_key"] for a in alerts]
    assert len(keys) == len(set(keys))
    pages = [a for a in alerts if a["page"]]
    assert any(a["advisory_id"] == "CVE-2025-68686" and a["component_id"] == "fortigate-vpn" for a in pages)
    assert all(a["confidence"] == "high" for a in pages)
    assert summary["pages"] == len(pages)


def test_dedup_second_run_sends_nothing(tmp_path, components, rules):
    go(tmp_path, components, rules)
    code, summary, sink = go(tmp_path, components, rules)
    assert code == EXIT_OK and sink.alerts() == [] and summary["alerts"] == 0
    assert all(s["status"] == "PASS" for s in sink.statuses())


def test_baseline_seeds_without_alerting_then_only_new_items_alert(tmp_path, components, rules):
    # 3.3.0 (review I5): a baseline absorbs non-KEV matches only; KEV and paging matches alert,
    # and a manual baseline run is ERROR (never a pass).
    code, summary, sink = go(tmp_path, components, rules, baseline=True)
    assert code == EXIT_ERROR
    match_alerts = [a for a in sink.alerts() if a["source"] != "state"]
    assert match_alerts and all(a["status"] == "FAIL" for a in match_alerts)
    assert any(a["advisory_id"] == "CVE-2025-68686" and a["page"] for a in match_alerts)
    assert summary["feeds"]["cisa_kev"]["baseline_seeded"] == 0
    assert sum(f.get("baseline_seeded", 0) for f in summary["feeds"].values()) > 0
    state = json.loads((tmp_path / "state.json").read_text())
    assert any(k.endswith(":CVE-2025-68686:fortigate-vpn") for k in state["feeds"]["cisa_kev"]["seen"])
    # A new KEV entry appears.
    kev = json.loads((ROOT / "tests/fixtures/cisa_kev.json").read_text())
    new = dict(kev["vulnerabilities"][0], cveID="CVE-2026-999999", vulnerabilityName="Fortinet FortiOS new bug")
    kev["vulnerabilities"].append(new)
    kev["count"] += 1
    _, _, sink2 = go(tmp_path, components, rules, http=FakeHttp({KEV_URL: json.dumps(kev)}))
    alerts = sink2.alerts()
    assert [(a["advisory_id"], a["page"]) for a in alerts] == [("CVE-2026-999999", True)]
    # And it does not alert twice.
    _, _, sink3 = go(tmp_path, components, rules, http=FakeHttp({KEV_URL: json.dumps(kev)}))
    assert sink3.alerts() == []


def test_unreachable_feed_is_error_and_others_still_run(tmp_path, components, rules):
    code, summary, sink = go(tmp_path, components, rules, http=FakeHttp({KEV_URL: FeedError("timed out")}))
    assert code == EXIT_ERROR and summary["overall"] == "ERROR"
    assert summary["feeds"]["cisa_kev"]["status"] == "ERROR"
    assert summary["feeds"]["github_advisories"]["status"] in ("PASS", "FAIL")
    kev_status = [s for s in sink.statuses() if s["source"] == "cisa_kev"]
    assert [s["status"] for s in kev_status] == ["ERROR"]
    assert not any(a["source"] == "cisa_kev" for a in sink.alerts())


def test_malformed_feed_is_error_never_pass(tmp_path, components, rules):
    code, summary, sink = go(tmp_path, components, rules, http=FakeHttp({KEV_URL: '{"vulnerabilities": "nope"}'}))
    assert code == EXIT_ERROR and summary["feeds"]["cisa_kev"]["status"] == "ERROR"
    assert not any(s["source"] == "cisa_kev" and s["status"] == "PASS" for s in sink.statuses())


def test_error_keeps_seen_set_untouched(tmp_path, components, rules):
    go(tmp_path, components, rules, baseline=True)
    before = json.loads((tmp_path / "state.json").read_text())["feeds"]["cisa_kev"]["seen"]
    go(tmp_path, components, rules, http=FakeHttp({KEV_URL: FeedError("down")}))
    after = json.loads((tmp_path / "state.json").read_text())["feeds"]["cisa_kev"]["seen"]
    assert before == after


def test_two_consecutive_error_escalates_once_and_success_resets(tmp_path, components, rules):
    bad = FakeHttp({KEV_URL: FeedError("down")})
    _, _, s1 = go(tmp_path, components, rules, http=bad, baseline=True)
    assert not [a for a in s1.alerts() if a["source"] == "cisa_kev"]
    _, s2sum, s2 = go(tmp_path, components, rules, http=FakeHttp({KEV_URL: FeedError("down")}))
    esc = [a for a in s2.alerts() if a["source"] == "cisa_kev"]
    assert len(esc) == 1 and esc[0]["status"] == "ERROR" and esc[0]["severity"] == "high" and not esc[0]["page"]
    assert s2sum["feeds"]["cisa_kev"]["consecutive_errors"] == 2
    _, _, s3 = go(tmp_path, components, rules, http=FakeHttp({KEV_URL: FeedError("down")}))
    assert not [a for a in s3.alerts() if a["source"] == "cisa_kev"], "no repeat on every run"
    go(tmp_path, components, rules)  # recovers
    state = json.loads((tmp_path / "state.json").read_text())
    assert state["feeds"]["cisa_kev"]["consecutive_errors"] == 0


def test_error_not_consecutive_does_not_escalate(tmp_path, components, rules):
    go(tmp_path, components, rules, http=FakeHttp({KEV_URL: FeedError("down")}), baseline=True)
    go(tmp_path, components, rules)
    _, _, sink = go(tmp_path, components, rules, http=FakeHttp({KEV_URL: FeedError("down")}))
    assert not [a for a in sink.alerts() if a["source"] == "cisa_kev"]


def test_paging_routes(tmp_path, components, rules):
    _, _, sink = go(tmp_path, components, rules)
    for route, p in sink.got:
        if route == "page":
            assert p["page"] and p["confidence"] == "high" and p["status"] == "FAIL"
        if route == "teams" and p["status"] == "FAIL":
            assert not p["page"]
    low = [p for _, p in sink.got if p["confidence"] == "low"]
    assert low and not any(p["page"] for p in low)


def test_failed_delivery_is_retried_next_run(tmp_path, components, rules):
    code, summary, _ = go(tmp_path, components, rules, sink=Collect(fail=True))
    assert code == EXIT_ERROR and summary["delivery_failed"] > 0
    _, _, sink = go(tmp_path, components, rules)
    assert sink.alerts(), "undelivered alerts must come back"


def test_missing_state_with_baseline_if_missing_seeds_and_raises_error(tmp_path, components, rules):
    code, summary, sink = go(tmp_path, components, rules, baseline_if_missing=True)
    assert code == EXIT_ERROR and summary["state_reset"]
    alerts = sink.alerts()
    state_posts = [a for a in alerts if a["source"] == "state"]
    assert len(state_posts) == 1 and state_posts[0]["status"] == "ERROR"
    # Only KEV or paging matches alert on a re-seed; the rest are named in the state post.
    assert all(a["status"] == "FAIL" for a in alerts if a["source"] != "state")
    assert summary["baseline_absorbed"]
    assert summary["baseline_absorbed"][0] in state_posts[0]["summary"]
    code2, _, sink2 = go(tmp_path, components, rules, baseline_if_missing=True)
    assert code2 == EXIT_OK and sink2.alerts() == []


def test_corrupt_state_is_moved_aside(tmp_path, components, rules):
    (tmp_path / "state.json").write_text("{not json")
    code, _, _ = go(tmp_path, components, rules, baseline_if_missing=True)
    assert code == EXIT_ERROR
    assert list(tmp_path.glob("state.json.corrupt-*"))


def test_new_feed_is_baselined_when_baseline_if_missing(tmp_path, components, rules):
    feeds = default_feeds()
    feeds["nvd"]["enabled"] = False
    go(tmp_path, components, rules, feeds=feeds, baseline=True)
    _, summary, sink = go(tmp_path, components, rules, baseline_if_missing=True)
    assert summary["feeds"]["nvd"]["baseline_seeded"] > 0
    assert not [a for a in sink.alerts() if a["source"] == "nvd"]


def test_nvd_respects_two_hour_cadence(tmp_path, components, rules):
    feeds = {"nvd": {"enabled": True, "options": {"request_delay_seconds": 0}}}
    go(tmp_path, components, rules, feeds=feeds)
    _, summary, _ = go(tmp_path, components, rules, feeds=feeds, now=NOW + timedelta(minutes=60))
    assert summary["feeds"]["nvd"]["status"] == "SKIPPED_CADENCE"
    _, summary, _ = go(tmp_path, components, rules, feeds=feeds, now=NOW + timedelta(minutes=125))
    assert summary["feeds"]["nvd"]["status"] in ("PASS", "FAIL")


def test_result_file_written(tmp_path, components, rules):
    rf = tmp_path / "result.env"
    go(tmp_path, components, rules, http=FakeHttp({KEV_URL: FeedError("down")}), result_file=rf)
    text = rf.read_text()
    assert "STATUS=ERROR" in text and "REASON=feed_error" in text and "CHECK_ID=advisory-watch" in text


def test_file_sink_output_validates(tmp_path, components, rules):
    out = tmp_path / "alerts.jsonl"
    run(components, rules, tmp_path / "state.json", [FileSink({"path": str(out)})], FakeHttp(), RunOptions(feeds=default_feeds()), now=NOW)
    lines = [json.loads(l) for l in out.read_text().splitlines()]
    assert lines
    for p in lines:
        P.validate(p)


def test_feed_error_during_baseline_does_not_flood_later(tmp_path, components, rules):
    go(tmp_path, components, rules, http=FakeHttp({KEV_URL: FeedError("timed out")}), baseline=True)
    _, summary, sink = go(tmp_path, components, rules, baseline_if_missing=True)
    # The KEV feed's first good run: every match is KEV, so none is absorbed (3.3.0 review I5).
    assert summary["feeds"]["cisa_kev"]["baseline_seeded"] == 0
    kev_alerts = [a for a in sink.alerts() if a["source"] == "cisa_kev"]
    assert kev_alerts and summary["pages"] > 0
    _, summary2, sink2 = go(tmp_path, components, rules, baseline_if_missing=True)
    assert not [a for a in sink2.alerts() if a["source"] == "cisa_kev"], "alerted once, not again"


def test_teams_cap_defers_without_error(tmp_path, components, rules, monkeypatch):
    from advisory_watch.sinks.teams import TeamsSink

    monkeypatch.setenv("TEAMS_WEBHOOK_URL", "https://x.westeurope.logic.azure.com/workflows/t")
    feeds = default_feeds()
    feeds["nvd"]["enabled"] = False  # NVD's 2-hour cadence would skip it on the second run
    teams = TeamsSink({"routes": ["page", "teams"], "max_posts_per_run": 2}, poster=lambda u, b: 202)
    code, summary = run(components, rules, tmp_path / "state.json", [teams], FakeHttp(), RunOptions(feeds=feeds), now=NOW)
    assert code == EXIT_OK and summary["alerts"] == 2 and summary["deferred"] > 0 and summary["delivery_failed"] == 0
    teams2 = TeamsSink({"routes": ["page", "teams"], "max_posts_per_run": 1000}, poster=lambda u, b: 202)
    _, summary2 = run(components, rules, tmp_path / "state.json", [teams2], FakeHttp(), RunOptions(feeds=feeds), now=NOW)
    assert summary2["alerts"] == summary["deferred"]


def test_disabled_feed_is_listed_as_not_configured(tmp_path, components, rules):
    """3.1.2 left a feed that is off out of the summary: NVD (off by default) was invisible."""
    shipped = load_yaml(ROOT / "config.yml")["feeds"]["nvd"]
    assert shipped["enabled"] is False and "enabled: true" in shipped["turn_on"]
    feeds = default_feeds()
    feeds["nvd"] = {**shipped}
    rf = tmp_path / "result.env"
    code, summary, _ = go(tmp_path, components, rules, feeds=feeds, result_file=rf)
    assert summary["feeds"]["nvd"] == {"status": "NOT_CONFIGURED", "turn_on": shipped["turn_on"]}
    on = [k for k, v in feeds.items() if v.get("enabled")]
    assert f"TOTAL={len(on)}" in rf.read_text()  # not counted as a feed that ran
