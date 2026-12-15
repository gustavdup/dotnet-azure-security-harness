"""G4: paging-rules.yml (advisory watch) and alert-routes.yml (notify step) must say the same thing.

Only KEV pages. A page_when rule that the notify step would never honour is dead config, and a
critical internet-facing advisory goes to the teams route with the same escalation in both files.
"""
import sys
from pathlib import Path

import pytest
import yaml

HARNESS = Path(__file__).resolve().parents[1]
AW = HARNESS / "github" / "advisory-watch"
sys.path.insert(0, str(AW))

from advisory_watch.rules import parse_rules  # noqa: E402

from harnesslib import notify as N  # noqa: E402

ROUTES = [HARNESS / "config" / "alert-routes.yml", HARNESS / "templates" / "settings" / "alert-routes.yml"]
# Feeds that set kev=True on an advisory (advisory_watch/feeds): only the CISA catalogue.
KEV_FEEDS = {"cisa_kev"}


@pytest.fixture(scope="module")
def rules():
    return parse_rules(yaml.safe_load((AW / "paging-rules.yml").read_text()))


@pytest.mark.parametrize("path", ROUTES, ids=["config", "template"])
def test_every_paging_rule_is_kev_and_allowed_by_alert_routes(path, rules):
    routes = N.load_routes(path)
    assert "advisory-watch" in routes.page_allowed_checks
    for r in rules.page_when:
        assert r.get("kev") is True, f"page_when {r.get('name')}: only KEV pages"
        feeds = set(r.get("feeds") or KEV_FEEDS)
        assert feeds <= routes.page_allowed_sources, f"page_when {r.get('name')}: feeds {feeds} never page in {path.name}"
    # Every allowed page source is a KEV source: the watch's KEV feed, the nightly sweep, and the
    # Dependabot alerts joined with KEV (sent by the collector).
    assert routes.page_allowed_sources == KEV_FEEDS | {"EST-01", "dependabot-kev"}
    assert "page" not in routes.severity_route.values()


@pytest.mark.parametrize("path", ROUTES, ids=["config", "template"])
def test_notify_escalation_matches_paging_rules(path, rules):
    raw = (yaml.safe_load(path.read_text())["github"]).get("notify_escalation") or []
    want = {r["name"]: (r.get("route", "teams"), r.get("escalate_if_open_hours")) for r in rules.notify_when}
    have = {e["name"]: (e["route"], e["escalate_if_open_hours"]) for e in raw}
    assert have == want == {"critical-internet-facing": ("teams", 24)}
    ids = {i["id"] for i in yaml.safe_load(path.read_text())["not_wake_up"]}
    assert {e["item"] for e in raw} <= ids


def test_critical_internet_facing_never_pages_in_the_notify_step(monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "0")   # a product repo (the harness repo never pages)
    routes = N.load_routes(ROUTES[0])
    p = N.AWP.make(check_id="advisory-watch", source="msrc", severity="critical", status="FAIL", confidence="high",
                   title="t", summary="s", component_id="c", advisory_id="CVE-1", url=None, run_url=None,
                   dedup_key="advisory-watch:msrc:CVE-1:c", page=True, timestamp="2026-12-15T00:00:00Z")
    assert N.route_for(p, routes, "advisory-watch", "schedule") == "teams"
    kev = {**p, "source": "cisa_kev"}
    assert N.route_for(kev, routes, "advisory-watch", "schedule") == "page"
