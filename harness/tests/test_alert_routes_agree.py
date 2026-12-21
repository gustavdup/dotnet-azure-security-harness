"""G4: one alert routing file (3.3.0). alert-routes.yml holds the notify step's routes (`github`) and
the advisory watch's paging rules (`advisory_watch`, merged from paging-rules.yml), and the two
sections agree: only KEV pages, and a critical internet-facing advisory goes to the teams route
with its escalation, recorded once.
"""
import sys
from pathlib import Path

import pytest
import yaml

HARNESS = Path(__file__).resolve().parents[1]
AW = HARNESS / "github" / "advisory-watch"
sys.path.insert(0, str(AW))

from advisory_watch.rules import load_rules  # noqa: E402

from harnesslib import notify as N  # noqa: E402

ROUTES = [HARNESS / "config" / "alert-routes.yml", HARNESS / "templates" / "settings" / "alert-routes.yml"]
# Feeds that set kev=True on an advisory (advisory_watch/feeds): only the CISA catalogue.
KEV_FEEDS = {"cisa_kev"}


@pytest.mark.parametrize("path", ROUTES, ids=["config", "template"])
def test_every_paging_rule_is_kev_and_allowed_by_alert_routes(path):
    rules = load_rules(path)
    routes = N.load_routes(path)
    # 3.4.0: the estate watch and the estate KEV sweep page from the harness repo (test_340_estate_kev_paging).
    assert routes.page_allowed_checks == {"advisory-watch", "EST-01", "EST-07", "estate-watch", "EST-01-ESTATE"}
    for r in rules.page_when:
        assert r.get("kev") is True, f"page_when {r.get('name')}: only KEV pages"
        feeds = set(r.get("feeds") or KEV_FEEDS)
        assert feeds <= routes.page_allowed_sources, f"page_when {r.get('name')}: feeds {feeds} never page in {path.name}"
    # Every allowed page source is a KEV source: the watch's KEV feed, the nightly sweep, and the
    # Dependabot alerts joined with KEV (sent by EST-07, harnesslib/estate.py kev_alert_pages).
    assert routes.page_allowed_sources == KEV_FEEDS | {"EST-01", "EST-01-ESTATE", "dependabot-kev"}
    assert "page" not in routes.severity_route.values()


@pytest.mark.parametrize("path", ROUTES, ids=["config", "template"])
def test_escalation_is_recorded_once_in_advisory_watch(path):
    """3.3.0: the escalation lives in advisory_watch.notify_when only (github.notify_escalation was
    a copy kept in step by a test); its item is a not_wake_up entry."""
    raw = yaml.safe_load(path.read_text())
    assert "notify_escalation" not in raw["github"]
    rules = load_rules(path)
    have = {r["name"]: (r.get("route", "teams"), r.get("escalate_if_open_hours"), r.get("item")) for r in rules.notify_when}
    assert have == {"critical-internet-facing": ("teams", 24, "N-9")}
    ids = {i["id"] for i in raw["not_wake_up"]}
    assert {r["item"] for r in rules.notify_when} <= ids


def test_config_and_template_paging_rules_are_the_same():
    assert yaml.safe_load(ROUTES[0].read_text())["advisory_watch"] == yaml.safe_load(ROUTES[1].read_text())["advisory_watch"]


def test_the_old_paging_rules_file_is_gone_and_nothing_names_it_as_current():
    assert not (AW / "paging-rules.yml").exists()
    assert "paging_rules" not in yaml.safe_load((AW / "config.yml").read_text())


def test_critical_internet_facing_never_pages_in_the_notify_step(monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "0")   # a product repo (the harness repo never pages)
    routes = N.load_routes(ROUTES[0])
    p = N.AWP.make(check_id="advisory-watch", source="msrc", severity="critical", status="FAIL", confidence="high",
                   title="t", summary="s", component_id="c", advisory_id="CVE-1", url=None, run_url=None,
                   dedup_key="advisory-watch:msrc:CVE-1:c", page=True, timestamp="2026-12-15T00:00:00Z")
    assert N.route_for(p, routes, "advisory-watch", "schedule") == "teams"
    kev = {**p, "source": "cisa_kev"}
    assert N.route_for(kev, routes, "advisory-watch", "schedule") == "page"


def test_notify_escalation_is_refused(tmp_path):
    """3.3.0: github.notify_escalation (a copy of advisory_watch.notify_when) is a configuration error."""
    raw = yaml.safe_load(ROUTES[0].read_text())
    raw["github"]["notify_escalation"] = [{"name": "critical-internet-facing", "route": "teams", "escalate_if_open_hours": 24}]
    f = tmp_path / "alert-routes.yml"
    f.write_text(yaml.safe_dump(raw))
    with pytest.raises(N.P.PolicyError, match="notify_escalation was merged into advisory_watch.notify_when"):
        N.load_routes(f)
