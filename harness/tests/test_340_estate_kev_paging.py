"""3.4.0 S6: an estate KEV match pages exactly like a product repo's KEV match did.

After the job split an estate component (FortiGate, Entra, App Service, ...) is matched only by the
harness repo's estate watch (check estate-watch) and swept only by its EST-01-ESTATE. The harness
repo's own repo workflows still never page (their watch reads the same feeds as the product repos,
so a page there would be a second page for one advisory), but the estate workflows must: they are
the only place an estate KEV match is reported. Both copies of alert-routes.yml allow the two ids.
"""
from pathlib import Path

import pytest
import yaml

from harnesslib import notify as N
from harnesslib import policy as P
from harnesslib.result import Result
from test_notify import pay

HARNESS = Path(__file__).resolve().parents[1]
COPIES = [HARNESS / "config" / "alert-routes.yml", HARNESS / "templates" / "settings" / "alert-routes.yml"]
CHECKS = HARNESS / "config" / "checks.yml"


def kev(check, source, **kw):
    base = dict(check_id=check, source=source, page=True, severity="critical", status="FAIL", confidence="high",
                dedup_key=f"{check}:{source}:CVE-2018-13379:fortigate-vpn")
    base.update(kw)
    return pay(**base)


@pytest.mark.parametrize("path", COPIES, ids=["config", "template"])
@pytest.mark.parametrize("workflow, check, source", [
    ("estate-watch", "estate-watch", "cisa_kev"),        # the estate watch's KEV match (FortiGate, Entra, ...)
    ("estate-github", "EST-01-ESTATE", "EST-01-ESTATE"),  # the nightly KEV sweep of the estate components
])
def test_an_estate_kev_match_pages_in_the_harness_repo(path, workflow, check, source, monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "1")   # the estate workflows run only in the harness repo
    routes = N.load_routes(path)
    assert N.route_for(kev(check, source), routes, workflow, "schedule") == "page"
    assert N.route_for(kev(check, source), routes, workflow, "workflow_dispatch") == "page"


@pytest.mark.parametrize("path", COPIES, ids=["config", "template"])
@pytest.mark.parametrize("workflow, check, source, kw, want", [
    # The harness repo's own repo workflows still never page (one advisory, one page: the product repo's).
    ("repo-watch", "advisory-watch", "cisa_kev", {}, "teams"),
    ("repo-nightly", "EST-01", "EST-01", {}, "teams"),
    # The producer must ask for the page; a non-KEV estate advisory is Teams (N-7).
    ("estate-watch", "estate-watch", "cisa_kev", {"page": False}, "teams"),
    ("estate-watch", "estate-watch", "nvd", {}, "teams"),
    # The estate workflows page only their own allow-listed ids, not anything that asks.
    ("estate-github", "EST-09", "EST-09", {}, "teams"),
    ("estate-github", "GH-ORG", "GH-ORG", {}, "teams"),
    ("estate-azure", "EST-08", "EST-08", {}, "teams"),
    # A first-run record never reaches a channel, estate or not.
    ("estate-watch", "estate-watch", "cisa_kev", {"status": "BASELINE", "page": False}, "summary"),
])
def test_controls_nothing_else_pages(path, workflow, check, source, kw, want, monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    routes = N.load_routes(path)
    assert N.route_for(kev(check, source, **kw), routes, workflow, "schedule") == want


@pytest.mark.parametrize("path", COPIES, ids=["config", "template"])
def test_a_product_repo_kev_match_still_pages(path, monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "0")
    routes = N.load_routes(path)
    assert N.route_for(kev("advisory-watch", "cisa_kev"), routes, "repo-watch", "schedule") == "page"
    assert N.route_for(kev("EST-01", "EST-01"), routes, "repo-nightly", "schedule") == "page"


@pytest.mark.parametrize("path", COPIES, ids=["config", "template"])
def test_both_alert_route_copies_allow_the_estate_ids(path):
    g = yaml.safe_load(path.read_text())["github"]
    assert {"estate-watch", "EST-01-ESTATE"} <= set(g["page_allowed_checks"])
    assert "EST-01-ESTATE" in set(g["page_allowed_sources"])


def test_the_estate_workflow_list_is_the_registry_s_estate_scope():
    """notify.ESTATE_WORKFLOWS (the workflows exempt from the harness repo's no-page rule) is
    exactly the checks.yml workflow sections with scope: estate, so a new estate workflow cannot be
    added without deciding whether it pages."""
    wfs = yaml.safe_load(CHECKS.read_text())["workflows"]
    assert N.ESTATE_WORKFLOWS == {k for k, v in wfs.items() if v.get("scope") == "estate"}
    assert not N.ESTATE_WORKFLOWS & {k for k, v in wfs.items() if v.get("scope") == "repo"}


def test_an_est01_estate_fail_result_becomes_a_page(monkeypatch):
    """End to end from the result file: EST-01-ESTATE's FAIL (registry page_on_fail) is a page payload
    whose source is its own id, and it routes to page in the harness repo's estate-github run."""
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    reg = P.load_registry(CHECKS)
    cdef = next(c for c in reg.workflows["estate-github"] if c.id == "EST-01-ESTATE")
    assert cdef.page_on_fail
    r = Result(check_id="EST-01-ESTATE", status="FAIL", reason="kev_match_not_recorded_by_watch",
               detail="fortigate-vpn CVE-2018-13379")
    p = N.payload_from_result(r, "FAIL", cdef, "estate-github", None)
    assert p["page"] is True and p["source"] == "EST-01-ESTATE"
    assert N.route_for(p, N.load_routes(COPIES[0]), "estate-github", "schedule") == "page"
