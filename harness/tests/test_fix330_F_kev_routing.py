"""3.3.0 review, bucket F (part 2), D5: routing accepts EST-07's KEV page (source dependabot-kev)
and nothing wider. Both copies of alert-routes.yml allow it."""
from pathlib import Path

import pytest

from harnesslib import notify as N
from test_notify import pay

ROOT = Path(__file__).resolve().parents[1]
COPIES = [ROOT / "config" / "alert-routes.yml", ROOT / "templates" / "settings" / "alert-routes.yml"]


@pytest.mark.parametrize("path", COPIES, ids=["config", "template"])
@pytest.mark.parametrize("check, source, page, want", [
    ("EST-07", "dependabot-kev", True, "page"),         # D5: an app Dependabot alert whose CVE is in KEV
    ("EST-07", "dependabot", True, "teams"),            # EST-07 without KEV never pages
    ("EST-07", "dependabot-kev", False, "teams"),       # the producer must ask for the page
    ("EST-02", "dependabot-kev", True, "teams"),        # the source alone does not page
    ("EST-03", "dependabot-kev", True, "teams"),
])
def test_est07_kev_page_routes_to_page_only(path, check, source, page, want, monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "0")   # a product repo (the harness repo itself never pages)
    routes = N.load_routes(path)
    p = pay(check_id=check, source=source, page=page, severity="critical", status="FAIL", confidence="high",
            dedup_key=f"{check}:{source}:1")
    assert N.route_for(p, routes, "nightly-estate", "schedule") == want
