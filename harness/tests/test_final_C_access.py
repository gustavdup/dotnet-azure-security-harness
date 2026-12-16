"""3.3.0 final round, bucket C: GH-ACCESS needs the reviewed marker from the second night (R1-I2 =
R2-I6, owner decision 4), the harness repo's own marker file, and the reader token's permission list
(R2-D5)."""
from __future__ import annotations

from datetime import date
from pathlib import Path

import yaml

from harnesslib import access as AC
from harnesslib import tokens
from test_access import NO_MARKER, TODAY, Gh, go, org_routes

ROOT = Path(__file__).resolve().parents[2]
MARKED = {"version": 1, "baseline_recorded_at": "2026-12-01", "accepted": []}


def first_night():
    o, st, _ = go(Gh(org_routes()), accepted=NO_MARKER)
    assert (o.status, o.reason) == ("BASELINE", "baseline_recorded")
    return st


def test_second_night_without_marker_fails_with_the_line_to_commit():
    st = first_night()
    o, st2, _ = go(Gh(org_routes()), prev=st, accepted=NO_MARKER, today=date(2026, 12, 16))
    assert (o.status, o.reason) == ("FAIL", "baseline_marker_missing")
    assert o.new_findings == 1 and o.findings[0]["rule"] == "baseline_marker_missing"
    assert "baseline_recorded_at: 2026-12-16" in o.detail
    # Every night until it is committed, then PASS.
    o3, _, _ = go(Gh(org_routes()), prev=st2, accepted=NO_MARKER, today=date(2026, 12, 17))
    assert o3.reason == "baseline_marker_missing"
    o4, _, _ = go(Gh(org_routes()), prev=st2, accepted=MARKED, today=date(2026, 12, 17))
    assert o4.status == "PASS"


def test_empty_accepted_file_without_marker_is_the_same():
    st = first_night()
    o, _, _ = go(Gh(org_routes()), prev=st, accepted={"version": 1, "accepted": []})
    assert o.reason == "baseline_marker_missing"


def test_cache_deleted_before_the_marker_is_red_the_next_night():
    """The M2 attack on a repo that never committed the marker: delete the cache, add an admin. The
    night after the quiet re-baseline is red, not PASS for ever."""
    first_night()
    routes = org_routes()
    routes["/repos/acme/app/collaborators?affiliation=all&per_page=100"] = (
        200, routes["/repos/acme/app/collaborators?affiliation=all&per_page=100"][1] + [{"login": "mallory", "role_name": "admin"}])
    o, st, _ = go(Gh(routes), prev=None, accepted=NO_MARKER)          # cache gone: a new baseline
    assert o.status == "BASELINE" and "collaborator:mallory:admin" in o.detail
    o2, _, _ = go(Gh(routes), prev=st, accepted=NO_MARKER)
    assert o2.status == "FAIL" and o2.reason == "baseline_marker_missing"


def test_drift_without_marker_names_both():
    st = first_night()
    routes = org_routes()
    routes["/repos/acme/app/keys?per_page=100"] = (200, [{"id": 9, "title": "ci", "read_only": False}])
    o, _, _ = go(Gh(routes), prev=st, accepted=NO_MARKER)
    assert (o.status, o.reason) == ("FAIL", "access_drift")
    assert "deploy_key:9:write" in o.detail and "baseline_recorded_at" in o.detail


def test_first_night_is_still_baseline():
    o, _, _ = go(Gh(org_routes()), accepted=NO_MARKER)
    assert o.status == "BASELINE"


def test_harness_repo_has_its_own_marker_and_the_default_has_none():
    own = yaml.safe_load((ROOT / ".harness" / "accepted-access.yml").read_text())
    real_today = date.today()
    assert AC.baseline_marker(own, real_today) is not None
    AC.load_accepted(own, real_today)                # valid
    default = yaml.safe_load((ROOT / "harness" / "config" / "accepted-access.yml").read_text())
    assert AC.baseline_marker(default, TODAY) is None
    template = yaml.safe_load((ROOT / "harness" / "templates" / "settings" / "accepted-access.yml").read_text())
    assert AC.baseline_marker(template, TODAY) is None


def test_reader_token_permission_list():
    for perm in ("Administration", "Metadata", "Contents", "Webhooks", "Variables", "Environments", "Actions",
                 "Issues", "Code scanning alerts", "Secret scanning alerts", "Dependabot alerts"):
        assert perm in tokens.READER_PERMISSIONS
        assert perm in AC.TOKEN_HELP
        assert perm in tokens.rejected_message("BASELINE_TOKEN")
