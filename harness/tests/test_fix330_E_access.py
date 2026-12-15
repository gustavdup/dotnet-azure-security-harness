"""M2 (3.3.0 review): clearing the GH-ACCESS cache must not quietly absorb new access. With the
reviewed marker `baseline_recorded_at` in accepted-access.yml, a lost state is compared with
accepted-access.yml only: unaccepted high entries are FAIL state_lost and stay pending."""
from datetime import date

import pytest

from harnesslib import access as AC
from test_access import TODAY, Gh, go, org_routes

ADMIN_KEY = "collaborator:lead:admin"


def _acc(marker="2026-12-01", accepted=()):
    d = {"version": 1, "accepted": [dict(a) for a in accepted]}
    if marker is not None:
        d["baseline_recorded_at"] = marker
    return d


def _accept(key, n=1):
    return {"id": f"ACC-{n}", "key": key, "reason": "known", "owner": "a", "approved_by": "b",
            "created": "2026-12-01", "expires": "2027-06-01"}


def test_lost_state_with_marker_fails_for_unaccepted_high_entries():
    o, st, rep = go(Gh(org_routes()), prev=None, accepted=_acc())
    assert (o.status, o.reason) == ("FAIL", "state_lost")
    # high entries: admin, write collaborator, team push, webhook, app (the read deploy key and the
    # read collaborator are warn: taken into the new baseline and listed)
    assert o.new_findings == 5
    assert ADMIN_KEY in o.detail and "saved state lost" in o.detail and "collaborator:auditor:read" in o.detail
    assert rep["state_lost"] and rep["baseline_marker"] == "2026-12-01"
    # They stay pending: the next night (state restored) still fails.
    o2, _, _ = go(Gh(org_routes()), prev=st, accepted=_acc())
    assert (o2.status, o2.reason) == ("FAIL", "access_drift") and o2.new_findings == 5
    assert "pending since" in o2.detail


def test_lost_state_with_marker_and_everything_accepted_is_not_a_quiet_pass():
    keys = ["collaborator:lead:admin", "collaborator:dev:write", "team:devs:write", "webhook:3:ci.example.net"]
    o, st, _ = go(Gh(org_routes()), prev=None, accepted=_acc())
    rep_keys = [f["rule"] for f in o.findings]
    accepted = [_accept(k, i) for i, k in enumerate(rep_keys, 1)]
    o2, _, _ = go(Gh(org_routes()), prev=None, accepted=_acc(accepted=accepted))
    assert (o2.status, o2.reason) == ("NOT_RUN", "state_lost")
    assert "saved state lost" in o2.detail
    assert set(keys) <= set(rep_keys)


def test_malformed_state_with_marker_is_state_lost():
    o, _, _ = go(Gh(org_routes()), prev={"version": 1, "categories": "nope"}, accepted=_acc())
    assert (o.status, o.reason) == ("FAIL", "state_lost")


def test_no_marker_keeps_first_run_baseline_and_says_to_commit_the_marker():
    o, _, _ = go(Gh(org_routes()), prev=None, accepted=_acc(marker=None))
    assert (o.status, o.reason) == ("NOT_RUN", "baseline_recorded")
    assert f"baseline_recorded_at: {TODAY.isoformat()}" in o.detail


def test_category_new_to_a_valid_state_is_a_first_baseline_not_state_lost():
    # The token could not read webhooks before; now it can. Not a lost state.
    o0, st, _ = go(Gh(org_routes(**{"/repos/acme/app/hooks?per_page=100": (403, {"message": "no"})})), accepted=_acc(marker=None))
    o, _, _ = go(Gh(org_routes()), prev=st, accepted=_acc())
    assert o.reason == "baseline_recorded" and "baseline recorded for webhook" in o.detail


@pytest.mark.parametrize("bad", ["2026-13-01", "yesterday", "2027-01-01"])
def test_bad_or_future_marker_is_configuration_error(bad):
    o, _, _ = go(Gh(org_routes()), prev=None, accepted=_acc(marker=bad))
    assert (o.status, o.reason) == ("INFRA", "configuration_error")


def test_marker_as_yaml_date():
    assert AC.baseline_marker({"baseline_recorded_at": date(2026, 12, 1)}, TODAY) == date(2026, 12, 1)
    assert AC.baseline_marker({}, TODAY) is None
