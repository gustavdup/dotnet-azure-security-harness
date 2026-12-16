"""M2 (3.3.0 review): clearing the GH-ACCESS cache must not quietly absorb new access. With the
reviewed marker `baseline_recorded_at` in accepted-access.yml, a lost state is compared with
accepted-access.yml only: unaccepted high entries are FAIL state_lost and stay pending."""
from datetime import date
from pathlib import Path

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
    assert ADMIN_KEY in o.detail and "no saved state for collaborator" in o.detail and "collaborator:auditor:read" in o.detail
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
    assert "no saved state for" in o2.detail
    assert set(keys) <= set(rep_keys)


def test_malformed_state_with_marker_is_state_lost():
    o, _, _ = go(Gh(org_routes()), prev={"version": 1, "categories": "nope"}, accepted=_acc())
    assert (o.status, o.reason) == ("FAIL", "state_lost")


def test_no_marker_keeps_first_run_baseline_and_says_to_commit_the_marker():
    o, _, _ = go(Gh(org_routes()), prev=None, accepted=_acc(marker=None))
    assert (o.status, o.reason) == ("BASELINE", "baseline_recorded")
    assert f"baseline_recorded_at: {TODAY.isoformat()}" in o.detail


def test_with_marker_a_newly_readable_category_is_compared_with_accepted_access_only():
    # The token could not read webhooks before; now it can. With the marker, fail closed.
    _, st, _ = go(Gh(org_routes(**{"/repos/acme/app/hooks?per_page=100": (403, {"message": "no"})})), accepted=_acc(marker=None))
    o, _, _ = go(Gh(org_routes()), prev=st, accepted=_acc())
    assert (o.status, o.reason) == ("FAIL", "state_lost") and "webhook:3:ci.example.net" in o.detail
    # Without the marker the category still records its first baseline, but a saved state exists,
    # so the night is FAIL baseline_marker_missing (3.3.0 final round), never quiet.
    o2, _, _ = go(Gh(org_routes()), prev=st, accepted=_acc(marker=None))
    assert o2.reason == "baseline_marker_missing" and "baseline recorded for webhook" in o2.detail


@pytest.mark.parametrize("bad", ["2026-13-01", "yesterday", "2027-01-01"])
def test_bad_or_future_marker_is_configuration_error(bad):
    o, _, _ = go(Gh(org_routes()), prev=None, accepted=_acc(marker=bad))
    assert (o.status, o.reason) == ("ERROR", "configuration_error")


def test_marker_as_yaml_date():
    assert AC.baseline_marker({"baseline_recorded_at": date(2026, 12, 1)}, TODAY) == date(2026, 12, 1)
    assert AC.baseline_marker({}, TODAY) is None


def test_marker_category_unreadable_on_the_lost_night_then_new_webhook_is_a_finding():
    """Cache cleared on a night the token cannot read webhooks; the next night an attacker webhook
    is there. With the marker, a category with no saved state is never a quiet first baseline."""
    hooks = "/repos/acme/app/hooks?per_page=100"
    _, st, _ = go(Gh(org_routes(**{hooks: (403, {"message": "no"})})), prev=None, accepted=_acc())
    planted = org_routes(**{hooks: (200, [{"id": 66, "name": "web", "active": True, "config": {"url": "https://evil.example.net/h"}}])})
    o, st2, _ = go(Gh(planted), prev=st, accepted=_acc(accepted=[_accept(f["rule"], i) for i, f in enumerate(
        go(Gh(org_routes()), prev=None, accepted=_acc())[0].findings, 1) if not f["rule"].startswith("webhook:")]))
    assert o.status == "FAIL" and "webhook:66:evil.example.net" in o.detail, o.detail
    o3, _, _ = go(Gh(planted), prev=st2, accepted=_acc())
    assert o3.status == "FAIL"


def test_cli_cache_cleared_with_marker_reaches_the_nightly_verdict_as_block(tmp_path, monkeypatch):
    """End to end through the command line and the aggregator: a cleared cache with the marker is
    a blocking row of the nightly (FAIL state_lost); with nothing unaccepted it is ERROR, never a pass."""
    import yaml

    from harnesslib import __main__ as M
    from harnesslib import aggregate as A
    from harnesslib import policy as P
    from harnesslib import result as RS
    from harnesslib.access import CHECK_ID

    root = Path(__file__).resolve().parents[1]
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/app")
    monkeypatch.setattr(M, "RESULTS", tmp_path / "results")
    monkeypatch.setattr(M, "FINDINGS", tmp_path / "findings")
    real_s = M.S
    monkeypatch.setattr(M, "S", lambda name: tmp_path / name if name == "accepted-access.yml" else real_s(name))
    gh = Gh(org_routes())
    monkeypatch.setattr(M, "gh_get_page", lambda p, reader=None: gh(p))
    monkeypatch.setattr(M, "_today", lambda: TODAY)
    (tmp_path / "accepted-access.yml").write_text(yaml.safe_dump(_acc()), encoding="utf-8")
    state = tmp_path / "state" / "GH-ACCESS.json"     # never written: the cache was cleared
    AC.main(["--state", str(state)])
    r = RS.read(RS.path_for(tmp_path / "results", CHECK_ID))
    assert (r.status, r.reason) == ("FAIL", "state_lost") and r.new_findings == 5

    reg = P.load_registry(root / "config" / "checks.yml")
    c = next(x for wf in reg.workflows.values() for x in wf if x.id == CHECK_ID)
    gate = P.load_rollout(root / "config" / "rollout.yml").gate(CHECK_ID)
    assert A._classify(r, c, gate, TODAY, {})[0] == "BLOCK"
    lost_quiet = RS.Result(check_id=CHECK_ID, status="NOT_RUN", reason="state_lost")
    assert A._classify(lost_quiet, c, gate, TODAY, {}) == ("ERROR", "state_lost")
