"""3.3.1 group W: an advisory-watch alert that had nowhere to go (W1, T2; owner decision 11) and
routes a setting may not send to page (AZ-1)."""
import pytest

from harnesslib import notify as N
from harnesslib import policy as P

from test_final_D_notify import AZ, TEAMS, Poster, go, kev


def teams_fail(**kw):
    """A critical internet-facing advisory that does not page (N-9): routed teams."""
    base = dict(check_id="advisory-watch", source="msrc", severity="critical", status="FAIL", confidence="high",
                title="dotnet-runtime: CVE-2026-9", summary="critical internet-facing", component_id="dotnet-runtime",
                advisory_id="CVE-2026-9", url=None, run_url=None, dedup_key="advisory-watch:msrc:CVE-2026-9:dotnet-runtime",
                page=False, timestamp="2026-12-14T00:00:00Z")
    return N.AWP.make(**{**base, **kw})


@pytest.fixture
def routes(config_dir, monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "0")
    return N.load_routes(config_dir / "alert-routes.yml")


# --------------------------------------------------------------------------- W1 / T2


def test_watch_teams_alert_with_no_channel_is_a_final_failure(tmp_path, routes):
    assert N.route_for(teams_fail(), routes, "advisory-watch", "schedule") == "teams"
    r = go(tmp_path, routes, [teams_fail()], 1, env={})
    assert r.exit_code == 2 and r.unsent_alerts == 1 and r.unsent_pages == 0
    assert any(d.channel == "teams" and d.outcome == "failed" and "nowhere to go" in d.error for d in r.deliveries)
    assert "nowhere to go 1" in r.summary(1)
    # The watch did not save its state, so it sends the same match again: still red.
    assert go(tmp_path, routes, [teams_fail()], 2, env={}).exit_code == 2


def test_watch_gate_does_not_save_the_state(tmp_path, routes):
    """End to end with the workflow's own gate script: notify 2 -> save=false, so the match stays unseen."""
    from test_final_D_workflows import watch_gate
    code = go(tmp_path, routes, [teams_fail()], 1, env={}).exit_code
    assert watch_gate(tmp_path, WATCH_EXIT="0", NOTIFY=str(code), AZ_TOKEN="off")["save"] == "false"


def test_watch_on_a_pull_request_is_not_counted(tmp_path, routes):
    st = N.NotifyState(tmp_path / "state.json")
    assert N.notify([teams_fail()], routes, "advisory-watch", "pull_request", tmp_path / "a", st, env={}).exit_code == 0


def test_template_routes_send_it_to_teams_too(tmp_path, monkeypatch):
    from pathlib import Path
    monkeypatch.setenv("HARNESS_CENTRAL", "0")
    routes = N.load_routes(Path(__file__).resolve().parents[1] / "templates" / "settings" / "alert-routes.yml")
    assert go(tmp_path, routes, [teams_fail()], 1, env={}).exit_code == 2


@pytest.mark.parametrize("workflow, event", [("nightly-estate", "schedule"), ("pr-gate", "push"), ("pr-gate", "pull_request")])
def test_other_workflows_keep_exit_0_with_no_channel(tmp_path, routes, workflow, event):
    p = teams_fail(check_id="EST-02", source="EST-02", dedup_key=f"{workflow}:EST-02")
    st = N.NotifyState(tmp_path / "state.json")
    r = N.notify([p], routes, workflow, event, tmp_path / "a", st, env={})
    assert r.exit_code == 0 and r.unsent_alerts == 0


def test_watch_teams_alert_that_one_channel_took_is_green(tmp_path, routes):
    assert go(tmp_path / "t", routes, [teams_fail()], 1, env={"TEAMS_WEBHOOK_URL": TEAMS}).exit_code == 0
    assert go(tmp_path / "a", routes, [teams_fail()], 1, env=AZ).exit_code == 0
    # Delivered once, then Teams goes away: the repeat is folded to summary, nothing is owed.
    assert go(tmp_path / "t", routes, [teams_fail()], 2, env={}).exit_code == 0


def test_watch_teams_post_waiting_for_retry_is_not_counted(tmp_path, routes):
    """A configured Teams that failed once keeps the retry queue (max_attempts) path."""
    r = go(tmp_path, routes, [teams_fail()], 1, env={"TEAMS_WEBHOOK_URL": TEAMS}, teams=Poster(500))
    assert r.exit_code == 0 and r.pending == 1 and r.unsent_alerts == 0


def test_watch_notices_and_status_rows_are_not_counted(tmp_path, routes):
    notice = teams_fail(status="ERROR", severity="high", dedup_key="advisory-watch:cisa_kev:notice:error-streak-x:1")
    status = teams_fail(status="PASS", severity="info", dedup_key="advisory-watch:cisa_kev:status:1")
    assert go(tmp_path, routes, [notice, status], 1, env={}).exit_code == 0


def test_harness_repo_kev_is_not_a_page_but_still_needs_a_channel(tmp_path, config_dir, monkeypatch):
    """The harness repo's own watch never pages (route teams): with no channel it is red, not a page."""
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    routes = N.load_routes(config_dir / "alert-routes.yml")
    r = go(tmp_path, routes, [kev()], 1, env={})
    assert r.unsent_pages == 0 and r.unsent_alerts == 1 and r.exit_code == 2
    assert go(tmp_path / "t", routes, [kev()], 1, env={"TEAMS_WEBHOOK_URL": TEAMS}).exit_code == 0


# --------------------------------------------------------------------------- AZ-1


@pytest.mark.parametrize("edit", [
    ("  error_route: teams", "  error_route: page"),
    ("  pass_route: summary", "  pass_route: page"),
    ("      push: teams", "      push: page"),
    ("    critical: teams", "    critical: page"),
])
def test_page_is_refused_outside_the_allow_list(config_dir, edit):
    f = config_dir / "alert-routes.yml"
    text = f.read_text(encoding="utf-8")
    assert text.count(edit[0]) == 1, edit[0]
    f.write_text(text.replace(edit[0], edit[1]), encoding="utf-8")
    with pytest.raises(P.PolicyError, match="may not be page"):
        N.load_routes(f)


def test_page_is_refused_in_a_new_severity_or_workflow_key(config_dir):
    import yaml
    f = config_dir / "alert-routes.yml"
    data = yaml.safe_load(f.read_text(encoding="utf-8"))
    for g in ({"severity_route": {"medium": "page"}}, {"workflow_route": {"nightly-estate": {"schedule": "page"}}}):
        d = {**data, "github": {**data["github"], **g}}
        f.write_text(yaml.safe_dump(d), encoding="utf-8")
        with pytest.raises(P.PolicyError, match="may not be page"):
            N.load_routes(f)
