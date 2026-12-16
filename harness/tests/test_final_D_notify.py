"""3.3.0 final review, bucket D: notify delivery per channel (R3-1 = F4-1, R3-5, R3-12, R3-13, R3-18)
and a page that reached no channel (F4-5, owner decision 7)."""
from datetime import datetime, timedelta, timezone

import pytest

from harnesslib import notify as N
from harnesslib import policy as P

TEAMS = "https://prod-00.westeurope.logic.azure.com/workflows/x/triggers/manual/paths/invoke?sig=TEST"
AZ = {"AZURE_MONITOR_DCR_ENDPOINT": "https://dce.example", "AZURE_MONITOR_DCR_ID": "dcr-1",
      "AZURE_MONITOR_TOKEN": "t", "HARNESS_AZURE_SCHEMA": "3"}


@pytest.fixture
def routes(config_dir, monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "0")   # a product repo: KEV pages
    return N.load_routes(config_dir / "alert-routes.yml")


def kev(**kw):
    base = dict(check_id="advisory-watch", source="cisa_kev", severity="critical", status="FAIL", confidence="high",
                title="fw: KEV", summary="KEV match on the firewall.", component_id="fortigate-vpn", advisory_id="CVE-2025-1",
                url=None, run_url=None, dedup_key="advisory-watch:cisa_kev:CVE-2025-1:fortigate-vpn", page=True,
                timestamp="2026-12-14T00:00:00Z")
    return N.AWP.make(**{**base, **kw})


def fail(**kw):
    base = dict(check_id="EST-02", source="EST-02", severity="high", status="FAIL", confidence="high", title="t",
                summary="s", component_id=None, advisory_id=None, url=None, run_url=None,
                dedup_key="nightly-estate:EST-02", page=False, timestamp="2026-12-14T00:00:00Z")
    return N.AWP.make(**{**base, **kw})


class Poster:
    """Answers a fixed list of HTTP statuses (the last one repeats) and records what was posted."""

    def __init__(self, *codes):
        self.codes, self.got = list(codes), []

    def __call__(self, url, body, headers=None):
        self.got.append(body)
        return self.codes.pop(0) if len(self.codes) > 1 else self.codes[0]

    def page_rows(self):
        return [r for batch in self.got for r in batch if r.get("RecordType") == "alert" and r.get("route") == "page"]


def go(tmp_path, routes, payloads, n, env=None, teams=None, azure=None, workflow="advisory-watch", now=None):
    st = N.NotifyState(tmp_path / "state.json")
    kw = {"now": now} if now else {}
    return N.notify(payloads, routes, workflow, "schedule", tmp_path / f"a{n}", st, env=env if env is not None else {},
                    teams_poster=teams or Poster(200), azure_poster=azure or Poster(204), **kw)


# --------------------------------------------------------------------------- R3-1 = F4-1


def test_azure_refused_page_is_paged_again_on_the_next_run(tmp_path, routes):
    """F4-1 B: run 1 Teams 200, Azure 500; run 2 Azure 204 must hold an alert row with route page."""
    t1, a1 = Poster(200), Poster(500)
    r1 = go(tmp_path, routes, [kev()], 1, env={"TEAMS_WEBHOOK_URL": TEAMS, **AZ}, teams=t1, azure=a1)
    assert r1.exit_code == 2 and len(t1.got) == 1
    t2, a2 = Poster(200), Poster(204)
    r2 = go(tmp_path, routes, [kev()], 2, env={"TEAMS_WEBHOOK_URL": TEAMS, **AZ}, teams=t2, azure=a2)
    assert r2.exit_code == 0
    assert len(a2.page_rows()) == 1, "the page never reached the W-6 rule"
    assert t2.got == [], "Teams already took this finding: no second card"


def test_page_without_an_azure_token_is_paged_once_azure_is_back(tmp_path, routes):
    """F4-1 A: azure/login failed, notify ran without a token; the next run with a token pages."""
    go(tmp_path, routes, [kev()], 1, env={"TEAMS_WEBHOOK_URL": TEAMS})
    a2 = Poster(204)
    go(tmp_path, routes, [kev()], 2, env={"TEAMS_WEBHOOK_URL": TEAMS, **AZ}, azure=a2)
    assert len(a2.page_rows()) == 1
    a3 = Poster(204)
    go(tmp_path, routes, [kev()], 3, env={"TEAMS_WEBHOOK_URL": TEAMS, **AZ}, azure=a3)
    assert a3.page_rows() == [], "Azure took it: a repeat is summary"


def test_upgrade_order_schema_2_then_3_pages_once(tmp_path, routes):
    """F4-1 C / R3-1 point 4: callers on 3.3.0 before setup.sh sets schema 3, then schema 3."""
    r1 = go(tmp_path, routes, [kev()], 1, env={**AZ, "HARNESS_AZURE_SCHEMA": "2"})
    assert r1.exit_code == 2
    a2 = Poster(204)
    go(tmp_path, routes, [kev()], 2, env=AZ, azure=a2)
    a3 = Poster(204)
    go(tmp_path, routes, [kev()], 3, env=AZ, azure=a3)
    assert len(a2.page_rows()) == 1 and a3.page_rows() == []


def test_teams_failing_max_attempts_then_recovering_posts_the_card(tmp_path, routes):
    """R3-1 point 2: Teams 500 on three runs, then 200. The card is posted; the runs from the third
    failure on are red, never green with the alert lost."""
    env = {"TEAMS_WEBHOOK_URL": TEAMS}
    p = fail(severity="high")
    codes = []
    for n in range(1, 5):
        codes.append(go(tmp_path, routes, [p], n, env=env, teams=Poster(500), workflow="nightly-estate").exit_code)
    assert codes == [0, 0, 2, 2]
    t5 = Poster(200)
    r5 = go(tmp_path, routes, [p], 5, env=env, teams=t5, workflow="nightly-estate")
    assert len(t5.got) == 1 and r5.exit_code == 0
    t6 = Poster(200)
    go(tmp_path, routes, [p], 6, env=env, teams=t6, workflow="nightly-estate")
    assert t6.got == [], "delivered: a repeat is summary"


def test_watch_match_pending_in_teams_is_retried_without_the_watch(tmp_path, routes):
    """The watch saves its state while a Teams post is only pending; notify keeps it until posted."""
    env = {"TEAMS_WEBHOOK_URL": TEAMS}
    p = kev(page=False, source="msrc", severity="high", dedup_key="advisory-watch:msrc:CVE-1:fw")
    go(tmp_path, routes, [p], 1, env=env, teams=Poster(500))
    for n in (2, 3, 4):
        go(tmp_path, routes, [], n, env=env, teams=Poster(500))
    t5 = Poster(200)
    go(tmp_path, routes, [], 5, env=env, teams=t5)
    assert len(t5.got) == 1


def test_pending_resolved_keeps_its_state(tmp_path, routes):
    """R3-1 point 3: a [RESOLVED] post that fails once is retried as RESOLVED, not dropped."""
    env = {"TEAMS_WEBHOOK_URL": TEAMS}
    go(tmp_path, routes, [fail()], 1, env=env, workflow="nightly-estate")
    go(tmp_path, routes, [fail(status="PASS", severity="info")], 2, env=env, teams=Poster(500), workflow="nightly-estate")
    t3 = Poster(200)
    r3 = go(tmp_path, routes, [], 3, env=env, teams=t3, workflow="nightly-estate")
    assert len(t3.got) == 1 and "[RESOLVED]" in str(t3.got[0])
    assert [e["state"] for e in r3.envelopes] == ["Resolved"]


def test_pending_teams_retry_is_not_paged_again_in_azure(tmp_path, routes):
    """R3-5: Teams down, Azure up. The retry goes to Teams only: one page row in all."""
    env = {"TEAMS_WEBHOOK_URL": TEAMS, **AZ}
    a1, a2 = Poster(204), Poster(204)
    go(tmp_path, routes, [kev()], 1, env=env, teams=Poster(500), azure=a1)
    go(tmp_path, routes, [], 2, env=env, teams=Poster(200), azure=a2)
    assert len(a1.page_rows()) == 1 and a2.page_rows() == []


def test_same_key_pending_and_fresh_is_sent_once(tmp_path, routes):
    """The nightly sends EST-07 pages every night: a pending key that comes again is one send."""
    env = {"TEAMS_WEBHOOK_URL": TEAMS, **AZ}
    go(tmp_path, routes, [kev()], 1, env=env, teams=Poster(500), azure=Poster(500))
    t2, a2 = Poster(200), Poster(204)
    r2 = go(tmp_path, routes, [kev()], 2, env=env, teams=t2, azure=a2)
    assert len(t2.got) == 1 and len(a2.page_rows()) == 1 and len(r2.envelopes) == 1


def test_delivered_page_repeat_is_summary_on_both_channels(tmp_path, routes):
    """Control: delivered once on both channels, a repeat posts nothing and pages nothing."""
    env = {"TEAMS_WEBHOOK_URL": TEAMS, **AZ}
    a1 = Poster(204)
    go(tmp_path, routes, [kev()], 1, env=env, azure=a1)
    t2, a2 = Poster(200), Poster(204)
    r2 = go(tmp_path, routes, [kev()], 2, env=env, teams=t2, azure=a2)
    assert len(a1.page_rows()) == 1 and a2.page_rows() == [] and t2.got == []
    assert [e["route"] for e in r2.envelopes] == ["summary"] and r2.exit_code == 0


def test_changed_finding_is_sent_again(tmp_path, routes):
    env = {"TEAMS_WEBHOOK_URL": TEAMS}
    go(tmp_path, routes, [fail()], 1, env=env, workflow="nightly-estate")
    t2 = Poster(200)
    go(tmp_path, routes, [fail(summary="a different finding")], 2, env=env, teams=t2, workflow="nightly-estate")
    assert len(t2.got) == 1


# --------------------------------------------------------------------------- F4-5 / decision 7


def test_page_that_reached_no_channel_is_a_final_failure(tmp_path, routes):
    r = go(tmp_path, routes, [kev()], 1, env={})
    assert r.exit_code == 2 and r.unsent_pages == 1
    assert any(d.channel == "page" and d.outcome == "failed" for d in r.deliveries)
    assert "reached no channel 1" in r.summary(1)
    # Still undelivered on the next run: still red.
    assert go(tmp_path, routes, [kev()], 2, env={}).exit_code == 2


def test_page_that_one_channel_took_is_not_a_failure(tmp_path, routes):
    assert go(tmp_path, routes, [kev()], 1, env={"TEAMS_WEBHOOK_URL": TEAMS}).exit_code == 0
    assert go(tmp_path / "az", routes, [kev()], 1, env=AZ).exit_code == 0


def test_page_with_teams_pending_and_no_azure_is_red(tmp_path, routes):
    r = go(tmp_path, routes, [kev()], 1, env={"TEAMS_WEBHOOK_URL": TEAMS}, teams=Poster(500))
    assert r.exit_code == 2 and r.unsent_pages == 1


def test_teams_route_with_no_channel_stays_green(tmp_path, routes):
    assert go(tmp_path, routes, [fail()], 1, env={}, workflow="nightly-estate").exit_code == 0


def test_harness_repo_kev_is_not_a_page(tmp_path, config_dir, monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    routes = N.load_routes(config_dir / "alert-routes.yml")
    # Not a page. With no channel it is still red (3.3.1, W1): test_fix331_W_notify.py.
    assert go(tmp_path, routes, [kev()], 1, env={}).unsent_pages == 0


# --------------------------------------------------------------------------- R3-12


@pytest.mark.parametrize("edit", [
    ("  error_route: teams", "  error_route: team"),
    ("  pass_route: summary", "  pass_route: Summary"),
    ("      push: teams", "      push: Teams"),
    ("      pull_request: summary", "      pull_request: nowhere"),
    ("    critical: teams", "    critical: page2"),
    ("    max_attempts: 3", "    max_attempts: 0"),
    ("    max_attempts: 3", "    max_attempts: three"),
    ("    max_attempts: 3", "    max_attempts: true"),
])
def test_every_route_value_and_max_attempts_is_checked(config_dir, edit):
    f = config_dir / "alert-routes.yml"
    text = f.read_text(encoding="utf-8")
    assert text.count(edit[0]) == 1, edit[0]
    f.write_text(text.replace(edit[0], edit[1]), encoding="utf-8")
    with pytest.raises(P.PolicyError):
        N.load_routes(f)


def test_shipped_routes_load(config_dir):
    from pathlib import Path
    N.load_routes(config_dir / "alert-routes.yml")
    N.load_routes(Path(__file__).resolve().parents[1] / "templates" / "settings" / "alert-routes.yml")


# --------------------------------------------------------------------------- R3-13


def test_status_records_are_result_rows_and_never_open(tmp_path, routes):
    st_p = kev(page=False, status="ERROR", severity="medium", source="msrc", dedup_key="advisory-watch:msrc:status:123")
    a = Poster(204)
    r = go(tmp_path, routes, [st_p], 1, env=AZ, azure=a)
    assert [e["RecordType"] for e in r.envelopes] == ["result"] and r.envelopes[0]["state"] == ""
    assert N.NotifyState(tmp_path / "state.json").data["open"] == {}


def test_open_alerts_not_sent_for_long_are_pruned_by_last_seen(tmp_path, routes):
    t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    go(tmp_path, routes, [kev(dedup_key="advisory-watch:cisa_kev:CVE-OLD:fw")], 1, env={"TEAMS_WEBHOOK_URL": TEAMS}, now=t0)
    # The nightly alert is sent every run, so it stays however old it is.
    for n, days in enumerate((30, 60, 89, 120), start=2):
        go(tmp_path, routes, [fail()], n, env={"TEAMS_WEBHOOK_URL": TEAMS}, workflow="nightly-estate", now=t0 + timedelta(days=days))
    left = N.NotifyState(tmp_path / "state.json").data["open"]
    assert "nightly-estate:EST-02" in left and "advisory-watch:cisa_kev:CVE-OLD:fw" not in left
    assert left["nightly-estate:EST-02"]["since"] == "2026-12-14T00:00:00Z"


# --------------------------------------------------------------------------- R3-18


def test_a_bad_payload_does_not_stop_the_others(tmp_path, routes):
    bad = {**fail(dedup_key="x:bad"), "status": "MAYBE"}
    t = Poster(200)
    r = go(tmp_path, routes, [fail(dedup_key="x:1"), bad, fail(dedup_key="x:2")], 1, env={"TEAMS_WEBHOOK_URL": TEAMS},
           teams=t, workflow="nightly-estate")
    assert len(t.got) == 2 and r.exit_code == 2
    assert any(d.dedup_key == "x:bad" and d.outcome == "failed" for d in r.deliveries)
    assert (tmp_path / "state.json").exists()


def test_teams_and_azure_exclude_the_same_events(tmp_path, routes):
    for ev in ("pull_request", "pull_request_target"):
        t, a = Poster(200), Poster(204)
        st = N.NotifyState(tmp_path / f"{ev}.json")
        N.notify([fail()], routes, "nightly-estate", ev, tmp_path / ev, st, env={"TEAMS_WEBHOOK_URL": TEAMS, **AZ},
                 teams_poster=t, azure_poster=a)
        assert t.got == [] and a.got == [], ev
    assert set(N.PR_EVENTS) == {"pull_request", "pull_request_target"}


def test_watch_notices_go_to_teams_but_never_stay_open(tmp_path, routes):
    """R3-13: the error-streak, state-reset and baseline notices hold the run id; nothing resolves them."""
    notice = kev(page=False, status="ERROR", severity="high", source="msrc",
                 dedup_key="advisory-watch:msrc:notice:error-streak-never:77")
    t = Poster(200)
    r = go(tmp_path, routes, [notice], 1, env={"TEAMS_WEBHOOK_URL": TEAMS}, teams=t)
    assert len(t.got) == 1 and r.envelopes[0]["RecordType"] == "alert" and r.envelopes[0]["state"] == ""
    assert N.NotifyState(tmp_path / "state.json").data["open"] == {}


def test_a_new_page_is_not_held_back_by_a_teams_backlog(tmp_path, routes):
    """Pending retries over the per-run post cap never push a new page to pending."""
    env = {"TEAMS_WEBHOOK_URL": TEAMS}
    backlog = [fail(dedup_key=f"nightly-estate:X{i}", summary=f"s{i}") for i in range(25)]
    go(tmp_path, routes, backlog, 1, env=env, teams=Poster(500), workflow="nightly-estate")
    t = Poster(200)
    r = go(tmp_path, routes, [kev()], 2, env=env, teams=t)
    assert "[PAGE]" in str(t.got[0]) and r.unsent_pages == 0
