"""D5 (3.3.0 review): an app Dependabot alert whose CVE is in KEV pages (source dependabot-kev) the
first night EST-07 sees it, not only when it is two days overdue; later nights do not page again."""
import json
from datetime import timedelta
from pathlib import Path

from harnesslib import estate as E
from harnesslib import notify as N  # puts the vendored advisory_watch on the path

from advisory_watch import payload as AWP  # noqa: E402

from test_estate import DETECTED, _est07

ROUTES = Path(__file__).resolve().parents[1] / "config" / "alert-routes.yml"
KEV = {"vulnerabilities": [{"cveID": "CVE-2024-4068", "dueDate": "2027-02-01"}]}


def _report(fixtures, **kw):
    rep = {}
    _est07(fixtures, DETECTED + timedelta(hours=15), report=rep, kev=KEV, **kw)
    return rep


def test_first_night_kev_alert_gives_one_valid_page(fixtures):
    pages = E.kev_alert_pages(_report(fixtures))
    assert len(pages) == 1
    p = pages[0]
    AWP.validate(p)
    assert p["page"] and p["source"] == "dependabot-kev" and p["check_id"] == "EST-07" and p["status"] == "FAIL"
    assert p["dedup_key"].startswith("EST-07:dependabot-kev:") and "CVE-2024-4068" in p["summary"]


def test_suppressed_or_non_kev_alerts_do_not_page(fixtures):
    rep = _report(fixtures)
    ghsa = next(r["ghsa"] for r in rep["dependabot_alerts"] if r["kev"])
    assert E.kev_alert_pages(_report(fixtures, suppressed={ghsa})) == []
    rep2 = {}
    _est07(fixtures, DETECTED + timedelta(hours=15), report=rep2, kev={"vulnerabilities": []})
    assert E.kev_alert_pages(rep2) == []


TEAMS = "https://prod-00.westeurope.logic.azure.com/workflows/x/triggers/manual/paths/invoke?sig=TEST"
AZ = {"AZURE_MONITOR_DCR_ENDPOINT": "https://dce.example", "AZURE_MONITOR_DCR_ID": "d", "AZURE_MONITOR_TOKEN": "t",
      "HARNESS_AZURE_SCHEMA": "3"}


def _night(tmp_path, n, routes, env, azure_code=204):
    rows = []

    def azure(url, body, headers=None):
        rows.extend(body)
        return azure_code
    p = E.kev_alert_pages(_report(fixtures_dir()))[0]   # every night: same key and summary
    r = N.notify([p], routes, "nightly-estate", "schedule", tmp_path / f"a{n}", N.NotifyState(tmp_path / "state.json"),
                 env=env, teams_poster=lambda *a, **k: 200, azure_poster=azure)
    return r, [x for x in rows if x.get("RecordType") == "alert"]


def fixtures_dir():
    return Path(__file__).resolve().parent / "fixtures"


def test_real_routes_page_it_and_a_delivered_repeat_does_not(tmp_path, monkeypatch):
    """3.3.0 final review T2: the repeat is folded only after a channel took the page."""
    monkeypatch.setenv("HARNESS_CENTRAL", "0")   # a product repo
    routes = N.load_routes(ROUTES)
    assert N.route_for(E.kev_alert_pages(_report(fixtures_dir()))[0], routes, "nightly-estate", "schedule") == "page"
    r1, rows1 = _night(tmp_path, 1, routes, {"TEAMS_WEBHOOK_URL": TEAMS, **AZ})
    r2, rows2 = _night(tmp_path, 2, routes, {"TEAMS_WEBHOOK_URL": TEAMS, **AZ})
    assert [e["route"] for e in r1.envelopes] == ["page"] and [x["route"] for x in rows1] == ["page"]
    assert [e["route"] for e in r2.envelopes] == ["summary"] and [x["route"] for x in rows2] == ["summary"]


def test_a_page_azure_refused_pages_the_next_night(tmp_path, monkeypatch):
    """R3-1 = F4-1 for EST-07: night 1 Azure 503, night 2 Azure 204 holds the page row."""
    monkeypatch.setenv("HARNESS_CENTRAL", "0")
    routes = N.load_routes(ROUTES)
    r1, _ = _night(tmp_path, 1, routes, {"TEAMS_WEBHOOK_URL": TEAMS, **AZ}, azure_code=503)
    r2, rows2 = _night(tmp_path, 2, routes, {"TEAMS_WEBHOOK_URL": TEAMS, **AZ})
    assert r1.exit_code == 2 and [x["route"] for x in rows2] == ["page"] and r2.exit_code == 0


def test_a_page_with_no_channel_is_red_and_sent_once_a_channel_exists(tmp_path, monkeypatch):
    """Owner decision 7: a page that reached no channel keeps the run red; it is not folded away."""
    monkeypatch.setenv("HARNESS_CENTRAL", "0")
    routes = N.load_routes(ROUTES)
    r1, _ = _night(tmp_path, 1, routes, {})
    r2, rows2 = _night(tmp_path, 2, routes, AZ)
    assert r1.exit_code == 2 and r1.unsent_pages == 1 and [x["route"] for x in rows2] == ["page"]


def test_cli_writes_pages_and_nightly_passes_them_to_notify():
    wf = (Path(__file__).resolve().parents[2] / ".github/workflows/nightly-estate.yml").read_text()
    assert "--pages-out harness-out/archive/est07-kev-pages.jsonl" in wf
    assert 'nightly-estate "harness-out/archive/verdict.json" "harness-out/archive/est07-kev-pages.jsonl"' in wf


def test_every_page_source_has_a_producer():
    """Every page_allowed_sources entry is built somewhere in the code (D5: dependabot-kev was not)."""
    routes = N.load_routes(ROUTES)
    root = Path(__file__).resolve().parents[1]
    code = "".join(p.read_text(encoding="utf-8") for p in list((root / "lib").rglob("*.py")) + list((root / "github").rglob("*.py"))
                   if "tests" not in p.parts)
    for src in routes.page_allowed_sources:
        assert (f'source="{src}"' in code or f'feed_id = "{src}"' in code or f'"{src}"' in code), src
    assert 'source="dependabot-kev"' in code
