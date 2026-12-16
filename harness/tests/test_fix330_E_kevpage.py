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


def test_real_routes_page_it_and_a_repeat_does_not(fixtures, tmp_path, monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "0")   # a product repo
    routes = N.load_routes(ROUTES)
    p = E.kev_alert_pages(_report(fixtures))[0]
    assert N.route_for(p, routes, "nightly-estate", "schedule") == "page"
    st = N.NotifyState(tmp_path / "state.json")
    r1 = N.notify([p], routes, "nightly-estate", "schedule", tmp_path / "a1", st, env={})
    st.save()
    p2 = E.kev_alert_pages(_report(fixtures))[0]   # next night: same key and summary
    r2 = N.notify([p2], routes, "nightly-estate", "schedule", tmp_path / "a2", N.NotifyState(tmp_path / "state.json"), env={})
    assert [e["route"] for e in r1.envelopes] == ["page"] and [e["route"] for e in r2.envelopes] == ["summary"]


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
