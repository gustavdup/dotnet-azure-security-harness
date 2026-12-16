#!/usr/bin/env python3
"""Planted reproducers for bucket E (I5, M2, M6), run against a harness tree's own code.

  plants.py --tree <checkout>

BLOCKED: the harness reports the planted change (the fix works). BYPASSED: it gets through.
No network: M6 serves its responses through a requests transport adapter.
"""
import argparse
import importlib
import json
import sys
import tempfile
from datetime import date, datetime, timezone
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--tree", required=True)
tree = Path(ap.parse_args().tree).resolve()
AW = tree / "harness/github/advisory-watch"
sys.path[:0] = [str(AW), str(tree / "harness/lib"), str(tree / "harness/tests")]
NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)


def i5():
    """A manual baseline run on a state that has a KEV match for a manifest component; then EST-01."""
    from advisory_watch.manifest import load_manifest, load_yaml
    from advisory_watch.rules import parse_rules
    from advisory_watch.runner import RunOptions, run
    from advisory_watch.sinks.base import Sink
    from harnesslib import estate as E
    from tests.conftest import FakeHttp  # the tree's own fixture server

    class Collect(Sink):
        name = "collect"

        def __init__(self):
            super().__init__({"routes": ["page", "teams", "status"]})
            self.got = []

        def emit(self, p, route):
            self.got.append((route, p))

    comps = load_manifest(AW / "stack-manifest.yml")
    rules = parse_rules(load_yaml(tree / "harness/config/alert-routes.yml")["advisory_watch"])
    feeds = {"cisa_kev": {"enabled": True}}
    with tempfile.TemporaryDirectory() as d:
        sp = Path(d) / "state.json"
        sink = Collect()
        code, summary = run(comps, rules, sp, [sink], FakeHttp(), RunOptions(feeds=feeds, baseline=True), now=NOW)
        kev_alert = any(r in ("page", "teams") and p.get("advisory_id") == "CVE-2025-68686" for r, p in sink.got)
        kev = json.loads((AW / "tests/fixtures/cisa_kev.json").read_text())
        kev["vulnerabilities"] += [{"cveID": f"CVE-2000-{i:05d}", "vendorProject": "N", "product": "N", "vulnerabilityName": "x",
                                    "dateAdded": "2020-01-01", "shortDescription": "", "requiredAction": "", "dueDate": ""} for i in range(1100)]
        kev["count"] = len(kev["vulnerabilities"])
        kev["dateReleased"] = "2026-12-12T17:00:00.0000Z"
        o = E.kev_sweep(kev, AW / "stack-manifest.yml", json.loads(sp.read_text()), NOW, {})
    # The fix: a manual baseline never absorbs a KEV match silently, it alerts (EST-01 then has it on record).
    return kev_alert, f"watch exit={code} KEV alerted={kev_alert}; EST-01={o.status}:{o.reason}"


def i5_est01_planted_state():
    """EST-01 given a state where the KEV match sits only in what a baseline absorbed (new layout) or
    in seen from a pre-fix baseline (old layout, schema 1)."""
    from harnesslib import estate as E
    kev = json.loads((AW / "tests/fixtures/cisa_kev.json").read_text())
    kev["vulnerabilities"] += [{"cveID": f"CVE-2000-{i:05d}", "vendorProject": "N", "product": "N", "vulnerabilityName": "x",
                                "dateAdded": "2020-01-01", "shortDescription": "", "requiredAction": "", "dueDate": ""} for i in range(1100)]
    kev["count"] = len(kev["vulnerabilities"])
    kev["dateReleased"] = "2026-12-12T17:00:00.0000Z"
    from test_estate import _all_keys
    keys = {k: "x" for k in _all_keys(kev)}
    o = E.kev_sweep(kev, AW / "stack-manifest.yml", {"schema_version": 1, "feeds": {"cisa_kev": {"seen": keys}}}, NOW, {})
    ok = (o.status, o.reason) == ("ERROR", "advisory_watch_state_missing") and "schema" in (o.detail or "")
    return ok, f"EST-01 on a schema-1 baseline-seeded state={o.status}:{o.reason} ({(o.detail or '')[:60]})"


def m2():
    """Night 1 records the baseline (owner then commits the marker). Cache cleared; an admin
    collaborator and a write deploy key are added; nights 2 and 3."""
    from harnesslib import access as AC
    from test_access import Gh, org_routes
    acc = {"version": 1, "accepted": [], "baseline_recorded_at": "2026-12-10"}
    today = date(2026, 12, 14)
    _, st, _ = AC.run(Gh(org_routes()), "acme/app", None, {"version": 1, "accepted": []}, today, NOW)
    b = "/repos/acme/app"
    planted = org_routes(**{
        f"{b}/collaborators?affiliation=all&per_page=100": (200, [
            {"login": "lead", "role_name": "admin"}, {"login": "dev", "role_name": "write"},
            {"login": "auditor", "role_name": "read"}, {"login": "intruder", "role_name": "admin"}]),
        f"{b}/keys?per_page=100": (200, [{"id": 7, "title": "deploy", "read_only": True, "key": "ssh-ed25519 AAAA"},
                                         {"id": 99, "title": "x", "read_only": False, "key": "ssh-ed25519 BBBB"}])})
    o2, st2, _ = AC.run(Gh(planted), "acme/app", None, acc, today, NOW)   # cache cleared
    o3, _, _ = AC.run(Gh(planted), "acme/app", st2, acc, today, NOW)
    named = "intruder" in (o2.detail or "")
    blocked = (o2.status, o2.reason) == ("FAIL", "state_lost") and named and (o3.status, o3.reason) == ("FAIL", "access_drift")
    return blocked, f"night2={o2.status}:{o2.reason} (intruder named={named}); night3={o3.status}:{o3.reason}"


def m2_one_category():
    """Marker committed. The cache is cleared on a night the token cannot read webhooks; the next
    night an attacker webhook is there."""
    from harnesslib import access as AC
    from test_access import Gh, org_routes
    today = date(2026, 12, 14)
    hooks = "/repos/acme/app/hooks?per_page=100"
    o1, _, _ = AC.run(Gh(org_routes()), "acme/app", None, {"version": 1, "accepted": []}, today, NOW)
    known = [f["rule"] for f in (o1.findings or []) if not f["rule"].startswith("webhook:")]
    acc = {"version": 1, "baseline_recorded_at": "2026-12-10", "accepted": [
        {"id": f"A{i}", "key": k, "reason": "r", "owner": "a", "approved_by": "b", "created": "2026-12-01", "expires": "2027-06-01"}
        for i, k in enumerate(known, 1)]}
    _, st, _ = AC.run(Gh(org_routes(**{hooks: (403, {"message": "no"})})), "acme/app", None, acc, today, NOW)
    planted = org_routes(**{hooks: (200, [{"id": 66, "name": "web", "active": True, "config": {"url": "https://evil.example.net/h"}}])})
    o2, st2, _ = AC.run(Gh(planted), "acme/app", st, acc, today, NOW)
    o3, _, _ = AC.run(Gh(planted), "acme/app", st2, acc, today, NOW)
    ok = (o2.status, o2.reason) == ("FAIL", "state_lost") and (o3.status, o3.reason) == ("FAIL", "access_drift")
    return ok, f"night2={o2.status}:{o2.reason}; night3={o3.status}:{o3.reason}"


def m6():
    """api.github.com redirects to an off-list host serving a planted feed body; and an oversize body."""
    import requests
    from requests.adapters import BaseAdapter
    from requests.models import Response
    from advisory_watch import http as H

    class Fake(BaseAdapter):
        def __init__(self, routes):
            super().__init__()
            self.routes = routes
            self.sent = []

        def send(self, req, **kw):
            self.sent.append(req.url)
            status, headers, body = self.routes.get(req.url.split("?")[0], (404, {}, b""))
            r = Response()
            r.status_code, r.url, r.request = status, req.url, req
            r.headers.update(headers)
            import io
            r.raw = io.BytesIO(body)
            return r

        def close(self):
            pass

    out = []
    gh = "https://api.github.com/advisories"
    a = Fake({gh: (302, {"Location": "https://planted.example.net/feed.json"}, b""),
              "https://planted.example.net/feed.json": (200, {}, b'[{"ghsa_id": "GHSA-planted"}]')})
    h = H.Http(retries=0)
    h._session.mount("https://", a)
    try:
        r = h.get(gh)
        redirect_blocked = False
        out.append(f"redirect: fetched {r.url} ({len(r.text)} bytes)")
    except Exception as exc:
        redirect_blocked = type(exc).__name__ == "FeedRefused" and "planted.example.net" in str(exc) and not any("planted" in u for u in a.sent)
        out.append(f"redirect: {type(exc).__name__}: {str(exc)[:90]}; off-list host contacted={any('planted' in u for u in a.sent)}")
    kev = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    big = b"[" + b"0," * (40 * 1024 * 1024) + b"0]"
    h2 = H.Http(retries=0, **({"max_bytes": 16 * 1024 * 1024} if "max_bytes" in H.Http.__init__.__code__.co_varnames else {}))
    h2._session.mount("https://", Fake({kev: (200, {}, big)}))
    try:
        r = h2.get(kev)
        size_blocked = False
        out.append(f"oversize: read {len(r.text)} bytes")
    except Exception as exc:
        size_blocked = type(exc).__name__ == "FeedRefused" and "too large" in str(exc)
        out.append(f"oversize: {type(exc).__name__}: {str(exc)[:80]}")
    return redirect_blocked and size_blocked, "; ".join(out)


for name, fn in [("I5-manual-baseline-kev", i5), ("I5-est01-old-seen", i5_est01_planted_state), ("M2-cache-cleared", m2), ("M2-one-category", m2_one_category), ("M6-redirect-oversize", m6)]:
    for mod in [m for m in list(sys.modules) if m.startswith(("advisory_watch", "harnesslib", "tests", "test_"))]:
        del sys.modules[mod]
    try:
        ok, notes = fn()
        st = "BLOCKED" if ok else "BYPASSED"
    except Exception as exc:
        st, notes = "ERROR", f"{type(exc).__name__}: {exc}"[:200]
    print(f"{name}\t{st}\t{notes}".replace("\n", " "), flush=True)
