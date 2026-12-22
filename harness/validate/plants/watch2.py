#!/usr/bin/env python3
"""Planted reproducers for bucket E's second PR (I9 I10 I11 I13 M16 M17 M18 M32 D5), run against
a harness tree's own code.

  plants2.py --tree <checkout> [--data <tree with the branch's fixtures>]

BLOCKED: the harness catches the planted condition. BYPASSED: it gets through. A feature the old
tree does not have at all (no tracking, no page producer) is BYPASSED. No network.
"""
import argparse
import json
import re
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

ap = argparse.ArgumentParser()
ap.add_argument("--tree", required=True)
ap.add_argument("--data", default="", help="tree with the fixtures (default: --tree)")
args = ap.parse_args()
tree = Path(args.tree).resolve()
DATA = Path(args.data or args.tree).resolve() / "harness/github/advisory-watch/tests/fixtures"
HDATA = Path(args.data or args.tree).resolve() / "harness/tests/fixtures"
AW = tree / "harness/github/advisory-watch"
sys.path[:0] = [str(AW), str(tree / "harness/lib"), str(tree / "harness/tests")]
NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)


def _pad_kev(vulns):
    pad = [{"cveID": f"CVE-2000-{i:05d}", "vendorProject": "NoSuchVendor", "product": "NoSuchProduct", "vulnerabilityName": "x",
            "dateAdded": "2020-01-01", "shortDescription": "", "requiredAction": "", "dueDate": ""} for i in range(1100)]
    v = list(vulns) + pad
    return {"title": "KEV", "catalogVersion": "1", "dateReleased": "2026-12-13T17:00:00.0000Z", "count": len(v), "vulnerabilities": v}


def i9():
    wf = yaml.safe_load((tree / ".github/workflows/repo-watch.yml").read_text())
    steps = wf["jobs"]["watch"]["steps"]
    save = next(s for s in steps if s.get("name") == "Save watch state")
    notify = next(s for s in steps if s.get("id") == "notify")
    runs = notify.get("if") == "always()"
    if "steps.notify.outputs.code == '0'" in str(save.get("if")):
        return runs, f"save-state if={save.get('if')!r}; notify if={notify.get('if')!r}"
    # 3.3.0 final: one step decides (steps.<id>.outputs.save). Run that step's own script with each
    # notify exit code: the state may be saved only after notify exit 0.
    m = re.search(r"steps\.([\w-]+)\.outputs\.save == 'true'", str(save.get("if")))
    gate = next((s for s in steps if m and s.get("id") == m.group(1)), None)
    if gate is None:
        return False, f"save-state if={save.get('if')!r}: no step decides it"
    import os
    import subprocess
    saved = {}
    with tempfile.TemporaryDirectory() as d:
        for code in ("0", "1", "2", "3", ""):
            out = Path(d) / f"out{code or 'unset'}"
            env = {**{k: v for k, v in os.environ.items() if k.startswith(("PATH", "HOME"))},
                   "NOTIFY": code, "AZ_TOKEN": "off", "WATCH_EXIT": "0", "GITHUB_OUTPUT": str(out)}
            subprocess.run(["bash", "-e", "-c", gate["run"]], env=env, capture_output=True, text=True)
            saved[code or "unset"] = "save=true" in (out.read_text() if out.exists() else "")
    ok = runs and saved.get("0") and not any(v for k, v in saved.items() if k != "0")
    return ok, f"state saved after notify exit {saved}; notify if={notify.get('if')!r}"


def i10():
    from advisory_watch.feeds import REGISTRY
    from advisory_watch.feeds.base import FetchContext
    from advisory_watch.manifest import load_manifest
    from advisory_watch.matching import match_all
    from tests.conftest import FakeHttp
    comps = load_manifest(AW / "stack-manifest.yml")
    url = "https://filestore.fortinet.com/fortiguard/psirt/csaf_path-confusion-vulnerability-in-gui_fg-ir-26-280.json"
    revised = (DATA / "fortinet_csaf_26_288.json").read_text()   # the revision now lists FortiOS
    cache = {}

    def fetch(http, now):
        return REGISTRY["fortinet_psirt"]().fetch(FetchContext(http=http, components=comps, cache=cache, options={}, now=now))
    fetch(FakeHttp(), NOW)
    res = fetch(FakeHttp({url: revised}), NOW + timedelta(hours=25))
    a = next(x for x in res.advisories if x.advisory_id == "FG-IR-26-280")
    hit = [m for m in match_all([a], comps) if m.component.id == "fortigate-vpn" and m.confidence == "high"]
    return bool(hit), f"revised FG-IR-26-280 matched fortigate-vpn={bool(hit)}"


def i11_spelling():
    from advisory_watch.feeds import REGISTRY
    from advisory_watch.feeds.base import FetchContext
    from advisory_watch.manifest import load_manifest
    from advisory_watch.matching import match_all
    from tests.conftest import FakeHttp
    comps = load_manifest(AW / "stack-manifest.yml")
    kev = _pad_kev([{"cveID": "CVE-2023-38180", "vendorProject": "Microsoft", "product": ".NET Core and Visual Studio",
                     "vulnerabilityName": "x", "dateAdded": "2023-08-09", "shortDescription": "s", "requiredAction": "a", "dueDate": "2023-08-30"}])
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    res = REGISTRY["cisa_kev"]().fetch(FetchContext(http=FakeHttp({url: json.dumps(kev)}), components=comps, cache={}, options={}, now=NOW))
    a = next(x for x in res.advisories if x.advisory_id == "CVE-2023-38180")
    hit = [m for m in match_all([a], comps) if m.component.id == "dotnet-runtime" and m.confidence == "high"]
    return bool(hit), f"KEV '.NET Core and Visual Studio' matched dotnet-runtime={bool(hit)}"


def i11_zero_matches():
    from harnesslib import estate as E
    o = E.kev_sweep(_pad_kev([]), AW / "stack-manifest.yml", {"schema_version": 2, "feeds": {"cisa_kev": {"seen": {}}}}, NOW, {})
    # Exactly the canary branch (3.3.1 T1): no other reason exists for "no KEV match at all".
    return (o.status, o.reason) == ("ERROR", "kev_canary_not_matched"), f"EST-01 on a catalogue with no match for the manifest={o.status}:{o.reason} {o.passed}/{o.total}"


def m16():
    from advisory_watch.versions import VersionError, ranges_overlap
    try:
        r = ranges_overlap("10.0.0-rc.1", "< 10.0.0")
    except VersionError as exc:
        return True, f"pre-release vs '< 10.0.0': not evaluated ({exc})"[:120]
    return r is True, f"pre-release 10.0.0-rc.1 vs '< 10.0.0' -> {r}"


def m17():
    from advisory_watch.feeds import REGISTRY
    from advisory_watch.feeds.base import FetchContext
    from advisory_watch.manifest import load_manifest
    from tests.conftest import FakeHttp
    comps = load_manifest(AW / "stack-manifest.yml")
    doc = json.loads((DATA / "msrc_cvrf_2026_dec.json").read_text())
    del doc["Vulnerability"]
    try:
        res = REGISTRY["msrc"]().fetch(FetchContext(http=FakeHttp({"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec": json.dumps(doc)}),
                                                    components=comps, cache={}, options={}, now=NOW))
        return False, f"MSRC document without Vulnerability read as {len(res.advisories)} advisories"
    except Exception as exc:   # only the feed's own refusal naming the missing list counts
        ok = type(exc).__name__ == "FeedError" and "Vulnerability" in str(exc)
        return ok, f"{type(exc).__name__}: {exc}"[:120]


def m18():
    import copy
    from advisory_watch.manifest import load_manifest, load_yaml
    from advisory_watch.rules import parse_rules
    from advisory_watch.runner import RunOptions, run
    from advisory_watch.sinks.base import Sink
    from tests.conftest import FakeHttp

    class Null(Sink):
        name = "null"

        def __init__(self):
            super().__init__({"routes": ["page", "teams", "status"]})

        def emit(self, p, route):
            pass

    class Rec(FakeHttp):
        def get(self, url, params=None, headers=None):
            if "api.github.com/advisories" in url:
                self.params = getattr(self, "params", []) + [dict(params or {})]
            return super().get(url, params, headers)
    comps = load_manifest(AW / "stack-manifest.yml")
    rules = parse_rules(load_yaml(tree / "harness/config/alert-routes.yml")["advisory_watch"])
    before = copy.deepcopy(comps)
    rt = next(c for c in before if c.id == "dotnet-runtime")
    rt.packages = rt.packages[:1]
    feeds = {"github_advisories": {"enabled": True}}
    with tempfile.TemporaryDirectory() as d:
        sp = Path(d) / "state.json"
        run(before, rules, sp, [Null()], Rec(), RunOptions(feeds=feeds), now=NOW)
        h = Rec()
        run(comps, rules, sp, [Null()], h, RunOptions(feeds=feeds), now=NOW + timedelta(hours=1))
    windowed = any("updated" in p for p in getattr(h, "params", []) if p)
    return not windowed, f"after a manifest change GHSA was queried with the lookback window={windowed}"


def m32_est07():
    from harnesslib import estate as E
    alerts = json.loads((HDATA / "est07-dependabot-alerts.json").read_text())
    gql = lambda q, v: (200, {"data": {"repository": {"vulnerabilityAlerts": {"pageInfo": {"hasNextPage": False}, "nodes": []}}}})  # noqa: E731
    o = E.github_alerts(lambda p: (200, alerts) if "dependabot" in p else (200, []), "o/r", {}, datetime(2026, 12, 16, 12, tzinfo=timezone.utc),
                        {}, set(), gh_graphql=gql, kev_json=None)
    return (o.status, o.reason) == ("ERROR", "kev_join_unavailable"), f"EST-07 with open alerts and no KEV catalogue={o.status}:{o.reason}"


def m32_est05():
    from harnesslib import estate as E
    # 3.4.0 (D21): EST-05 runs in the harness repo; each app names its product repo, listed in `repos`.
    cfg = {"enabled": True, "apps": [{"name": "web", "resource_group": "rg", "repo": "o/r"}]}
    sha = "ab" * 32

    def az(a):   # the runtime is readable and the package hash matches: only expected_runtime is unset
        return {"linuxFxVersion": "DOTNETCORE|6.0"} if a[1] == "config" else {"tags": {"harness-package-sha256": sha}}
    o = E.deployed_runtime(cfg, az, lambda p: (200, [{"payload": {"package_sha256": sha}}]), ["o/r"], True)
    return (o.status, o.reason) == ("ERROR", "expected_runtime_missing"), f"EST-05 with no expected_runtime (runtime DOTNETCORE|6.0)={o.status}:{o.reason} {o.passed}/{o.total}"


def i13():
    from advisory_watch.manifest import load_manifest, load_yaml
    from advisory_watch.rules import parse_rules
    from advisory_watch.runner import RunOptions, run
    from advisory_watch.sinks.base import Sink
    from tests.conftest import FakeHttp

    class Null(Sink):
        name = "null"

        def __init__(self):
            super().__init__({"routes": ["page", "teams", "status"]})

        def emit(self, p, route):
            pass
    comps = load_manifest(AW / "stack-manifest.yml")
    rules = parse_rules(load_yaml(tree / "harness/config/alert-routes.yml")["advisory_watch"])
    with tempfile.TemporaryDirectory() as d:
        sp, items = Path(d) / "state.json", Path(d) / "items.json"
        try:
            o1 = RunOptions(feeds={"github_advisories": {"enabled": True}}, open_items_file=items)
        except TypeError:
            return False, "no open-item tracking: a critical internet-facing match is sent once and never escalates"
        run(comps, rules, sp, [Null()], FakeHttp(), o1, now=NOW)
        # 25 h later the advisory is out of the window (only KEV read): still open and past due?
        run(comps, rules, sp, [Null()], FakeHttp(), RunOptions(feeds={"cisa_kev": {"enabled": True}}, open_items_file=items),
            now=NOW + timedelta(hours=25))
        got = [i for i in json.loads(items.read_text())["items"] if i["advisory_id"] == "GHSA-xgmw-vgg5-rr4v"]
    ok = bool(got) and got[0]["state"] == "Open" and got[0]["due"] == "2026-12-15T12:00:00Z"
    return ok, f"undecided N-9 match after 25 h: {got[0]['state'] if got else 'gone'} due={got[0]['due'] if got else None}"


def d5():
    import os
    from harnesslib import estate as E
    from harnesslib import notify as N
    if not hasattr(E, "kev_alert_pages"):
        return False, "no producer for source dependabot-kev: a KEV-listed Dependabot alert pages only when 2 days overdue"
    os.environ["HARNESS_CENTRAL"] = "0"
    rep = {"dependabot_alerts": [{"number": 7, "kev": True, "suppressed": False, "package": "minimatch", "ecosystem": "npm",
                                  "ghsa": "GHSA-x", "cves": ["CVE-2024-4068"], "due": "2026-12-18", "url": None}]}
    pages = E.kev_alert_pages(rep)
    route = N.route_for(pages[0], N.load_routes(tree / "harness/config/alert-routes.yml"), "repo-nightly", "schedule") if pages else None
    return route == "page", f"KEV-listed Dependabot alert, first night: {len(pages)} payload(s), route={route}"


for name, fn in [("I9-save-state-after-notify", i9), ("I10-fortinet-revised", i10), ("I11-kev-spelling", i11_spelling),
                 ("I11-est01-zero-matches", i11_zero_matches), ("M16-prerelease-range", m16), ("M17-msrc-no-vulns", m17),
                 ("M18-manifest-change", m18), ("M32-est07-kev-unread", m32_est07), ("M32-est05-no-expected", m32_est05),
                 ("I13-undecided-escalates", i13), ("D5-dependabot-kev-page", d5)]:
    for mod in [m for m in list(sys.modules) if m.startswith(("advisory_watch", "harnesslib", "tests", "test_"))]:
        del sys.modules[mod]
    try:
        ok, notes = fn()
        st = "BLOCKED" if ok else "BYPASSED"
    except Exception as exc:
        st, notes = "ERROR", f"{type(exc).__name__}: {exc}"[:200]
    print(f"{name}\t{st}\t{notes}".replace("\n", " "), flush=True)
