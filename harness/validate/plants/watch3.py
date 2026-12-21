#!/usr/bin/env python3
"""Planted reproducers for the 3.3.1 nightly estate fixes (group C) and the watch's escalation clock
(W2), run against a harness tree's own code.

  watch3.py --tree <checkout>

Each plant names the exact outcome and reason the fix produces (3.3.1 T1): BLOCKED only when the
harness reports the planted case that way, BYPASSED when it passes it or reports it for another
reason. Controls print OK only when the same check passes the clean case. No network.
"""
import argparse
import inspect
import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

ap = argparse.ArgumentParser()
ap.add_argument("--tree", required=True)
tree = Path(ap.parse_args().tree).resolve()
AW = tree / "harness/github/advisory-watch"
HDATA = tree / "harness/tests/fixtures"
sys.path[:0] = [str(AW), str(tree / "harness/lib"), str(tree / "harness/tests")]
NOW = datetime(2026, 12, 16, 3, 0, tzinfo=timezone.utc)


def _ts(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _router(routes):
    def get(path):
        for key, ans in routes.items():
            if key in path:
                return ans
        return 200, []
    return get


def _alerts(get, tiers=None, suppressed=(), gh_pages=None):
    """EST-07 with the keyword arguments the tree's github_alerts takes (an older tree is judged on
    the same planted alerts, not refused for a keyword it does not know)."""
    from harnesslib import estate as E
    kw = {"kev_json": {"vulnerabilities": []}, "kev_min_entries": 0, "gh_pages": gh_pages}
    have = inspect.signature(E.github_alerts).parameters
    return E.github_alerts(get, "o/r", tiers or {}, NOW, {}, set(suppressed), **{k: v for k, v in kw.items() if k in have})


def _dependabot(n, sev="critical", state="open", **extra):
    a = {"number": n, "state": state, "created_at": _ts(NOW - timedelta(days=2)), "updated_at": _ts(NOW - timedelta(days=1)),
         "security_advisory": {"severity": sev, "ghsa_id": "GHSA-aaaa-bbbb-cccc"},
         "security_vulnerability": {"severity": sev, "first_patched_version": {"identifier": "4.17.21"}},
         "dependency": {"package": {"name": "lodash", "ecosystem": "npm"}, "manifest_path": "web/package-lock.json"}}
    a.update(extra)
    return a


def _dismissed_get():
    gone = _dependabot(9, state="dismissed", dismissed_at=_ts(NOW - timedelta(days=1)), dismissed_by={"login": "some-admin"},
                       dismissed_reason="tolerable_risk", dismissed_comment="free text")
    return _router({"state=dismissed": (200, [gone]), "dependabot/alerts?state=open": (200, [])})


def est07_dismissed():
    """R2-331-2: a critical Dependabot alert dismissed yesterday, no suppression: EST-07 was PASS."""
    o = _alerts(_dismissed_get())
    ok = (o.status, o.reason) == ("FAIL", "alert_dismissed_without_suppression") and "some-admin" in (o.detail or "")
    return ok, f"EST-07 {o.status}:{o.reason}"


def control_est07_dismissed_suppressed():
    o = _alerts(_dismissed_get(), suppressed={"GHSA-aaaa-bbbb-cccc"})
    return o.status == "PASS", f"EST-07 with a live suppression {o.status}:{o.reason}"


def _secret_get(resolution):
    sec = {"number": 4, "state": "resolved", "resolution": resolution, "resolved_at": _ts(NOW - timedelta(days=2)),
           "resolved_by": {"login": "dev1"}, "secret_type": "azure_storage_account_key"}
    return _router({"secret-scanning/alerts?state=resolved": (200, [sec]), "secret-scanning/alerts?state=open": (200, [])})


def est07_secret_resolved():
    """R2-331-2: a secret scanning alert resolved as used_in_tests (the key was never revoked)."""
    o = _alerts(_secret_get("used_in_tests"), tiers={"secret_protection": True})
    ok = (o.status, o.reason) == ("FAIL", "alert_dismissed_without_suppression") and "used_in_tests" in (o.detail or "")
    return ok, f"EST-07 {o.status}:{o.reason}"


def control_est07_secret_revoked():
    o = _alerts(_secret_get("revoked"), tiers={"secret_protection": True})
    return o.status == "PASS", f"EST-07 resolved as revoked {o.status}:{o.reason}"


def est07_codescan_page2():
    """R2-331-3: 100 note alerts on page 1, a 45-day-old high one on page 2."""
    old, new = _ts(NOW - timedelta(days=45)), _ts(NOW - timedelta(days=1))
    page1 = [{"number": i, "created_at": new, "rule": {"id": "r", "security_severity_level": "note"}} for i in range(100)]
    page2 = [{"number": 500, "created_at": old, "rule": {"id": "cs/xss", "security_severity_level": "high"}}]

    def pages(path):
        if path.endswith("page=2"):
            return 200, page2, None
        if "code-scanning/alerts?state=open" in path:
            return 200, page1, "/repos/o/r/code-scanning/alerts?page=2"
        return 200, [], None

    def get(path):   # a reader that only ever sees the first page
        return (200, page1) if "code-scanning/alerts?state=open" in path else (200, [])
    o = _alerts(get, tiers={"code_security": True}, gh_pages=pages)
    ok = (o.status, o.reason) == ("FAIL", "open_security_alerts") and "#500" in (o.detail or "")
    return ok, f"EST-07 {o.status}:{o.reason}"


def aw_heartbeat_branch():
    """R2-331-7: the newest watch success is a manual run on a feature branch; the default branch's
    last scheduled success is 30 hours old."""
    import os
    from harnesslib import estate as E
    os.environ["HARNESS_CENTRAL"] = "0"
    fresh, stale = _ts(NOW - timedelta(hours=1)), _ts(NOW - timedelta(hours=30))
    runs = [{"head_branch": "feature/x", "event": "workflow_dispatch", "updated_at": fresh, "created_at": fresh, "conclusion": "success"},
            {"head_branch": "main", "event": "schedule", "updated_at": stale, "created_at": stale, "conclusion": "success"}]

    def get(path):
        if path == "/repos/o/r":
            return 200, {"default_branch": "main"}
        want = [r for r in runs if "branch=main" not in path or r["head_branch"] == "main"]
        return 200, {"workflow_runs": want}
    o = E.watch_heartbeat(get, "o/r", NOW, {})
    return (o.status, o.reason) == ("FAIL", "watch_missed_runs"), f"AW-HEARTBEAT {o.status}:{o.reason}"


def _currency_repo(d, props, csproj='<Project Sdk="Microsoft.NET.Sdk"></Project>'):
    (d / "global.json").write_text('{"sdk": {"version": "10.0.405"}}')
    (d / "src").mkdir()
    (d / "src/App.csproj").write_text(csproj)
    if props is not None:
        (d / "Directory.Build.props").write_text(props)
    return d


def _meta(url):
    name = "releases-index.json" if url.endswith("releases-index.json") else "releases-10.0.json"
    return json.loads((HDATA / name).read_text())


def est02_props_tfm():
    """R2-331-8: TFM net6.0 only in Directory.Build.props, SDK pinned to 10.0: EST-02 passed on the pin."""
    from harnesslib import dotnet_currency as D
    with tempfile.TemporaryDirectory() as d:
        o = D.run(_currency_repo(Path(d), "<Project><PropertyGroup><TargetFramework>net6.0</TargetFramework></PropertyGroup></Project>"),
                  _meta, NOW.date())
    ok = (o.status, o.reason) == ("FAIL", "runtime_behind") and "net6.0" in (o.detail or "")
    return ok, f"EST-02 {o.status}:{o.reason}"


def est02_tfm_unresolved():
    """R2-331-8: no target framework readable anywhere: never a pass on the SDK pin alone."""
    from harnesslib import dotnet_currency as D
    with tempfile.TemporaryDirectory() as d:
        o = D.run(_currency_repo(Path(d), None), _meta, NOW.date())
    return (o.status, o.reason) == ("ERROR", "tfm_unresolved"), f"EST-02 {o.status}:{o.reason}"


def automerge_any_source():
    """R2-331-9: the required "Final verdict" check accepts any source (no app, or app 0)."""
    from harnesslib import updates as U
    data = yaml.safe_load((tree / "harness/config/updates.yml").read_text())
    data["jobs"]["nuget"]["auto_merge"] = "patch"
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "updates.yml"
        p.write_text(yaml.safe_dump(data))
        cfg = U.load_updates(p)
    directory = data["jobs"]["nuget"]["directories"][0]
    got = []
    for app in (None, 0):
        def gh(path, app=app):
            if "/rules/branches/" in path:
                c = {"context": "Final verdict"} if app is None else {"context": "Final verdict", "integration_id": app}
                return 200, [{"type": "required_status_checks", "parameters": {"required_status_checks": [c]}}]
            return 404, None
        dec = U.decide(cfg, "dependabot[bot]", "nuget", directory, "version-update:semver-patch", U.required_checks(gh, "o/r", "main"))
        got.append((app, dec.allow, dec.reason))
    ok = all(not allow and "not bound to GitHub Actions" in why for _, allow, why in got)
    return ok, "; ".join(f"app {a}: {'merges' if al else 'refused'} ({w[:60]})" for a, al, w in got)


def _est04(approved_dir, new_text, old_text):
    from harnesslib import estate as E
    from test_estate import OLD_CFG   # noqa: F401  (the same backup text as the EST-04 tests)
    t = NOW - timedelta(hours=1)

    class Src:
        def latest_two(self):
            return [("b2", t, new_text), ("b1", t - timedelta(days=1), old_text)]
    keys = E.approved_change_keys(approved_dir, NOW.date())
    cfg = {"enabled": True, "storage_account": "sa", "watched_sections": ["system admin"], "max_age_hours": 26}
    return E.fortigate_diff(cfg, Src(), NOW, keys, True)


def est04_approved_self():
    """Item 6: an approved-change record approved by its own owner approved the new admin."""
    from test_estate import OLD_CFG
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "self.yml").write_text("section: system admin\nreason: new admin\nowner: alice\napproved_by: alice\n"
                                         "created: 2026-12-10\nexpires: 2027-01-10\n")
        changed = OLD_CFG.replace('edit "admin"', 'edit "admin2"')
        o = _est04(Path(d), changed, OLD_CFG)
        same = _est04(Path(d), OLD_CFG, OLD_CFG)
    ok = o.status == "FAIL" and "self.yml" in (o.detail or "") and (same.status, same.reason) == ("ERROR", "approved_change_invalid")
    return ok, f"changed: EST-04 {o.status}:{o.reason}; unchanged: {same.status}:{same.reason}"


def w2_due_fixed():
    """W2: delivery keeps failing, so every run restores the same older state.json. The escalation
    due must stay where the first run put it, and be past after 28 hours."""
    from advisory_watch.manifest import load_manifest, load_yaml
    from advisory_watch.rules import parse_rules
    from advisory_watch.runner import RunOptions, run
    from advisory_watch.sinks.base import Sink
    from tests.conftest import NOW as AW_NOW, FakeHttp

    class Null(Sink):
        name = "null"

        def __init__(self):
            super().__init__({"routes": ["page", "teams", "status"]})

        def emit(self, p, route):
            pass
    comps = load_manifest(AW / "stack-manifest.yml")
    rules = parse_rules(load_yaml(tree / "harness/config/alert-routes.yml")["advisory_watch"])
    dues = []
    with tempfile.TemporaryDirectory() as d:
        sp, items = Path(d) / "state.json", Path(d) / "items.json"
        run(comps, rules, sp, [Null()], FakeHttp(), RunOptions(feeds={"cisa_kev": {"enabled": True}}), now=AW_NOW - timedelta(hours=4))
        saved = sp.read_text()
        for h in (0, 4, 8, 28):
            sp.write_text(saved)   # the cache keeps the older state: nothing was saved since
            run(comps, rules, sp, [Null()], FakeHttp(), RunOptions(feeds={"github_advisories": {"enabled": True}}, open_items_file=items),
                now=AW_NOW + timedelta(hours=h))
            got = [i for i in json.loads(items.read_text())["items"] if i["advisory_id"] == "GHSA-xgmw-vgg5-rr4v"]
            dues.append(got[0]["due"] if got else None)
    last = _ts(AW_NOW + timedelta(hours=28))
    ok = len(set(dues)) == 1 and dues[0] is not None and dues[0] < last
    return ok, f"due on each run: {dues}"


def _k2_entra_cvrf(cve, title, product, desc):
    return {"ProductTree": {"FullProductName": [{"ProductID": "1", "Value": product}]},
            "Vulnerability": [{"CVE": cve, "Title": {"Value": title},
                               "Notes": [{"Type": 2, "Title": "Description", "Value": f"<p>{desc}</p>"}],
                               "ProductStatuses": [{"Type": 3, "ProductID": ["1"]}],
                               "Threats": [{"Type": 3, "Description": {"Value": "Critical"}, "ProductID": ["1"]}]}]}


def k2_sssd_not_entra():
    """K2 (alert review item 4): an MSRC advisory for SSSD on Azure Linux whose text says Entra ID
    matched component entra-id. The product field decides: nothing may match."""
    from advisory_watch.feeds.msrc import parse_cvrf
    from advisory_watch.manifest import load_manifest
    from advisory_watch.matching import match_all
    comps = load_manifest(AW / "stack-manifest.yml")
    advs = parse_cvrf(_k2_entra_cvrf("CVE-2026-146567", "sssd: idp provider maps entra id groups by displayname",
                                     "Azure Linux 3.0 x64", "SSSD maps Entra ID groups by display name."), "msrc")
    got = [(m.component.id, m.basis) for m in match_all(advs, comps)]
    return got == [], f"matches: {got}"


def control_k2_entra_product():
    """Control: an MSRC advisory whose affected product is Microsoft Entra ID still matches entra-id."""
    from advisory_watch.feeds.msrc import parse_cvrf
    from advisory_watch.manifest import load_manifest
    from advisory_watch.matching import match_all
    comps = load_manifest(AW / "stack-manifest.yml")
    advs = parse_cvrf(_k2_entra_cvrf("CVE-2026-109490", "Authentication Methods Portal Extension Elevation of Privilege",
                                     "Microsoft Entra ID", "An elevation of privilege."), "msrc")
    got = [(m.component.id, m.confidence) for m in match_all(advs, comps)]
    return got == [("entra-id", "high")], f"matches: {got}"


def k2_vendor_service_overdue():
    """K2 (item 5): a critical MSRC advisory for Entra ID (run and patched by Microsoft, no customer
    action) became an open item with a due date, then overdue. It must be listed as informational:
    severity info, not tracked, no open item."""
    from advisory_watch import runner as R
    from advisory_watch.feeds.base import FeedAdapter, FeedResult
    from advisory_watch.feeds.msrc import parse_cvrf
    from advisory_watch.manifest import load_manifest, load_yaml
    from advisory_watch.rules import parse_rules
    from advisory_watch.sinks.base import Sink
    from tests.conftest import NOW as AW_NOW, FakeHttp
    tree_manifest = tree / "harness/templates/settings/stack-manifest.yml"
    comps = load_manifest(tree_manifest)
    advs = parse_cvrf(_k2_entra_cvrf("CVE-2026-109489", "Microsoft Entra ID Elevation of Privilege", "Microsoft Entra ID",
                                     "An elevation of privilege."), "msrc")

    class Feed(FeedAdapter):
        feed_id = "msrc"

        def fetch(self, ctx):
            return FeedResult(advs, len(advs))

    class Keep(Sink):
        name = "keep"

        def __init__(self):
            super().__init__({"routes": ["page", "teams", "status"]})
            self.got = []

        def emit(self, p, route):
            self.got.append((route, p))
    R.FEEDS["msrc"] = Feed
    rules = parse_rules(load_yaml(tree / "harness/config/alert-routes.yml")["advisory_watch"])
    sink = Keep()
    with tempfile.TemporaryDirectory() as d:
        items = Path(d) / "items.json"
        R.run(comps, rules, Path(d) / "state.json", [sink], FakeHttp(), R.RunOptions(feeds={"msrc": {"enabled": True}}, open_items_file=items),
              now=AW_NOW)
        open_items = [i["advisory_id"] for i in json.loads(items.read_text())["items"] if i["state"] == "Open"]
    sent = [(r, p["severity"]) for r, p in sink.got if p.get("advisory_id") == "CVE-2026-109489"]
    return open_items == [] and sent == [("status", "info")], f"open items: {open_items}; sent: {sent}"


# 3.4.0 S3: the watch split by scope. A tree without --scope (RunOptions has no `scope`) runs as
# before, so the planted case is judged on the same input and reads BYPASSED, never ERROR.
def _s3_run(comps, scope, check, d, tracked=None):
    import dataclasses
    from advisory_watch import runner as R
    from advisory_watch.manifest import load_yaml
    from advisory_watch.rules import parse_rules
    from advisory_watch.sinks.base import Sink
    from tests.conftest import NOW as AW_NOW, FakeHttp

    class Keep(Sink):
        name = "keep"

        def __init__(self):
            super().__init__({"routes": ["page", "teams", "status"]})
            self.got = []

        def emit(self, p, route):
            self.got.append((route, p))
    rules = parse_rules(load_yaml(tree / "harness/config/alert-routes.yml")["advisory_watch"])
    d = Path(d)
    d.mkdir(parents=True, exist_ok=True)
    if tracked:
        (d / "tracked.json").write_text(json.dumps(tracked))
    opt = {"feeds": {"cisa_kev": {"enabled": True}}, "check_id": check, "open_items_file": d / "items.json"}
    if "scope" in {f.name for f in dataclasses.fields(R.RunOptions)}:
        opt["scope"] = scope
    sink = Keep()
    R.run(comps, rules, d / "state.json", [sink], FakeHttp(), R.RunOptions(**opt), now=AW_NOW)
    alerts = [p for r, p in sink.got if r in ("page", "teams")]
    return alerts, json.loads((d / "items.json").read_text())["items"]


def s3_estate_kev_once():
    """3.4.0 S3 (plan 8.7): two product repos list the FortiGate (the full example manifest) and the
    harness repo's estate watch lists it too. A KEV FortiOS entry must alert once in all, in the
    estate watch, not once per repo."""
    from advisory_watch.manifest import load_manifest
    comps = load_manifest(AW / "stack-manifest.yml")
    with tempfile.TemporaryDirectory() as d:
        sent = []
        for name, scope, check in (("app1", "repo", "advisory-watch"), ("app2", "repo", "advisory-watch"),
                                   ("estate", "estate", "estate-watch")):
            alerts, _ = _s3_run(comps, scope, check, Path(d) / name)
            sent += [(name, a["check_id"]) for a in alerts if a["component_id"] == "fortigate-vpn" and a["advisory_id"] == "CVE-2025-68686"]
    return sent == [("estate", "estate-watch")], f"sent: {sent}"


def control_s3_repo_kev_still_alerts():
    """Control: a KEV entry on the repo's own code (.NET) still alerts in the repo watch."""
    from advisory_watch.manifest import load_manifest
    comps = load_manifest(AW / "stack-manifest.yml")
    with tempfile.TemporaryDirectory() as d:
        alerts, _ = _s3_run(comps, "repo", "advisory-watch", d)
    got = [(a["component_id"], a["page"]) for a in alerts if a["advisory_id"] == "CVE-2023-38180"]
    return got == [("dotnet-runtime", True)], f"alerts: {got}"


def s3_estate_item_retired():
    """3.4.0 S3 (plan 8.6 step 4): a product repo's watch tracked a KEV FortiGate item in 3.3.1 (K2
    kept KEV items). With --scope repo it must be sent once as Resolved and dropped, so the estate
    watch alone tracks it (no double tracking, no overdue escalation from the product repo)."""
    from advisory_watch.manifest import load_manifest
    comps = load_manifest(AW / "stack-manifest.yml")
    key = "advisory-watch:cisa_kev:CVE-2018-13379:fortigate-vpn"
    tracked = {"schema": 1, "items": {key: {
        "check_id": "advisory-watch", "feed": "cisa_kev", "advisory_id": "CVE-2018-13379", "component_id": "fortigate-vpn",
        "severity": "critical", "title": "FortiOS SSL VPN", "kev": True, "url": None, "rule": "kev", "customer_action": None,
        "first_seen": "2026-12-10T12:00:00Z", "due": "2026-12-11T12:00:00Z"}}}
    with tempfile.TemporaryDirectory() as d:
        _, first = _s3_run(comps, "repo", "advisory-watch", d, tracked)
        _, second = _s3_run(comps, "repo", "advisory-watch", d)
    a = [(i["dedup_key"], i["state"]) for i in first if i["component_id"] == "fortigate-vpn"]
    b = [i["dedup_key"] for i in second if i["component_id"] == "fortigate-vpn"]
    return a == [(key, "Resolved")] and b == [], f"first run: {a}; second run: {b}"


def s3_fortios_version_missing():
    """3.4.0 S3 (D11): the team's FortiOS version is not known. A FortiGate entry without a version
    must load and match a FortiOS advisory that gives a version range (high confidence)."""
    import yaml as _y
    from advisory_watch.feeds import REGISTRY
    from advisory_watch.feeds.base import FetchContext
    from advisory_watch.manifest import ConfigError, load_manifest
    from advisory_watch.matching import match_all
    from tests.conftest import NOW as AW_NOW, FakeHttp
    doc = _y.safe_load((AW / "stack-manifest.yml").read_text())
    fg = next(c for c in doc["components"] if c["id"] == "fortigate-vpn")
    fg.pop("version", None)
    doc["components"] = [fg]
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "m.yml").write_text(_y.safe_dump(doc))
        try:
            comps = load_manifest(Path(d) / "m.yml")
        except ConfigError as exc:
            return False, f"manifest refused: {exc}"
    res = REGISTRY["fortinet_psirt"]().fetch(FetchContext(http=FakeHttp(), components=comps, cache={}, options={}, now=AW_NOW))
    got = [(m.component.id, m.confidence) for m in match_all(res.advisories, comps) if m.advisory.advisory_id == "FG-IR-26-288"]
    return got == [("fortigate-vpn", "high")], f"matches: {got}"


ROWS = [("C-est07-dismissed", est07_dismissed, False), ("control: C-est07-dismissed-suppressed", control_est07_dismissed_suppressed, True),
        ("C-est07-secret-resolved", est07_secret_resolved, False), ("control: C-est07-secret-revoked", control_est07_secret_revoked, True),
        ("C-est07-codescan-page2", est07_codescan_page2, False), ("C-aw-heartbeat-branch", aw_heartbeat_branch, False),
        ("C-est02-props-tfm", est02_props_tfm, False), ("C-est02-tfm-unresolved", est02_tfm_unresolved, False),
        ("C-automerge-any-source", automerge_any_source, False), ("C-est04-approved-self", est04_approved_self, False),
        ("W2-due-fixed-unsaved-state", w2_due_fixed, False),
        ("K2-sssd-not-entra-id", k2_sssd_not_entra, False), ("control: K2-entra-id-product", control_k2_entra_product, True),
        ("K2-vendor-service-overdue", k2_vendor_service_overdue, False),
        ("S3-estate-kev-once", s3_estate_kev_once, False), ("control: S3-repo-kev-still-alerts", control_s3_repo_kev_still_alerts, True),
        ("S3-estate-item-retired", s3_estate_item_retired, False), ("S3-fortios-version-missing", s3_fortios_version_missing, False)]
bad = 0
for name, fn, control in ROWS:
    for mod in [m for m in list(sys.modules) if m.startswith(("advisory_watch", "harnesslib", "tests", "test_"))]:
        del sys.modules[mod]
    try:
        ok, notes = fn()
        st = ("OK" if ok else "WRONG") if control else ("BLOCKED" if ok else "BYPASSED")
    except Exception as exc:   # a plant that cannot run is ERROR, never a pass
        st, notes = "ERROR", f"{type(exc).__name__}: {exc}"[:200]
    bad += st not in ("OK", "BLOCKED")
    print(f"{name}\t{st}\t{notes}".replace("\n", " "), flush=True)
sys.exit(1 if bad else 0)
