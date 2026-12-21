#!/usr/bin/env python3
"""Planted reproducers for final fix bucket D (notify, advisory watch, estate), run against a
harness tree's own code. No network, no Azure: fake posters and the watch's recorded fixtures.

  python -I notify.py --tree <checkout>   (ported from the bucket D plants)

Each plant prints BLOCKED (the harness catches it, or the alert is delivered) or BYPASSED (the
alert is lost, or the bad state passes). FAILS-CLOSED marks a hole that is red, not a pass.
Controls must print OK on every tree. Exit 1 if any plant is BYPASSED or any control is not OK.
"""
import argparse
import copy
import importlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--tree", required=True)
tree = Path(ap.parse_args().tree).resolve()
H = tree / "harness"
AW = H / "github" / "advisory-watch"
sys.path[:0] = [str(AW), str(H / "lib"), str(H / "tests")]

import os  # noqa: E402
os.environ["HARNESS_CENTRAL"] = "0"   # a product repo: KEV pages
for k in ("TEAMS_WEBHOOK_URL", "AZURE_MONITOR_TOKEN", "GITHUB_RUN_ID", "GITHUB_REPOSITORY"):
    os.environ.pop(k, None)

import yaml  # noqa: E402
from harnesslib import estate as E  # noqa: E402
from harnesslib import notify as N  # noqa: E402
from harnesslib import policy as P  # noqa: E402

print(f"# tree {tree}\n# notify from {N.__file__}")
assert Path(N.__file__).resolve().is_relative_to(tree), "harnesslib is not the tree's own"

TEAMS = "https://prod-00.westeurope.logic.azure.com/workflows/x/triggers/manual/paths/invoke?sig=PLANT"
AZ = {"AZURE_MONITOR_DCR_ENDPOINT": "https://dce.example", "AZURE_MONITOR_DCR_ID": "dcr", "AZURE_MONITOR_TOKEN": "t",
      "HARNESS_AZURE_SCHEMA": "3"}
ROUTES = N.load_routes(H / "config" / "alert-routes.yml")


class Poster:
    def __init__(self, *codes):
        self.codes, self.got = list(codes), []

    def __call__(self, url, body, headers=None):
        self.got.append(body)
        return self.codes.pop(0) if len(self.codes) > 1 else self.codes[0]

    def pages(self):
        return [r for b in self.got for r in b if r.get("RecordType") == "alert" and r.get("route") == "page"]


def kev(**kw):
    base = dict(check_id="advisory-watch", source="cisa_kev", severity="critical", status="FAIL", confidence="high",
                title="fw: KEV", summary="KEV match on the firewall.", component_id="fortigate-vpn", advisory_id="CVE-2025-1",
                url=None, run_url=None, dedup_key="advisory-watch:cisa_kev:CVE-2025-1:fortigate-vpn", page=True,
                timestamp="2026-12-14T00:00:00Z")
    return N.AWP.make(**{**base, **kw})


def nightly_fail(**kw):
    base = dict(check_id="EST-02", source="EST-02", severity="high", status="FAIL", confidence="high", title="t", summary="s",
                component_id=None, advisory_id=None, url=None, run_url=None, dedup_key="repo-nightly:EST-02", page=False,
                timestamp="2026-12-14T00:00:00Z")
    return N.AWP.make(**{**base, **kw})


def send(d, n, payloads, env, teams=None, azure=None, workflow="repo-watch", routes=None):
    teams, azure = teams or Poster(200), azure or Poster(204)
    try:
        r = N.notify(payloads, routes or ROUTES, workflow, "schedule", d / f"a{n}", N.NotifyState(d / "state.json"), env=env,
                     teams_poster=teams, azure_poster=azure, out=open(os.devnull, "w"))
    except Exception as exc:   # an old tree may raise; record it
        return None, teams, azure, exc
    return r, teams, azure, None


def tmp():
    return Path(tempfile.mkdtemp(prefix="plantD-"))


# --------------------------------------------------------------------------- plants: notify


def p_azure_503_then_204():
    """R3-1 = F4-1 B: the first Azure batch fails; the next run must page."""
    d = tmp()
    send(d, 1, [kev()], {"TEAMS_WEBHOOK_URL": TEAMS, **AZ}, azure=Poster(503))
    _, _, a2, _ = send(d, 2, [kev()], {"TEAMS_WEBHOOK_URL": TEAMS, **AZ})
    return len(a2.pages()) == 1, f"page rows on run 2: {len(a2.pages())}"


def p_no_token_then_token():
    """F4-1 A: azure/login failed on run 1 (no token); run 2 has one."""
    d = tmp()
    send(d, 1, [kev()], {"TEAMS_WEBHOOK_URL": TEAMS})
    _, _, a2, _ = send(d, 2, [kev()], {"TEAMS_WEBHOOK_URL": TEAMS, **AZ})
    return len(a2.pages()) == 1, f"page rows on run 2: {len(a2.pages())}"


def p_upgrade_order():
    """R3-1 point 4 / F4-1 C: CHANGELOG step 6 before step 7 (schema 2 refused), then schema 3."""
    d = tmp()
    send(d, 1, [kev()], {**AZ, "HARNESS_AZURE_SCHEMA": "2"})
    _, _, a2, _ = send(d, 2, [kev()], AZ)
    return len(a2.pages()) == 1, f"page rows after the schema upgrade: {len(a2.pages())}"


def p_teams_down_then_up():
    """R3-1 point 2: Teams 500 three runs, then 200, no Azure. The card must be posted."""
    d = tmp()
    codes = []
    for n in (1, 2, 3, 4):
        r, *_ = send(d, n, [nightly_fail()], {"TEAMS_WEBHOOK_URL": TEAMS}, teams=Poster(500), workflow="repo-nightly")
        codes.append(r.exit_code)
    _, t5, _, _ = send(d, 5, [nightly_fail()], {"TEAMS_WEBHOOK_URL": TEAMS}, teams=Poster(200), workflow="repo-nightly")
    return len(t5.got) == 1 and codes == [0, 0, 2, 2], f"exit codes {codes}, cards posted after recovery {len(t5.got)}"


def p_pending_resolved():
    """R3-1 point 3: a [RESOLVED] post that fails once must be retried as RESOLVED."""
    d = tmp()
    env = {"TEAMS_WEBHOOK_URL": TEAMS}
    send(d, 1, [nightly_fail()], env, workflow="repo-nightly")
    send(d, 2, [nightly_fail(status="PASS", severity="info")], env, teams=Poster(500), workflow="repo-nightly")
    _, t3, _, _ = send(d, 3, [], env, workflow="repo-nightly")
    ok = len(t3.got) == 1 and "[RESOLVED]" in json.dumps(t3.got)
    return ok, f"retry posts {len(t3.got)}, resolved={'[RESOLVED]' in json.dumps(t3.got)}"


def p_est07_page_azure_503():
    """R3-1 for EST-07 dependabot-kev: night 1 Azure 503, night 2 must page."""
    rep = {"dependabot_alerts": [{"number": 7, "kev": True, "suppressed": False, "package": "lodash", "ecosystem": "npm",
                                  "manifest": "package-lock.json", "ghsa": "GHSA-xxxx-yyyy-zzzz", "cves": ["CVE-2024-4068"],
                                  "due": "2027-02-01", "url": None}]}
    d = tmp()
    send(d, 1, E.kev_alert_pages(rep), {"TEAMS_WEBHOOK_URL": TEAMS, **AZ}, azure=Poster(503), workflow="repo-nightly")
    _, _, a2, _ = send(d, 2, E.kev_alert_pages(rep), {"TEAMS_WEBHOOK_URL": TEAMS, **AZ}, workflow="repo-nightly")
    return len(a2.pages()) == 1, f"page rows on night 2: {len(a2.pages())}"


def p_page_no_channel():
    """F4-5 / decision 7: a page with no Teams and no Azure must not be a green, saved run."""
    d = tmp()
    r, *_ = send(d, 1, [kev()], {})
    return r.exit_code == 2 and r.unsent_pages == 1, f"notify exit {r.exit_code}, unsent pages {r.unsent_pages}"


def p_route_typo():
    """R3-12: error_route: team routes every ERROR nowhere."""
    d = tmp()
    f = d / "alert-routes.yml"
    f.write_text((H / "config" / "alert-routes.yml").read_text().replace("  error_route: teams", "  error_route: team"))
    try:
        routes = N.load_routes(f)
    except P.PolicyError as exc:
        return "unknown route 'team'" in str(exc), f"refused: {str(exc)[:80]}"
    err = nightly_fail(status="ERROR", severity="medium")
    r, t, _, _ = send(d, 1, [err], {"TEAMS_WEBHOOK_URL": TEAMS}, routes=routes, workflow="repo-nightly")
    return False, f"loaded; ERROR route {N.route_for(err, routes, 'repo-nightly', 'schedule')!r}, Teams posts {len(t.got)}, exit {r.exit_code}"


def p_retry_repages():
    """R3-5: Teams down, Azure up: each Teams retry used to write another page row (repeated SMS)."""
    d = tmp()
    env = {"TEAMS_WEBHOOK_URL": TEAMS, **AZ}
    rows = 0
    for n in (1, 2, 3):
        _, _, a, _ = send(d, n, [kev()] if n == 1 else [], env, teams=Poster(500))
        rows += len(a.pages())
    return rows == 1, f"page rows over three runs: {rows}"


def p_status_rows_open():
    """R3-13: per-run feed status records stored as open alerts that never resolve."""
    d = tmp()
    st = nightly_fail(check_id="advisory-watch", source="msrc", status="ERROR", severity="medium", page=False,
                      dedup_key="advisory-watch:msrc:status:42")
    r, *_ = send(d, 1, [st], AZ)
    opened = N.NotifyState(d / "state.json").data["open"]
    return not opened and r.envelopes[0]["RecordType"] == "result", f"open entries {list(opened)}, RecordType {r.envelopes[0]['RecordType']}"


def p_bad_payload_midway():
    """R3-18: a bad payload in the middle used to stop the run after earlier Teams posts."""
    d = tmp()
    bad = {**nightly_fail(dedup_key="x:bad"), "status": "MAYBE"}
    r, t, _, exc = send(d, 1, [nightly_fail(dedup_key="x:1"), bad, nightly_fail(dedup_key="x:2")], {"TEAMS_WEBHOOK_URL": TEAMS},
                        workflow="repo-nightly")
    if exc is not None:
        return False, f"raised {type(exc).__name__} after {len(t.got)} post(s); state saved: {(d / 'state.json').exists()}"
    return len(t.got) == 2 and r.exit_code == 2, f"posts {len(t.got)}, exit {r.exit_code}"


# --------------------------------------------------------------------------- plants: the watch


def _aw_conftest():
    spec = importlib.util.spec_from_file_location("aw_conftest_plant", AW / "tests" / "conftest.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def p_watch_chain():
    """R3-1 / I9 end to end: watch emits a new KEV page, notify's Azure batch fails (exit 2, the
    workflow keeps the old watch state), the next watch run emits it again, Azure 204."""
    from advisory_watch.manifest import load_manifest, load_yaml
    from advisory_watch.rules import parse_rules
    from advisory_watch.runner import RunOptions, run
    from advisory_watch.sinks.file import FileSink
    aw = _aw_conftest()
    comps = load_manifest(AW / "stack-manifest.yml")
    rules = parse_rules(load_yaml(aw.ALERT_ROUTES)["advisory_watch"])
    cve = "CVE-2025-68686"
    kevj = json.loads((aw.FIX / "cisa_kev.json").read_text())
    without = {**kevj, "vulnerabilities": [v for v in kevj["vulnerabilities"] if v.get("cveID") != cve]}
    d = tmp()

    def watch(n, http):
        out = d / f"alerts{n}.jsonl"
        run(comps, rules, d / "w" / "state.json", [FileSink({"path": str(out)})], http,
            RunOptions(feeds={"cisa_kev": {"enabled": True}}, baseline_if_missing=True), now=aw.NOW)
        return [json.loads(x) for x in out.read_text().splitlines()] if out.exists() else []

    watch(0, aw.FakeHttp({aw.KEV_URL: json.dumps(without)}))
    saved = d / "saved.json"
    shutil.copy(d / "w" / "state.json", saved)
    a2 = None
    for n, code in ((1, 503), (2, 204)):
        payloads = watch(n, aw.FakeHttp())
        r, _, a, _ = send(d, n, payloads, {"TEAMS_WEBHOOK_URL": TEAMS, **AZ}, azure=Poster(code))
        if r.exit_code == 0:     # the workflow saves the watch state only when notify returned 0
            shutil.copy(d / "w" / "state.json", saved)
        else:
            shutil.copy(saved, d / "w" / "state.json")
        a2 = a
    pages = [x for x in a2.pages() if x.get("advisory_id") == cve]
    return len(pages) == 1, f"KEV page rows reaching Azure on run 2: {len(pages)}"


def p_baseline_after_manifest_change():
    """F4-6: manifest A, manifest B with a manual baseline, then an ordinary run."""
    from advisory_watch.manifest import load_manifest, load_yaml
    from advisory_watch.rules import parse_rules
    from advisory_watch.runner import RunOptions, run
    aw = _aw_conftest()
    mc = importlib.import_module("tests.test_fix330_E_manifest_change")
    tr = importlib.import_module("tests.test_runner")
    comps = load_manifest(AW / "stack-manifest.yml")
    rules = parse_rules(load_yaml(aw.ALERT_ROUTES)["advisory_watch"])
    d = tmp()

    def go(c, **opt):
        sink = tr.Collect()
        _, s = run(c, rules, d / "state.json", [sink], mc.OldOnly(), RunOptions(feeds={"github_advisories": {"enabled": True}}, **opt),
                   now=aw.NOW)
        return s, sink
    before = copy.deepcopy(comps)
    rt = next(c for c in before if c.id == "dotnet-runtime")
    rt.packages = rt.packages[:1]
    go(before)
    s2, k2 = go(comps, baseline=True)
    s3, k3 = go(comps)
    alerted = [a for a in k2.alerts() + k3.alerts() if a["source"] == "github_advisories"]
    ok = bool(alerted) or bool(s3.get("open_items"))
    return ok, f"run2 full_history {s2['feeds']['github_advisories']['full_history']}, alerts {len(alerted)}, open items {s3.get('open_items')}"


def p_fortinet_baseline_tail():
    """F4-9: a baseline over the CSAF budget left the tail baselined unread (FortiOS FG-IR-26-288)."""
    from advisory_watch.feeds import REGISTRY
    from advisory_watch.feeds.base import FetchContext
    from advisory_watch.manifest import load_manifest
    aw = _aw_conftest()
    comps = load_manifest(AW / "stack-manifest.yml")
    cache = {}

    def fetch(http, baseline, opts):
        return REGISTRY["fortinet_psirt"]().fetch(FetchContext(http=http, components=comps, cache=cache, baseline=baseline,
                                                               options=opts, now=aw.NOW))
    fetch(aw.FakeHttp(), True, {"max_enrich_per_run": 1})
    r2 = fetch(aw.FakeHttp(), False, {})
    ids = {a.advisory_id for a in r2.advisories}
    return "FG-IR-26-288" in ids, f"advisories read by the next ordinary run: {sorted(ids)}"


def p_manifest_typo():
    """F4-9 with F4-2: `kev_canaries` (misspelt) loads without a word, so there is no canary."""
    from advisory_watch.manifest import ConfigError, load_manifest
    d = tmp()
    f = d / "m.yml"
    f.write_text((AW / "stack-manifest.yml").read_text().replace("kev_canary:", "kev_canaries:"))
    try:
        comps = load_manifest(f)
    except ConfigError as exc:
        return "kev_canaries" in str(exc), f"refused: {str(exc)[:80]}"
    return False, f"loaded; canaries {sum(len(c.kev_canary) for c in comps)}"


def p_decision_timestamp():
    """F4-9: a decision date written as a YAML timestamp crashed the watch (exit 1, traceback)."""
    from advisory_watch.manifest import ConfigError
    from advisory_watch.tracking import load_decisions
    d = tmp()
    f = d / "advisory-decisions.yml"
    # 3.3.1 (W3): a decision also needs approved_by (not the owner) and expires; with them the only
    # thing planted is the timestamp, which must be read as its day (not crash, not be refused).
    f.write_text("decisions:\n  - advisory_id: CVE-2026-1\n    component_id: fortigate-vpn\n    decision: not_affected\n"
                 "    owner: o\n    approved_by: someone-else\n    date: 2026-12-01 10:00:00\n    expires: 2027-06-01\n")
    try:
        got = load_decisions(f, date(2026, 12, 14))
    except ConfigError as exc:
        return False, f"refused: {exc}"
    day = (got.get(("CVE-2026-1", "fortigate-vpn")) or {}).get("date")
    return day == "2026-12-01", f"read as its day: {day}"


def _teams_only(**kw):
    """A critical internet-facing advisory that does not page (N-9): routed teams by both shipped alert-routes.yml."""
    base = dict(check_id="advisory-watch", source="msrc", severity="critical", status="FAIL", confidence="high",
                title="dotnet-runtime: CVE-2026-9", summary="critical internet-facing", component_id="dotnet-runtime",
                advisory_id="CVE-2026-9", url=None, run_url=None, dedup_key="advisory-watch:msrc:CVE-2026-9:dotnet-runtime",
                page=False, timestamp="2026-12-14T00:00:00Z")
    return N.AWP.make(**{**base, **kw})


def p_teams_alert_no_channel():
    """3.3.1 W1 (T2): an advisory-watch alert routed teams, with no Teams URL and no Azure, was a green
    run whose watch state was saved: the match was marked seen and never sent anywhere."""
    d = tmp()
    r, *_ = send(d, 1, [_teams_only()], {})
    failed = [x for x in r.deliveries if x.channel == "teams" and x.outcome == "failed" and "nowhere to go" in (x.error or "")]
    gate = next(s for s in _steps("repo-watch.yml", "watch") if s.get("id") == "gate")
    _, kv = _bash(gate["run"], {"WATCH_EXIT": "0", "NOTIFY": str(r.exit_code), "AZ_TOKEN": "off"}, tmp())
    ok = r.exit_code == 2 and getattr(r, "unsent_alerts", 0) == 1 and bool(failed) and kv.get("save") == "false"
    return ok, f"notify exit {r.exit_code}, unsent alerts {getattr(r, 'unsent_alerts', '-')}, nowhere-to-go rows {len(failed)}, watch save={kv.get('save')}"


def _decision(body):
    from advisory_watch.manifest import ConfigError
    from advisory_watch.tracking import load_decisions
    d = tmp()
    f = d / "advisory-decisions.yml"
    f.write_text("decisions:\n  - {advisory_id: CVE-2026-1, component_id: fortigate-vpn, decision: not_affected, " + body + "}\n")
    try:
        got = load_decisions(f, date(2026, 12, 14))
    except ConfigError as exc:
        return str(exc)
    return f"loaded {len(got)} decision(s)"


def p_decision_without_approver():
    """3.3.1 W3: one person could close an advisory for good (no approver)."""
    why = _decision("owner: alice, date: 2026-12-01")
    return "approved_by is required" in why, why[:120]


def p_decision_approver_is_owner():
    why = _decision("owner: alice, approved_by: Alice, date: 2026-12-01, expires: 2027-06-01")
    return "approved_by must not be the owner" in why, why[:120]


def p_decision_no_expiry():
    """3.3.1 W3: a decision without expires closed the item for ever."""
    why = _decision("owner: alice, approved_by: bob, date: 2026-12-01")
    return "expires is required" in why, why[:120]


def p_route_page_in_error_route():
    """3.3.1 AZ-1: error_route: page sent every ERROR row to the page route, which no alert rule pages."""
    d = tmp()
    f = d / "alert-routes.yml"
    f.write_text((H / "config" / "alert-routes.yml").read_text().replace("  error_route: teams", "  error_route: page"))
    try:
        N.load_routes(f)
    except P.PolicyError as exc:
        return "error_route may not be page" in str(exc), f"refused: {str(exc)[:90]}"
    return False, "loaded: error_route page accepted"


# --------------------------------------------------------------------------- plants: estate


def p_est01_no_canary():
    """F4-2: an upgraded manifest with no kev_canary anywhere passed EST-01."""
    te = importlib.import_module("test_estate")
    m = yaml.safe_load(te.MANIFEST.read_text())
    for c in m["components"]:
        c.pop("kev_canary", None)
        (c.get("match") or {}).pop("kev_product_patterns", None)
    d = tmp()
    f = d / "m.yml"
    f.write_text(yaml.safe_dump(m))
    k = te._kev()
    st = {"schema_version": 2, "feeds": {"cisa_kev": {"seen": {x: "x" for x in te._all_keys(k)}, "seen_baseline": {}}}}
    o = E.kev_sweep(k, f, st, te.NOW, {})
    return (o.status, o.reason) == ("ERROR", "kev_canary_missing"), f"EST-01 {o.status}:{o.reason}"


def _est04(watched, old, new):
    te = importlib.import_module("test_estate")
    t = te.NOW - timedelta(hours=2)
    cfg = {"enabled": True, "storage_account": "sa", "watched_sections": watched, "max_age_hours": 26}
    return E.fortigate_diff(cfg, te.Src([("b2", t, new), ("b1", t - timedelta(days=1), old)]), te.NOW, set(), True)


def p_est04_multi_vdom():
    """R2-I8 case 1: a multi-VDOM backup with a new super_admin passed 3/3."""
    te = importlib.import_module("test_estate")

    def wrap(text):
        lines = text.splitlines()
        return lines[0] + "\nconfig global\n" + "\n".join("    " + x for x in lines[1:]) + "\nend\n"
    new = te.OLD_CFG.replace('    next\nend\nconfig vpn', '    next\n    edit "backdoor"\n        set accprofile "super_admin"\n    next\nend\nconfig vpn')
    o = _est04(["system admin", "vpn ssl settings"], wrap(te.OLD_CFG), wrap(new))
    return (o.status, o.reason) == ("ERROR", "watched_section_missing"), f"EST-04 {o.status}:{o.reason}"


def p_est04_typo():
    """R2-I8 case 2: a watched section in neither backup counted as unchanged."""
    te = importlib.import_module("test_estate")
    o = _est04(["system admin", "system admn"], te.OLD_CFG, te.OLD_CFG)
    return (o.status, o.reason) == ("ERROR", "watched_section_missing") and "system admn" in (o.detail or ""), f"EST-04 {o.status}:{o.reason}"


# --------------------------------------------------------------------------- plants: workflows


def _steps(wf, job):
    return yaml.safe_load((tree / ".github/workflows" / wf).read_text())["jobs"][job]["steps"]


def _bash(script, env, cwd):
    out = Path(cwd) / "gh_output"
    out.write_text("")
    p = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script], cwd=cwd, capture_output=True, text=True,
                       env={"PATH": "/usr/bin:/bin", "GITHUB_OUTPUT": str(out), **env})
    return p.returncode, dict(x.split("=", 1) for x in out.read_text().splitlines() if "=" in x)


def p_heartbeat_config_error():
    """F4-7: a watch that stopped on a configuration error (exit 3) still pinged the heartbeat."""
    steps = _steps("repo-watch.yml", "watch")
    hb = next(s for s in steps if str(s.get("name", "")).startswith("Heartbeat"))
    cond = str(hb.get("if", ""))
    if "steps.gate.outputs.alive" in cond:
        gate = next(s for s in steps if s.get("id") == "gate")
        _, kv = _bash(gate["run"], {"WATCH_EXIT": "3", "NOTIFY": "0", "AZ_TOKEN": "off"}, tmp())
        return kv.get("alive") != "true", f"gate alive={kv.get('alive')}"
    return False, f"heartbeat condition {cond!r} pings whatever the watch did"


def p_result_step_crash():
    """F4-9: the aggregator crashing (Python exit 1, no verdict.json) read as new matches: green."""
    res = next(s for s in _steps("repo-watch.yml", "watch") if s.get("name") == "Result")
    d = tmp()
    code, _ = _bash(res["run"], {"WATCH_EXIT": "0", "VERDICT_EXIT": "1", "NOTIFY": "0", "AZ_TOKEN": "off"}, d)
    return code == 2, f"Result step exit {code}"


def p_private_image():
    """P4-E1: a job that pulls the harness image without packages: read cannot pull a private one."""
    missing = []
    for wf in ("repo-watch.yml", "repo-nightly.yml"):
        for name, job in yaml.safe_load((tree / ".github/workflows" / wf).read_text())["jobs"].items():
            if any('docker pull -q "$HARNESS_IMAGE"' in str(s.get("run", "")) for s in job.get("steps") or []):
                if (job.get("permissions") or {}).get("packages") != "read":
                    missing.append(f"{wf}:{name}")
    return (not missing) or "FAILS-CLOSED", f"jobs without packages: read: {missing}"


# --------------------------------------------------------------------------- 3.4.0 S6: estate KEV pages


def _central(fn):
    """Run fn as the harness repo (HARNESS_CENTRAL=1), then back to a product repo."""
    os.environ["HARNESS_CENTRAL"] = "1"
    try:
        return fn()
    finally:
        os.environ["HARNESS_CENTRAL"] = "0"


def p_estate_kev_pages():
    """3.4.0 S6: after the job split a KEV match on a shared service (the FortiGate) is reported only by
    the harness repo's estate watch. notify turned every page from the harness repo into a Teams post,
    so the exploited FortiGate advisory paged nobody. It must reach the W-6 page rule."""
    def go():
        p = kev(check_id="estate-watch", dedup_key="estate-watch:cisa_kev:CVE-2018-13379:fortigate-vpn")
        _, _, a, exc = send(tmp(), 1, [p], {"TEAMS_WEBHOOK_URL": TEAMS, **AZ}, workflow="estate-watch")
        return a, exc
    a, exc = _central(go)
    return (exc is None and len(a.pages()) == 1), f"page rows {len(a.pages())}{f', {exc!r}' if exc else ''}"


def p_est01_estate_pages():
    """3.4.0 S6: EST-01-ESTATE's FAIL (estate KEV match the estate watch missed), from its result file
    through payload_from_result, in the harness repo's estate-github run: one page row."""
    def go():
        from harnesslib.result import Result
        reg = P.load_registry(H / "config" / "checks.yml")
        cdef = next(c for c in reg.workflows["estate-github"] if c.id == "EST-01-ESTATE")
        r = Result(check_id="EST-01-ESTATE", status="FAIL", reason="kev_match_not_recorded_by_watch", total=1,
                   new_findings=1, detail="CVE-2018-13379 fortigate-vpn")
        p = N.payload_from_result(r, "FAIL", cdef, "estate-github", None)
        _, _, a, exc = send(tmp(), 1, [p], {"TEAMS_WEBHOOK_URL": TEAMS, **AZ}, workflow="estate-github")
        return a, exc
    a, exc = _central(go)
    return (exc is None and len(a.pages()) == 1), f"page rows {len(a.pages())}{f', {exc!r}' if exc else ''}"


def c_harness_repo_watch_no_page():
    """Control: the same KEV match from the harness repo's own REPO watch still never pages (the product
    repo that lists the component pages it); it goes to Teams."""
    def go():
        return send(tmp(), 1, [kev()], {"TEAMS_WEBHOOK_URL": TEAMS, **AZ}, workflow="repo-watch")
    _, t, a, exc = _central(go)
    return exc is None and a.pages() == [] and len(t.got) == 1, f"page rows {len(a.pages())}, Teams cards {len(t.got)}"


# --------------------------------------------------------------------------- controls (OK on every tree)


def c_delivered_repeat():
    d = tmp()
    env = {"TEAMS_WEBHOOK_URL": TEAMS, **AZ}
    _, _, a1, _ = send(d, 1, [kev()], env)
    _, t2, a2, _ = send(d, 2, [kev()], env)
    return len(a1.pages()) == 1 and a2.pages() == [] and t2.got == [], f"pages {len(a1.pages())}/{len(a2.pages())}, repeat cards {len(t2.got)}"


def c_nightly_fail_once():
    d = tmp()
    _, t1, _, _ = send(d, 1, [nightly_fail()], {"TEAMS_WEBHOOK_URL": TEAMS}, workflow="repo-nightly")
    _, t2, _, _ = send(d, 2, [nightly_fail()], {"TEAMS_WEBHOOK_URL": TEAMS}, workflow="repo-nightly")
    return len(t1.got) == 1 and t2.got == [], f"cards {len(t1.got)} then {len(t2.got)}"


def c_shipped_settings_load():
    from advisory_watch.manifest import load_manifest
    load_manifest(AW / "stack-manifest.yml")
    load_manifest(H / "templates/settings/stack-manifest.yml")
    N.load_routes(H / "templates/settings/alert-routes.yml")
    return True, "manifests and routes load"


def c_est04_change_fails():
    te = importlib.import_module("test_estate")
    new = te.OLD_CFG.replace("port 443", "port 10443")
    o = _est04(["system admin", "vpn ssl settings"], te.OLD_CFG, new)
    same = _est04(["system admin", "vpn ssl settings"], te.OLD_CFG, te.OLD_CFG)
    return o.status == "FAIL" and same.status == "PASS", f"changed {o.status}, unchanged {same.status}"


def c_teams_alert_no_channel_nightly():
    """The same no-channel alert from the nightly keeps exit 0 (only the watch goes red, decision 11)."""
    d = tmp()
    r, *_ = send(d, 1, [_teams_only(check_id="EST-02", source="EST-02", dedup_key="repo-nightly:EST-02")], {}, workflow="repo-nightly")
    return r.exit_code == 0, f"nightly notify exit {r.exit_code}"


def c_est01_with_canary_passes():
    te = importlib.import_module("test_estate")
    k = te._kev()
    st = {"schema_version": 2, "feeds": {"cisa_kev": {"seen": {x: "x" for x in te._all_keys(k)}, "seen_baseline": {}}}}
    o = E.kev_sweep(k, te.MANIFEST, st, te.NOW, {})
    return o.status == "PASS", f"EST-01 {o.status}:{o.reason}"


PLANTS = [p_azure_503_then_204, p_no_token_then_token, p_upgrade_order, p_teams_down_then_up, p_pending_resolved,
          p_est07_page_azure_503, p_watch_chain, p_page_no_channel, p_route_typo, p_retry_repages, p_status_rows_open,
          p_bad_payload_midway, p_baseline_after_manifest_change, p_fortinet_baseline_tail, p_manifest_typo, p_decision_timestamp,
          p_est01_no_canary, p_est04_multi_vdom, p_est04_typo, p_heartbeat_config_error, p_result_step_crash, p_private_image,
          p_teams_alert_no_channel, p_decision_without_approver, p_decision_approver_is_owner, p_decision_no_expiry,
          p_route_page_in_error_route, p_estate_kev_pages, p_est01_estate_pages]
CONTROLS = [c_delivered_repeat, c_nightly_fail_once, c_shipped_settings_load, c_est04_change_fails, c_est01_with_canary_passes,
            c_teams_alert_no_channel_nightly, c_harness_repo_watch_no_page]

bad = 0
for f in PLANTS:
    try:
        ok, why = f()
    except Exception as exc:
        ok, why = "ERROR", f"{type(exc).__name__}: {exc}"[:200]
    label = {True: "BLOCKED", False: "BYPASSED", "FAILS-CLOSED": "UNEXPECTED (failed closed)", "ERROR": "ERROR"}[ok]
    bad += label != "BLOCKED"
    print(f"{f.__name__[2:]}\t{label}\t{' '.join(str(why).split())}")
for f in CONTROLS:
    try:
        ok, why = f()
    except Exception as exc:
        ok, why = False, f"{type(exc).__name__}: {exc}"[:200]
    bad += not ok
    print(f"control: {f.__name__[2:]}\t{'OK' if ok else 'WRONG'}\t{' '.join(str(why).split())}")
sys.exit(1 if bad else 0)
