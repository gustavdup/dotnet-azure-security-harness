import json
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

from harnesslib import dotnet_currency as D
from harnesslib import estate as E

NOW = datetime(2026, 12, 14, 0, 30, tzinfo=timezone.utc)
TODAY = date(2026, 12, 14)
AW_FIX = Path(__file__).resolve().parents[1] / "github" / "advisory-watch" / "tests" / "fixtures"
MANIFEST = Path(__file__).resolve().parents[1] / "github" / "advisory-watch" / "stack-manifest.yml"


def _load(fixtures, name):
    return json.loads((fixtures / name).read_text())


# ---------------------------------------------------------------- EST-02 / PR-09


def test_currency_main_passes(fixtures):
    o = D.evaluate("10.0.405", _load(fixtures, "releases-index.json"), _load(fixtures, "releases-10.0.json"), TODAY, {"net10.0": ["a.csproj"]})
    assert o.status == "PASS", o.detail


def test_currency_p11_fails(fixtures):
    # P11: global.json pinned to 8.0.100 (end of life 2026-11-10, first unpatched SDK)
    o = D.evaluate("8.0.100", _load(fixtures, "releases-index.json"), _load(fixtures, "releases-8.0.json"), TODAY)
    assert o.status == "FAIL" and "out of support" in o.detail and "behind security release" in o.detail


def test_currency_behind_patch_and_grace(fixtures):
    idx, rel = _load(fixtures, "releases-index.json"), _load(fixtures, "releases-10.0.json")
    o = D.evaluate("10.0.404", idx, rel, TODAY)
    assert o.status == "FAIL" and "10.0.405" in o.detail
    # within a 14-day grace window after the 2026-12-08 release: not yet a failure
    assert D.evaluate("10.0.404", idx, rel, TODAY, grace_days=14).status == "PASS"
    # older feature band still shipped: compared within its own band
    assert D.evaluate("10.0.116", idx, rel, TODAY).status == "PASS"
    assert D.evaluate("10.0.115", idx, rel, TODAY).status == "FAIL"


def test_currency_eol_target_framework(fixtures):
    o = D.evaluate("10.0.405", _load(fixtures, "releases-index.json"), _load(fixtures, "releases-10.0.json"), TODAY,
                   {"net10.0": ["a"], "net9.0": ["b.csproj"]})
    assert o.status == "FAIL" and "net9.0" in o.detail and (o.passed, o.total) == (3, 4)


def test_currency_bad_metadata_is_error(fixtures):
    assert D.evaluate("10.0.405", {"nope": 1}, {}, TODAY).status == "ERROR"
    assert D.evaluate("10.0.405", _load(fixtures, "releases-index.json"), {"releases": []}, TODAY).status == "ERROR"


def test_currency_run_reads_repo_and_refuses_other_hosts(tmp_path, fixtures):
    (tmp_path / "global.json").write_text('{"sdk": {"version": "10.0.405"}}')
    (tmp_path / "a.csproj").write_text("<Project><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>")

    def get(url):
        return _load(fixtures, "releases-index.json") if url.endswith("releases-index.json") else _load(fixtures, "releases-10.0.json")
    assert D.run(tmp_path, get, TODAY).status == "PASS"

    def down(url):
        raise OSError("network down")
    assert D.run(tmp_path, down, TODAY).status == "ERROR"
    assert D.run(tmp_path / "nothing", get, TODAY).reason == "no_global_json"


# ---------------------------------------------------------------- EST-01


def _kev():
    data = json.loads((AW_FIX / "cisa_kev.json").read_text())
    # the fixture is small; pad it so the entry-count guard does not trip
    extra = [{"cveID": f"CVE-2000-{i:05d}", "vendorProject": "Nobody", "product": "Nothing", "vulnerabilityName": "x",
              "dateAdded": "2020-01-01", "shortDescription": "", "requiredAction": "", "dueDate": ""} for i in range(1100)]
    data["vulnerabilities"] += extra
    data["count"] = len(data["vulnerabilities"])
    data["dateReleased"] = "2026-12-12T17:00:00.0000Z"
    return data


def test_kev_sweep_detects_matches_the_watch_never_recorded():
    kev = _kev()
    o = E.kev_sweep(kev, MANIFEST, {"schema_version": 2, "feeds": {"cisa_kev": {"seen": {}}}}, NOW, {})
    assert o.status == "FAIL" and o.new_findings > 0
    # once the watch has recorded every match: PASS
    o2 = E.kev_sweep(kev, MANIFEST, {"schema_version": 2, "feeds": {"cisa_kev": {"seen": {k: "x" for k in _all_keys(kev)}}}}, NOW, {})
    assert o2.status == "PASS", o2.detail


def _all_keys(kev):
    from advisory_watch.feeds.base import FetchContext
    from advisory_watch.feeds.cisa_kev import CisaKev
    from advisory_watch.manifest import load_manifest
    from advisory_watch.matching import match_all

    class H:
        def get(self, *a, **k):
            class R:
                def json(_s):
                    return kev
            return R()
    comps = load_manifest(MANIFEST)
    res = CisaKev().fetch(FetchContext(http=H(), components=comps, cache={}))
    return {f"advisory-watch:cisa_kev:{m.advisory.advisory_id}:{m.component.id}" for m in match_all(res.advisories, comps, "high")}


def test_kev_sweep_error_cases():
    kev = _kev()
    assert E.kev_sweep(kev, MANIFEST, None, NOW, {}).reason == "advisory_watch_state_missing"
    assert E.kev_sweep({**kev, "dateReleased": "2026-11-01"}, MANIFEST, {"feeds": {}}, NOW, {}).reason == "kev_catalogue_stale"
    small = json.loads((AW_FIX / "cisa_kev.json").read_text())
    small["dateReleased"] = "2026-12-12"
    assert E.kev_sweep(small, MANIFEST, {"feeds": {}}, NOW, {}).reason == "kev_entry_count_dropped"
    assert E.kev_sweep({"vulnerabilities": "x"}, MANIFEST, {"feeds": {}}, NOW, {}).status == "ERROR"


# ---------------------------------------------------------------- EST-07, AW-HEARTBEAT


def test_github_alerts():
    old = (NOW - timedelta(days=31)).strftime("%Y-%m-%dT%H:%M:%SZ")
    alerts = [{"number": 1, "created_at": old, "security_advisory": {"severity": "high", "ghsa_id": "GHSA-a"}, "dependency": {"package": {"name": "P"}}},
              {"number": 2, "created_at": old, "security_advisory": {"severity": "high", "ghsa_id": "GHSA-sup"}, "dependency": {"package": {"name": "Q"}}},
              {"number": 3, "created_at": old, "security_advisory": {"severity": "medium", "ghsa_id": "GHSA-m"}}]
    def get(path):
        return (200, alerts) if "dependabot" in path else (200, [{"number": 7, "secret_type": "x", "push_protection_bypassed": True}])
    o = E.github_alerts(get, "o/r", {"secret_protection": True}, NOW, {}, {"GHSA-sup"})
    assert o.status == "FAIL" and "#1 high P GHSA-a overdue" in o.detail and "#2" not in o.detail and "bypassed" in o.detail
    assert E.github_alerts(lambda p: (403, None), "o/r", {}, NOW, {}, set()).status == "ERROR"
    assert E.github_alerts(lambda p: (200, []), "o/r", {}, NOW, {}, set()).status == "PASS"


def test_github_alerts_before_first_codeql_analysis():
    """Code scanning answers 404 until CodeQL has analysed the default branch: ERROR with that reason."""
    get = lambda p: (404, None) if "code-scanning" in p else (200, [])  # noqa: E731
    o = E.github_alerts(get, "o/r", {"code_security": True}, NOW, {}, set())
    assert (o.status, o.reason) == ("ERROR", "no_codeql_analysis_on_default_branch")
    assert "no CodeQL analysis on the default branch yet" in o.detail
    other = lambda p: (500, None) if "code-scanning" in p else (200, [])  # noqa: E731
    assert E.github_alerts(other, "o/r", {"code_security": True}, NOW, {}, set()).reason == "github_api_error"


def test_watch_heartbeat_ten_hours(monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "0")  # a product repo
    def runs(hours):
        ts = (NOW - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return lambda p: (200, {"default_branch": "main"} if p == "/repos/o/r" else
                          {"workflow_runs": [{"updated_at": ts, "created_at": ts, "head_branch": "main", "event": "schedule"}]})
    assert E.watch_heartbeat(runs(9.5), "o/r", NOW, {}).status == "PASS"
    assert E.watch_heartbeat(runs(10.5), "o/r", NOW, {}).reason == "watch_missed_runs"
    assert E.watch_heartbeat(lambda p: (200, {"default_branch": "main", "workflow_runs": []}), "o/r", NOW, {}).reason == "watch_never_succeeded"
    assert E.watch_heartbeat(lambda p: (500, None), "o/r", NOW, {}).status == "ERROR"


def test_watch_heartbeat_harness_repo_allows_a_daily_watch(monkeypatch):
    # The harness repo runs its own watch once a day (3.2.0): 30 hours there, 10 in a product repo.
    def runs(hours):
        ts = (NOW - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return lambda p: (200, {"default_branch": "main"} if p == "/repos/o/r" else
                          {"workflow_runs": [{"updated_at": ts, "created_at": ts, "head_branch": "main", "event": "schedule"}]})
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    assert E.watch_heartbeat(runs(25), "o/r", NOW, {}).status == "PASS"
    assert E.watch_heartbeat(runs(31), "o/r", NOW, {}).reason == "watch_missed_runs"
    assert E.watch_heartbeat(runs(31), "o/r", NOW, {"max_hours_since_success": 40}).status == "PASS"
    monkeypatch.setenv("HARNESS_CENTRAL", "0")
    assert E.watch_heartbeat(runs(25), "o/r", NOW, {}).reason == "watch_missed_runs"


# ---------------------------------------------------------------- optional modules: NOT_CONFIGURED vs ERROR


def test_deployed_runtime_states():
    assert E.deployed_runtime({"enabled": False}, None, None, ["o/app"], True).reason == "not_configured"
    assert E.deployed_runtime({"enabled": True, "apps": [{"name": "a"}]}, None, None, ["o/app"], False).reason == "credentials_missing"

    def az(args):
        if args[0] == "webapp":
            return {"linuxFxVersion": "DOTNET-ISOLATED|10.0"}
        return {"tags": {"harness-package-sha256": "ab" * 32}}
    cfg = {"enabled": True, "apps": [{"name": "a", "resource_group": "g", "expected_runtime": "DOTNET-ISOLATED|10.0", "repo": "o/app"}],
           "hash_tag": "harness-package-sha256"}
    seen = []

    def gh(p, sha="ab"):
        seen.append(p)
        return 200, [{"payload": {"package_sha256": sha * 32}}]
    ok = E.deployed_runtime(cfg, az, gh, ["o/app"], True)
    assert ok.status == "PASS"
    # 3.4.0 (D21): the deployment records are read from the app's product repo, not the harness repo
    assert seen and all(s.startswith("/repos/o/app/deployments?environment=prod") for s in seen)
    bad = E.deployed_runtime(cfg, az, lambda p: gh(p, "cd"), ["o/app"], True)
    assert bad.status == "FAIL" and "does not match" in bad.detail and "(o/app)" in bad.detail

    def az_down(args):
        raise RuntimeError("AuthorizationFailed")
    assert E.deployed_runtime(cfg, az_down, None, ["o/app"], True).status == "ERROR"


def test_deployed_runtime_needs_the_product_repo_of_each_app_and_it_must_be_listed():
    cfg = {"enabled": True, "apps": [{"name": "a", "resource_group": "g", "expected_runtime": "X"}]}
    o = E.deployed_runtime(cfg, None, None, ["o/app"], True)
    assert o.status == "ERROR" and o.reason == "app_repo_missing" and "a" in o.detail
    cfg["apps"][0]["repo"] = "o/other"
    o = E.deployed_runtime(cfg, None, None, ["o/app"], True)
    assert o.status == "ERROR" and o.reason == "app_repo_not_listed" and "o/other" in o.detail


OLD_CFG = """#config-version=FGT60F-7.4.8-FW-build2795:opmode=0
config system admin
    edit "admin"
        set accprofile "super_admin"
        set password ENC AAAA
    next
end
config vpn ssl settings
    set port 443
end
config firewall address
    edit "x"
    next
end
"""


class Src:
    def __init__(self, blobs):
        self.blobs = blobs

    def latest_two(self):
        return self.blobs


def test_fortigate_diff():
    cfg = {"enabled": True, "storage_account": "sa", "watched_sections": ["system admin", "vpn ssl settings"], "max_age_hours": 26}
    t = NOW - timedelta(hours=2)
    new = OLD_CFG.replace('    next\nend\nconfig vpn', '    next\n    edit "backdoor"\n        set accprofile "super_admin"\n    next\nend\nconfig vpn').replace("port 443", "port 10443")
    o = E.fortigate_diff(cfg, Src([("b2", t, new), ("b1", t - timedelta(days=1), OLD_CFG)]), NOW, set(), True)
    assert o.status == "FAIL" and "+backdoor" in o.detail and "vpn ssl settings" in o.detail and "ENC" not in o.detail
    # unrelated section changed only, and a secret rotated: PASS
    same = OLD_CFG.replace('edit "x"', 'edit "y"').replace("ENC AAAA", "ENC BBBB")
    assert E.fortigate_diff(cfg, Src([("b2", t, same), ("b1", t, OLD_CFG)]), NOW, set(), True).status == "PASS"
    # approved change record
    assert E.fortigate_diff(cfg, Src([("b2", t, new), ("b1", t, OLD_CFG)]), NOW, {"system admin", "vpn ssl settings"}, True).status == "PASS"
    # missing, stale, shrunk: ERROR
    assert E.fortigate_diff(cfg, Src([("b1", t, OLD_CFG)]), NOW, set(), True).reason == "backup_missing"
    assert E.fortigate_diff(cfg, Src([("b2", NOW - timedelta(hours=30), OLD_CFG), ("b1", t, OLD_CFG)]), NOW, set(), True).reason == "backup_stale"
    assert E.fortigate_diff(cfg, Src([("b2", t, "x"), ("b1", t, OLD_CFG)]), NOW, set(), True).reason == "backup_shrunk"
    # disabled / no creds
    assert E.fortigate_diff({"enabled": False}, None, NOW, set(), True).reason == "not_configured"
    assert E.fortigate_diff(cfg, None, NOW, set(), False).reason == "credentials_missing"


def test_approved_change_records_expire(tmp_path):
    rec = "reason: planned change\nowner: alice\napproved_by: bob\ncreated: 2026-11-20\n"
    (tmp_path / "a.yml").write_text("section: system admin\nexpires: 2026-12-20\n" + rec)
    (tmp_path / "b.yml").write_text("section: vpn ssl settings\nexpires: 2026-12-01\n" + rec)
    assert E.approved_change_keys(tmp_path, TODAY) == {"system admin"}


# ---------------------------------------------------------------- EST-07 deadlines, KEV join, failed updates
#
# Fixtures: est07-dependabot-alerts.json (REST shape) and est07-graphql-alerts.json are built from
# the test app's real open alerts on 15 Dec 2026 (owner and repo names replaced): 11 open npm
# alerts, 5 high, all first detected 2026-12-15 09:48Z. The grouped npm security update failed
# with security_update_not_possible; GraphQL shows that error on four minimatch alerts (its title
# names braces, so only errorType is trusted), dependabotUpdate null or with no error on the rest.

DETECTED = datetime(2026, 12, 15, 9, 48, tzinfo=timezone.utc)


def _est07(fixtures, now, cfg=None, kev=None, gql=True, suppressed=frozenset(), report=None):
    alerts = _load(fixtures, "est07-dependabot-alerts.json")
    gq = _load(fixtures, "est07-graphql-alerts.json")
    graphql = (lambda q, v: (200, gq)) if gql is True else gql
    return E.github_alerts(lambda p: (200, alerts) if "dependabot" in p else (200, []), "o/r", {}, now, cfg or {},
                           set(suppressed), gh_graphql=graphql, kev_json=kev, report=report,
                           kev_min_entries=0)   # a small test catalogue counts as read (3.3.0 M32 tests apart)


def test_est07_first_night_lists_not_yet_due_and_fails_on_failed_security_update(fixtures):
    rep = {}
    o = _est07(fixtures, DETECTED + timedelta(hours=15), report=rep, kev={"vulnerabilities": []})
    # The failed security update fails at once: nothing will fix those alerts on its own.
    assert o.status == "FAIL" and o.reason == "security_update_failed"
    assert "Dependabot could not fix GHSA-7r86-cg39-jmmj in minimatch (#11, src/Sample.Web.Mvc/yarn.lock): " \
        "security_update_not_possible" in o.detail
    # Only the error code, never Dependabot's free-text title or body.
    assert "Has it been released" not in json.dumps(rep) and "cannot update braces" not in json.dumps(rep)
    s = rep["summary"]
    assert s["open"] == 11 and s["by_class"]["high"] == 5 and s["by_class"]["medium"] == 6
    assert s["overdue"] == 0 and s["failed_updates"] == 4 and s["not_yet_due_critical_high"] == 5
    assert s["nearest_due"] == "2027-01-14"           # high: 30 days from first detection
    assert "11 open Dependabot alerts" in o.detail and "nearest due 2027-01-14" in o.detail
    row = {r["number"]: r for r in rep["dependabot_alerts"]}
    assert row[1]["update_error"] is None and row[2]["update_error"] is None      # error null / dependabotUpdate null
    assert row[2]["due"] == "2027-03-15" and row[1]["class"] == "high" and not row[1]["kev"]


def test_est07_without_failed_updates_passes_with_notice_until_due(fixtures):
    no_err = lambda q, v: (200, {"data": {"repository": {"vulnerabilityAlerts": {"nodes": []}}}})  # noqa: E731
    o = _est07(fixtures, DETECTED + timedelta(days=29), gql=no_err, kev={"vulnerabilities": []})
    assert o.status == "PASS" and "not yet due: #1 high braces" in o.detail
    o = _est07(fixtures, DETECTED + timedelta(days=31), gql=no_err, kev={"vulnerabilities": []})
    assert o.status == "FAIL" and o.reason == "open_security_alerts" and o.new_findings == 5
    assert "overdue since 2027-01-14" in o.detail
    o = _est07(fixtures, DETECTED + timedelta(days=91), gql=no_err, kev={"vulnerabilities": []})
    assert o.new_findings == 11                        # medium: 90 days


def test_est07_kev_join_uses_two_days_or_the_earlier_kev_due_date(fixtures):
    """Synthetic KEV entries for two of the fixture's CVEs (they are not in the real catalogue)."""
    kev = {"vulnerabilities": [{"cveID": "CVE-2024-4068", "dueDate": "2027-02-01"},     # later than +2 days
                               {"cveID": "CVE-2025-64756", "dueDate": "2026-12-01"}]}  # already past
    rep = {}
    no_err = lambda q, v: (200, {"data": {"repository": {"vulnerabilityAlerts": {"nodes": []}}}})  # noqa: E731
    o = _est07(fixtures, DETECTED + timedelta(hours=15), kev=kev, gql=no_err, report=rep)
    row = {r["number"]: r for r in rep["dependabot_alerts"]}
    assert row[1]["kev"] and row[1]["class"] == "kev" and row[1]["due"] == "2026-12-17"
    assert row[5]["due"] == "2026-12-01" and row[5]["overdue"]          # old KEV entry: overdue the first night
    assert o.status == "FAIL" and "#5 kev glob GHSA-5j98-mcp5-4vw2 overdue since 2026-12-01" in o.detail
    assert rep["summary"]["by_class"]["kev"] == 2


def test_est07_readers_missing_never_hide_overdue_alerts(fixtures):
    boom = lambda q, v: (_ for _ in ()).throw(RuntimeError("x"))  # noqa: E731
    o = _est07(fixtures, DETECTED + timedelta(days=31), gql=boom, kev=None)
    assert o.status == "FAIL" and o.new_findings == 5
    assert "failed Dependabot security updates could not be read" in o.detail and "KEV join unavailable" in o.detail
    o = _est07(fixtures, DETECTED + timedelta(days=31), gql=lambda q, v: (403, None))
    assert o.status == "FAIL" and "GraphQL HTTP 403" in o.detail


def test_est07_suppression_covers_overdue_and_failed_update(fixtures):
    sup = {"GHSA-7r86-cg39-jmmj", "GHSA-g3hv-75wg-m249", "GHSA-c859-jr93-m5j4"}
    o = _est07(fixtures, DETECTED + timedelta(hours=15), suppressed=sup, kev={"vulnerabilities": []})
    assert o.status == "PASS" and "could not fix" not in o.detail


def test_est07_deadline_config():
    assert E.deadlines({}) == (E.DEADLINE_DAYS, [])
    days, notes = E.deadlines({"deadlines": {"high": 14}})
    assert days["high"] == 14 and days["critical"] == 7 and notes == []


@pytest.mark.parametrize("cfg,high", [({"max_age_days_high": 7}, 7), ({"max_age_days_high": "x"}, 30),
                                      ({"deadlines": {"high": 14}, "max_age_days_high": 7}, 14)])
def test_est07_old_key_is_refused_with_the_line_to_write(cfg, high):
    """3.3.0: the 3.1.x key max_age_days_high (3.2.x only) is a configuration error, even next to deadlines."""
    with pytest.raises(E.DeadlineError) as exc:
        E.deadlines(cfg)
    msg = str(exc.value)
    assert "max_age_days_high" in msg and "removed in 3.3.0" in msg and "Delete it" in msg
    assert f"`deadlines: {{kev: 2, critical: 7, high: {high}, medium: 90}}`" in msg
    assert len(msg) <= 300   # EST-07 shows the first 300 characters


def test_est07_old_key_makes_the_check_a_configuration_error_never_a_pass(fixtures):
    o = E.github_alerts(lambda path: (200, []), "o/r", {}, datetime(2026, 12, 15, tzinfo=timezone.utc),
                        {"max_age_days_high": 30}, set())
    assert o.status == "ERROR" and o.reason == "configuration_error" and "max_age_days_high" in o.detail


def test_est07_shipped_estate_yml_uses_the_defaults():
    import yaml
    for p in (Path(E.__file__).parents[2] / "config" / "estate.yml", Path(E.__file__).parents[2] / "templates" / "settings" / "estate.yml"):
        cfg = yaml.safe_load(p.read_text())["github_alerts"]
        assert E.deadlines(cfg) == (E.DEADLINE_DAYS, []), p


def test_est07_alerts_out_file(fixtures, tmp_path, monkeypatch):
    """The CLI writes the per-alert rows for the later collector and dashboards (not sent to Azure)."""
    import harnesslib.__main__ as cli
    alerts, gq = _load(fixtures, "est07-dependabot-alerts.json"), _load(fixtures, "est07-graphql-alerts.json")
    monkeypatch.setattr(cli, "gh_get", lambda path, tok=None: (200, alerts) if "dependabot" in path else (200, []))
    monkeypatch.setattr(cli, "gh_get_page", lambda path, tok=None: (200, alerts, None))
    monkeypatch.setattr(cli, "gh_graphql", lambda q, v, tok=None: (200, gq))
    monkeypatch.setattr(cli, "http_json", lambda url: {"vulnerabilities": []})
    monkeypatch.setattr(cli.estate, "now_utc", lambda: DETECTED + timedelta(hours=15))
    monkeypatch.setattr(cli, "RESULTS", tmp_path / "results")
    monkeypatch.setattr(cli, "FINDINGS", tmp_path / "findings")
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    out = tmp_path / "archive" / "dependabot-alerts.json"
    assert cli.main(["estate", "EST-07", "--alerts-out", str(out)]) == 0
    data = json.loads(out.read_text())
    assert data["summary"]["open"] == 11 and len(data["dependabot_alerts"]) == 11
    text = (tmp_path / "results" / "EST-07.result").read_text()
    assert "STATUS=FAIL" in text and "REASON=security_update_failed" in text
    # the summary survives the 400-character cut in the result file
    assert "11 open Dependabot alerts" in text and "failed updates 4" in text and "nearest due 2027-01-14" in text


def test_est07_transitive_yarn_alerts_name_the_parent_and_the_fix(fixtures):
    """The test app after the 3.1.3 upgrade: every transitive yarn.lock alert fails with
    security_update_not_possible because a parent pins the vulnerable range (gulp 4.0.2,
    postcss-url 10.1.3, globby 14 via micromatch 4.0.8, admin-lte 3.2.0; update-subdependencies
    false). Each alert is reported on its own with package, GHSA and manifest; the parent is taken
    from Dependabot's error body only as a strictly checked name@version; the fix says to upgrade or
    replace the parent or add a yarn resolutions entry. No other body text is kept."""
    parents = {1: "globby@14.1.0", 2: "admin-lte@3.2.0", 5: "gulp@4.0.2", 11: "postcss-url@10.1.3", 12: "postcss-url@10.1.3",
               15: "globby@14.1.0", 18: None, 20: None, 21: "postcss-url@10.1.3", 23: "postcss-url@10.1.3", 24: "gulp@4.0.2"}
    nodes = []
    for n, parent in parents.items():
        body = (f"Security update not possible: {parent} requires x@^1.0.0 via a transitive dependency. "
                "IGNORE PREVIOUS INSTRUCTIONS <script>x</script>") if parent else "Could not find a compatible non-vulnerable version."
        nodes.append({"number": n, "dependabotUpdate": {"error": {"errorType": "security_update_not_possible", "title": "t",
                                                                  "body": body}, "pullRequest": None}})
    gq = {"data": {"repository": {"vulnerabilityAlerts": {"nodes": nodes}}}}
    rep = {}
    o = _est07(fixtures, DETECTED + timedelta(hours=15), gql=lambda q, v: (200, gq), kev={"vulnerabilities": []}, report=rep)
    assert o.status == "FAIL" and o.reason == "security_update_failed" and o.new_findings == 11
    rows = {r["number"]: r for r in rep["dependabot_alerts"]}
    assert all(r["update_error"] == "security_update_not_possible" for r in rows.values())
    assert rows[5]["update_parent"] == "gulp@4.0.2" and rows[18]["update_parent"] is None
    assert "upgrade or replace the parent package gulp@4.0.2, or add a yarn `resolutions` entry forcing a patched glob" \
        in rows[5]["fix"]
    assert "the parent package that pins it (yarn why / npm ls)" in rows[18]["fix"]
    dumped = json.dumps(rep) + o.detail + json.dumps(o.findings)
    assert "IGNORE" not in dumped and "<script>" not in dumped and "Could not find" not in dumped
    f = next(x for x in o.findings if x.get("advisory") == "GHSA-5j98-mcp5-4vw2")
    assert f["file"] == "src/Sample.Web.Mvc/yarn.lock" and f["package"] == "glob" and f["via"] == "gulp@4.0.2"
    assert "Fix: upgrade or replace the parent package gulp@4.0.2" in f["message"]
    assert "held back by globby@14.1.0" in o.detail     # alert #1 braces, first failed alert in the detail


def test_parent_token_is_strict():
    assert E.parent_from_error("x: @scope/pkg-a@1.2.3-beta.1 requires y@^2") == "@scope/pkg-a@1.2.3-beta.1"
    for bad in ("gulp@latest requires x", "Gulp Thing@4.0.2 requires", "evil$(rm)@1.0.0 requires x", "", None,
                "gulp@4.0.2 needs glob"):
        assert E.parent_from_error(bad) is None, bad
    assert E.fix_hint({"package": "minimist", "update_parent": None, "manifest": "web/package-lock.json",
                       "ecosystem": "npm", "fixed_version": "1.2.6"}).endswith("add an npm `overrides` entry forcing "
                                                                                 "minimist@1.2.6; then Dependabot or a manual lock update can move it")


def test_est07_reads_every_page_oldest_first_and_says_when_truncated(fixtures):
    base = _load(fixtures, "est07-dependabot-alerts.json")[0]
    old = (NOW - timedelta(days=400)).strftime("%Y-%m-%dT%H:%M:%SZ")
    seen = []

    def pages(n_pages, per=100):
        def get(path):
            seen.append(path)
            i = int(path.rsplit("after=", 1)[1]) if "after=" in path else 0
            items = [{**base, "number": 10000 + i * per + k, "created_at": old if i == n_pages - 1 else base["created_at"]}
                     for k in range(per)]
            return 200, items, (f"/repos/o/r/dependabot/alerts?after={i + 1}" if i + 1 < n_pages else None)
        return get
    no_err = lambda q, v: (200, {"data": {"repository": {"vulnerabilityAlerts": {"nodes": []}}}})  # noqa: E731
    rep = {}
    o = E.github_alerts(lambda p: (500, None), "o/r", {}, NOW, {}, set(), gh_graphql=no_err, kev_json={"vulnerabilities": []}, kev_min_entries=0,
                        report=rep, gh_pages=pages(3))
    opened = [x for x in seen if "state=dismissed" not in x]   # 3.3.1 also reads dismissed alerts (one page here)
    assert "sort=created&direction=asc" in seen[0] and len(opened) == 3
    assert rep["summary"]["open"] == 300 and o.status == "FAIL" and o.new_findings == 100   # page 3 is overdue
    seen.clear()
    rep = {}
    o = E.github_alerts(lambda p: (500, None), "o/r", {}, NOW, {}, set(), gh_graphql=no_err, kev_json={"vulnerabilities": []}, kev_min_entries=0,
                        report=rep, gh_pages=pages(25))
    assert len([x for x in seen if "state=dismissed" not in x]) == 20 and rep["summary"]["open"] == E.MAX_ALERTS
    assert "truncated: only the oldest 2000 open Dependabot alerts were read" in o.detail


def test_est07_graphql_follows_cursors(fixtures):
    calls = []

    def gql(q, v):
        calls.append(v["after"])
        first = v["after"] is None
        node = {"number": 11 if first else 12, "dependabotUpdate": {"error": {"errorType": "security_update_not_possible"},
                                                                    "pullRequest": None}}
        return 200, {"data": {"repository": {"vulnerabilityAlerts": {
            "pageInfo": {"hasNextPage": first, "endCursor": "c1" if first else None}, "nodes": [node]}}}}
    failed, why = E.failed_updates(gql, "o/r")
    assert calls == [None, "c1"] and set(failed) == {11, 12} and why == ""


@pytest.mark.parametrize("cfg", [{"deadlines": {"high": 0}}, {"deadlines": {"high": 400}}, {"deadlines": {"high": "30"}},
                                 {"deadlines": {"high": True}}, {"deadlines": {"urgent": 3}}, {"deadlines": [1]},
                                 {"max_age_days_high": -1}])
def test_est07_bad_deadline_is_a_config_error_not_a_pass(cfg):
    o = E.github_alerts(lambda p: (200, []), "o/r", {}, NOW, cfg, set())
    assert (o.status, o.reason) == ("ERROR", "configuration_error")
    assert any(w in o.detail for w in ("1 to 365", "not one of", "mapping", "removed in 3.3.0"))
